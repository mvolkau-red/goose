// Goose compiler — recursive descent parser. One function per grammar construct,
// mirroring the grammar sketch in the spec (Appendix D). The parser builds AST
// nodes and registers top-level symbols; all resolution happens in later phases.
#pragma once

namespace goose {

// `struct Import` is defined in passes.h.

// What a token is, where its kind alone does not say, for the formatter
// (format.h): a `<` or `>` of a generic list rather than a comparison, a
// unary operator rather than a binary one, and a bracket whose list may end
// in a comma. Recorded only where Parser::roles is set.
enum TokenRole : uint16_t {
    R_ANGLE_OPEN = 1,     // `<` opening a generic parameter or argument list.
    R_ANGLE_CLOSE = 2,    // `>` closing one; recorded twice for a `>>` closing two.
    R_GLUE = 4,           // `>`, `..` and `<` inside an array type's `[>..<]`.
    R_TYPE_POSTFIX = 8,   // `&`, `?` and `..` after a type.
    R_UNARY = 16,         // A prefix operator, `yield` among them, and `^` in a slice bound.
    R_GLUE_LEFT = 32,     // The `!` of `as!`.
    R_LIST = 64,          // A `(`, `[` or `{` whose list may end in a comma.
    R_FUNVAL = 128,       // The `{` of a trailing block, a function value.
    R_TRY_CONT = 256,     // `?` followed by a continuing form (`? 66`, `? return x`, `? { ... }`).
    R_ASI_END = 512,      // Last token of a statement ended by an implicit newline semicolon (Tier 2).
    R_STMT_SEMI = 1024,   // Explicit `;` ending a declaration/assignment/statement (`ExpectSemi`).
    R_EXPR_SEMI = 2048,   // Explicit `;` ending a block expression statement (cannot drop before `}`).
};

struct Parser {
    Ast &ast;
    Lexer lex;
    int fileidx;
    vector<Import> imports;          // Imports encountered, for the driver.
    // `#import_file "path" as name;` (name, path), for the programs of `#run`s alone.
    vector<pair<string, string>> inputs;
    vector<string> dirinputs;
    // `#insert #run`: makes the text a run emitted a file of the program, for
    // the parser to read as this one's own declarations, and gives its index
    // in Ast::sources (ParseProgram). `runs` counts this file's directives.
    function<int(const string &name, string text, Line site)> addsource;
    int runs = 0;

    // The roles of the tokens parsed (TokenRole), by where each starts in
    // the source, for the formatter; null, and nothing recorded, in a
    // compile. A backtrack drops those of what it backtracks over.
    vector<pair<const char *, uint16_t>> *roles = nullptr;
    void Role(uint16_t r) { if (roles) roles->push_back({ lex.attr.data(), r }); }
    void RoleAt(const char *at, uint16_t r) { if (roles) roles->push_back({ at, r }); }
    size_t RoleMark() const { return roles ? roles->size() : 0; }
    void DropRoles(size_t mark) { if (roles) roles->resize(mark); }

    // Rust-style restriction: no struct literals / trailing blocks directly in
    // if/while/for/match/guard scrutinee position, so `if x {` is unambiguous.
    bool no_struct_lit = false;
    bool in_guard_cond = false;
    vector<Node *> *oldsink = nullptr;   // while an ensures clause parses: where `old(e)` operands go

    // Inside the condition of a `const if` or a `const assert`, where
    // `has_default<`, `same<` and `holds_linear<` begin queries (spec §6.5);
    // elsewhere those names are identifiers.
    bool constcond = false;
    struct CondScope {
        Parser &p;
        bool was;
        CondScope(Parser &_p) : p(_p), was(_p.constcond) { p.constcond = true; }
        ~CondScope() { p.constcond = was; }
    };

    // Statement-level expression state: stmt_level is true only while parsing
    // the spine of a statement expression (cleared inside operands, arguments,
    // and brackets); a block-ended construct there sets stmt_ended, which
    // terminates the statement without a semicolon (the Rust rule) and stops
    // binary/postfix continuation.
    bool stmt_level = false;
    bool stmt_ended = false;
    bool in_match_arm = false;
    struct MatchArmScope {
        Parser &p;
        bool was;
        MatchArmScope(Parser &_p, bool on) : p(_p), was(_p.in_match_arm) { p.in_match_arm = on; }
        ~MatchArmScope() { p.in_match_arm = was; }
    };
    bool AtNextMatchArmLine() const {
        if (!in_match_arm || !lex.NewlineBefore()) return false;
        Lexer pk = lex;
        pk.silent = true;
        int pdepth = 0, bdepth = 0, cdepth = 0;
        for (int guard = 0; guard < 128 && pk.tok != T_EOF; guard++) {
            if (guard > 0 && pk.NewlineBefore()) return false;
            if (pdepth == 0 && bdepth == 0 && cdepth == 0) {
                if (pk.tok == T_FATARROW) return true;
                if (pk.tok == T_RCURLY || pk.tok == T_SEMI) return false;
            }
            if (pk.tok == T_LPAREN) pdepth++;
            else if (pk.tok == T_RPAREN && pdepth > 0) pdepth--;
            else if (pk.tok == T_LBRACKET) bdepth++;
            else if (pk.tok == T_RBRACKET && bdepth > 0) bdepth--;
            else if (pk.tok == T_LCURLY) cdepth++;
            else if (pk.tok == T_RCURLY && cdepth > 0) cdepth--;
            pk.Next();
        }
        return false;
    }

    SFunction *curfn = nullptr;      // The function whose body is being parsed.
    int pm_syn_seq = 0;              // Stage 32D: unique synthetic header param/binder counter.
    vector<Node *> *pm_exp_bodies = nullptr; // Stage 32D: active `#match_expansion` arm bodies for `#body(i)`.
    // A for binder's type is followed by the loop's own `in`, so an index
    // type there needs parentheses: `for w: (u32 in nodes) in edges`.
    bool forbindtype = false;

    // Namespaces (spec §11.1): the file's `namespace` directive,
    // and the namespace of the declaration being parsed -- the file's, or the
    // one a qualified declaration name spells -- which every name reference
    // written inside it records as where it resolves first.
    string_view filens;
    string_view curns;
    // The file's namespace aliases, `namespace name = target;`: a reference
    // `name::x` is read as `target::x`, in this file alone.
    unordered_map<string_view, string_view> nsaliases;
    bool declseen = false;           // The directive must come before any declaration.

    // Recovery (docs/implementation.md §2): a statement or a
    // declaration an error is raised in is reported and lost, and the parse
    // goes on after it (ParseBlockBody, ParseTopDecl). A tentative parse
    // (TryParseTyArgs, a function value's parameter prefix) catches the
    // errors of its own extent and backtracks, so nothing is reported or
    // recovered from while one is under way.
    int tentative = 0;
    struct Tentatively {
        Parser &p;
        bool prev;
        Tentatively(Parser &_p) : p(_p), prev(_p.lex.silent) {
            p.tentative++;
            p.lex.silent = true;
        }
        ~Tentatively() {
            p.tentative--;
            p.lex.silent = prev;
        }
    };
    // The incomplete `.` (Dot::incomplete) the statement being parsed holds,
    // if any: kept as a statement of its own where the rest of the
    // statement is lost, so that a completion finds it.
    Dot *pendingdot = nullptr;
    // Recovering from an error has skipped to the end of the file (Resync):
    // the blocks still open there end silently, rather than each report
    // the end once more.
    bool eoferror = false;

    // Top-level statements in the root file (no `fn main`): collected into
    // `top_block` and synthesized into `fn __top() -> i64, bool` at EOF.
    bool allow_top_stmts = false;
    bool is_sub_parser = false;
    bool has_top_exec_stmt = false;
    Block *top_block = nullptr;

    Parser(Ast &_ast, string_view filename, const string &source, int _fileidx,
           const vector<CachedToken> *_ctoks = nullptr,
           const vector<string> *_csvals = nullptr)
        : ast(_ast), lex(filename, source, _fileidx, _ctoks, _csvals),
          fileidx(_fileidx) {}

    [[noreturn]] void Error(const string &msg) {
        if (tentative) throw CompileError {};
        lex.Error(msg);
    }

    // An error the parse goes on past, reported through the program as the
    // driver and the server read them. A parser's error carries its
    // diagnostic; one without is reported as its text.
    void Report(const CompileError &e) {
        if (e.diags.empty()) {
            Diagnostic d;
            d.message = d.text = e.msg;
            ast.Report(d);
        }
        for (auto &d : e.diags) ast.Report(d);
    }

    // The next token, past any the lexer rejects, each reported once; a
    // token whose scan the error ended is skipped with the rest of its line
    // (Lexer::SkipBrokenToken).
    void NextSkipping() {
        for (;;) {
            try {
                if (lex.scanning) lex.SkipBrokenToken();
                else lex.Next();
                return;
            } catch (CompileError &e) {
                Report(e);
            }
        }
    }

    // Whether the token can only begin a statement (or, at the top level, a
    // declaration), so that a skip finding it at depth 0 stops before it.
    bool StartsNext(bool declaration) {
        switch (lex.tok) {
            case T_LET: case T_VAR: case T_CONST: case T_REUSABLE: case T_RECURSIVE:
            case T_THREADFN: case T_EXTERN: case T_EXPORT: case T_SIMD:
                return true;
            case T_FN: {
                // Not `fn(`, a function type.
                auto next = lex.PeekTok();
                return next == T_IDENT || next == T_COLONCOLON;
            }
            case T_IMPORT: case T_NAMESPACE: case T_STRUCT: case T_ENUM: case T_TYPE:
                return declaration;
            case T_IF: case T_MATCH: case T_LOOP: case T_WHILE: case T_FOR: case T_GUARD:
            case T_DEFER: case T_RETURN: case T_BREAK: case T_CONTINUE:
                return !declaration;
            default:
                return AtFnModifier() || AtPar() || AtReduce();
        }
    }

    // Skips what is left of a statement or declaration an error was raised
    // in, from the token the error is at, `startp` being where it began
    // and, for a statement, `stmtdepth` the braces open before it. A
    // statement is skipped through the next `;` outside the braces opened
    // since the error, or up to and including the `}` that closes the
    // block, which, like a keyword that ends the skip, is where the lexer's
    // count of the braces open (Lexer::DepthBefore) is back at `stmtdepth`:
    // the braces of a struct literal or a match the error is inside are
    // skipped; a declaration through the next `;` at depth 0, or through
    // the `}` matching a `{` at depth 0, its body's. A keyword that can
    // only start the next statement or declaration (StartsNext) ends the
    // skip before it, unless it is the token the failed one began with,
    // which would skip nothing. Returns whether the block ended: its `}`
    // was consumed, or the file ended.
    bool Resync(bool declaration, const char *startp, int stmtdepth = 0) {
        if (lex.scanning) NextSkipping();
        auto depth = 0;  // The braces opened since the error that are open.
        for (auto consumed = lex.attr.data() != startp;; consumed = true) {
            auto atstmt = !declaration && lex.DepthBefore() <= stmtdepth;
            switch (lex.tok) {
                case T_EOF:
                    eoferror = true;
                    return true;
                case T_SEMI:
                    if (depth == 0) {
                        NextSkipping();
                        return false;
                    }
                    break;
                case T_LCURLY:
                    depth++;
                    break;
                case T_RCURLY:
                    if (atstmt) {
                        // The block's own.
                        NextSkipping();
                        return true;
                    }
                    // One closing a brace the statement opened before the
                    // error, or a stray one at the top level, is skipped
                    // like any token.
                    if (depth > 0 && --depth == 0 && declaration) {
                        NextSkipping();
                        return false;
                    }
                    break;
                default:
                    if ((declaration ? depth == 0 : atstmt) && consumed &&
                        StartsNext(declaration))
                        return false;
                    break;
            }
            NextSkipping();
        }
    }

    // Whether the token can only begin a declaration, where a skip through
    // a struct's or enum's body finds it outside the body's own braces: the
    // body lacks its `}`. A field may begin with `let` or `const`.
    bool StartsDeclInBody() {
        switch (lex.tok) {
            case T_LET: case T_CONST: return false;
            default: return StartsNext(true);
        }
    }

    // Skips what is left of the body of a declaration an error was raised
    // in, `depth` being the braces open outside the declaration: through
    // the `}` that closes the body, braces balanced, or up to a keyword
    // only a declaration starts with outside the braces inside the body,
    // where the body lacks its `}`.
    void SkipBody(int depth) {
        while (lex.tok != T_EOF) {
            auto inbody = lex.DepthBefore() == depth + 1;
            if (inbody && lex.tok == T_RCURLY) {
                NextSkipping();
                return;
            }
            if (inbody && StartsDeclInBody()) return;
            NextSkipping();
        }
    }

    // Parses the rest of a declaration whose name stands (`f`), which an
    // error then costs only what had not been parsed: the error is
    // reported, what the member it was raised in made is dropped
    // (Ast::DropSince of `kept`, which `f` moves past each whole member
    // with KeepMember), the declaration is marked `broken`, and the parse
    // skips the rest of it: where `depth`, the braces open before the
    // declaration, is given and the error is inside its body, through the
    // body's `}` (SkipBody), else as Resync skips a declaration, `startp`
    // being where it began.
    template<typename F> void ParseMembers(bool &broken, int depth, const char *startp, F f) {
        auto kept = ast.Mark();
        try {
            f(kept);
        } catch (CompileError &e) {
            if (tentative) throw;
            // As in ParseTopDecl.
            if (!pendingdot) Report(e);
            pendingdot = nullptr;
            ast.DropSince(kept);
            broken = true;
            if (lex.scanning) NextSkipping();
            if (depth >= 0 && lex.DepthBefore() > depth) SkipBody(depth);
            else Resync(true, startp);
        }
    }

    // Moves `kept`, where given, past a whole member (ParseMembers). An
    // incomplete `.` in the member stands with it, and the error of a
    // later member is no consequence of it.
    void KeepMember(Ast::DeclMark *kept) {
        if (!kept) return;
        *kept = ast.Mark();
        pendingdot = nullptr;
    }

    // Where the current token starts.
    Line CurLine() {
        return { lex.tokline, fileidx, (int)(lex.attr.data() - lex.toklinestart) + 1 };
    }
    // One past the token before the current one: where a construct whose
    // last token has been consumed ends.
    Line PrevEnd() {
        return { lex.prevendline, fileidx, (int)(lex.prevend - lex.prevendlinestart) + 1 };
    }
    // A node whose last token has been consumed, or that ends at `end`.
    template<typename T> T *Finish(T *n, Line end) {
        n->end = end;
        return n;
    }
    template<typename T> T *Finish(T *n) { return Finish(n, PrevEnd()); }

    bool IsNext(TType t) {
        if (lex.tok != t) return false;
        lex.Next();
        return true;
    }

    // Optional semicolon at newline (Go/Swift ASI rule, Phase 27B.2): explicit `;` is always
    // accepted; otherwise a newline, `}`, or EOF ends the statement and tags the last token with
    // R_ASI_END so `goose format` aligns the next line cleanly.
    void ExpectSemi(const char *what) {
        if (lex.tok == T_SEMI) {
            Role(R_STMT_SEMI);
            lex.Next();
            return;
        }
        if (lex.NewlineBefore() || lex.tok == T_RCURLY || lex.tok == T_EOF) {
            if (lex.prevtokstart) RoleAt(lex.prevtokstart, R_ASI_END);
            return;
        }
        Error(cat("expected ';' in ", what, ", found '", TokStr(), "'"));
    }

    // `inline` is a keyword only before a function declaration (§7.13): it
    // stays a name everywhere else.
    bool AtInline() {
        if (lex.tok != T_IDENT || lex.attr != "inline") return false;
        auto next = lex.PeekTok();
        return next == T_FN || next == T_RECURSIVE || next == T_THREADFN || next == T_IDENT;
    }

    // `requires` and `ensures` are keywords only after a function's signature: names
    // everywhere else (docs/design/contracts_smt_comptime.md).
    // Parse-time constant condition evaluator for file-scope and struct-field `const if`.
    struct ParseConstVal {
        enum Kind { NONE, BOOL, INT, STR } kind = NONE;
        bool b = false;
        int64_t i = 0;
        bool uns = false;
        string s;
    };
    ParseConstVal EvalParseConstNode(Node *n, int depth = 0) {
        if (!n || depth > 32) return {};
        if (auto b = Is<BoolLit>(n)) return { ParseConstVal::BOOL, b->val, 0, false, {} };
        if (auto i = Is<IntLit>(n)) return { ParseConstVal::INT, false, i->val, i->uns, {} };
        if (auto s = Is<StrLit>(n)) return { ParseConstVal::STR, false, 0, false, s->val };
        if (auto id = Is<Ident>(n)) {
            if (id->name == "TARGET_OS") return { ParseConstVal::STR, false, 0, false, ast.target.os };
            if (id->name == "TARGET_ARCH") return { ParseConstVal::STR, false, 0, false, ast.target.arch };
            if (id->name == "TARGET_PTR_BITS") return { ParseConstVal::INT, false, ast.target.ptr_bits, false, {} };
            if (id->name == "HOST_OS") return { ParseConstVal::STR, false, 0, false, ast.target.host_os };
            if (id->name == "HOST_ARCH") return { ParseConstVal::STR, false, 0, false, ast.target.host_arch };
            if (id->name == "BUILD_DEBUG") return { ParseConstVal::BOOL, ast.target.debug, 0, false, {} };
            if (id->name == "BUILD_RELEASE") return { ParseConstVal::BOOL, ast.target.release, 0, false, {} };
            if (id->name == "BUILD_MODE") return { ParseConstVal::STR, false, 0, false, ast.target.mode };
            if (auto g = ast.LookupGlobal(id->name, id->ns); g && !g->isvar && g->inits.size() == 1)
                return EvalParseConstNode(g->inits[0], depth + 1);
            return {};
        }
        if (auto u = Is<Unary>(n)) {
            auto c = EvalParseConstNode(u->child, depth + 1);
            if (u->op == T_NOT && c.kind == ParseConstVal::BOOL) return { ParseConstVal::BOOL, !c.b, 0, false, {} };
            if (u->op == T_MINUS && c.kind == ParseConstVal::INT) {
                if (!c.uns && c.i != INT64_MIN) return { ParseConstVal::INT, false, -c.i, false, {} };
                if (c.uns && (uint64_t)c.i == (uint64_t)INT64_MIN) return { ParseConstVal::INT, false, INT64_MIN, false, {} };
            }
            if (u->op == T_BITNOT && c.kind == ParseConstVal::INT) {
                int64_t inv = ~c.i;
                return { ParseConstVal::INT, false, inv, c.uns && (uint64_t)inv > (uint64_t)INT64_MAX, {} };
            }
            return {};
        }
        if (auto b = Is<Binary>(n)) {
            auto l = EvalParseConstNode(b->left, depth + 1);
            if (b->op == T_ANDAND && l.kind == ParseConstVal::BOOL) {
                if (!l.b) return { ParseConstVal::BOOL, false, 0, false, {} };
                auto r = EvalParseConstNode(b->right, depth + 1);
                if (r.kind == ParseConstVal::BOOL) return { ParseConstVal::BOOL, r.b, 0, false, {} };
                return {};
            }
            if (b->op == T_OROR && l.kind == ParseConstVal::BOOL) {
                if (l.b) return { ParseConstVal::BOOL, true, 0, false, {} };
                auto r = EvalParseConstNode(b->right, depth + 1);
                if (r.kind == ParseConstVal::BOOL) return { ParseConstVal::BOOL, r.b, 0, false, {} };
                return {};
            }
            auto r = EvalParseConstNode(b->right, depth + 1);
            if (l.kind == ParseConstVal::INT && r.kind == ParseConstVal::INT) {
                auto eq = [&]() { return l.uns == r.uns ? l.i == r.i : false; };
                auto lt = [&]() {
                    if (l.uns && r.uns) return (uint64_t)l.i < (uint64_t)r.i;
                    if (!l.uns && !r.uns) return l.i < r.i;
                    return !l.uns; // signed < u64-above-INT64_MAX
                };
                switch (b->op) {
                    case T_EQ:   return { ParseConstVal::BOOL, eq(), 0, false, {} };
                    case T_NEQ:  return { ParseConstVal::BOOL, !eq(), 0, false, {} };
                    case T_LT:   return { ParseConstVal::BOOL, lt(), 0, false, {} };
                    case T_LTEQ: return { ParseConstVal::BOOL, lt() || eq(), 0, false, {} };
                    case T_GT:   return { ParseConstVal::BOOL, !lt() && !eq(), 0, false, {} };
                    case T_GTEQ: return { ParseConstVal::BOOL, !lt(), 0, false, {} };
                    case T_PLUS: case T_MINUS: case T_MUL: case T_DIV: case T_MOD:
                    case T_BITAND: case T_BITOR: case T_XOR: case T_SHL: case T_SHR: {
                        if ((l.uns && !r.uns && r.i < 0) || (r.uns && !l.uns && l.i < 0))
                            return {};
                        if ((b->op == T_SHL || b->op == T_SHR) && (r.uns ? (uint64_t)r.i >= 64 : (r.i < 0 || r.i >= 64)))
                            return {};
                        bool use_uns = l.uns || r.uns;
                        int64_t res = 0;
                        if (FoldIntOp(b->op, l.i, r.i, use_uns ? IS_U64 : IS_I64, res))
                            return { ParseConstVal::INT, false, res, use_uns && (uint64_t)res > (uint64_t)INT64_MAX, {} };
                        return {};
                    }
                    default: break;
                }
            }
            if (l.kind == ParseConstVal::STR && r.kind == ParseConstVal::STR) {
                if (b->op == T_EQ) return { ParseConstVal::BOOL, l.s == r.s, 0, false, {} };
                if (b->op == T_NEQ) return { ParseConstVal::BOOL, l.s != r.s, 0, false, {} };
            }
            if (l.kind == ParseConstVal::BOOL && r.kind == ParseConstVal::BOOL) {
                if (b->op == T_EQ) return { ParseConstVal::BOOL, l.b == r.b, 0, false, {} };
                if (b->op == T_NEQ) return { ParseConstVal::BOOL, l.b != r.b, 0, false, {} };
            }
        }
        return {};
    }

    bool EvalParseConstCond(Node *cond) {
        auto v = EvalParseConstNode(cond);
        if (v.kind != ParseConstVal::BOOL)
            Error("file/struct const if condition must evaluate to a bool constant (TARGET_OS, TARGET_ARCH, TARGET_PTR_BITS, HOST_*, BUILD_DEBUG, BUILD_RELEASE, BUILD_MODE, or file consts)");
        return v.b;
    }

    void SkipBalancedBraces(const char *ctx) {
        Expect(T_LCURLY, ctx);
        int depth = 1;
        while (depth > 0 && lex.tok != T_EOF) {
            if (lex.tok == T_LCURLY) depth++;
            else if (lex.tok == T_RCURLY) depth--;
            lex.Next();
        }
        if (depth != 0) Error(cat("unterminated ", ctx));
    }

    // Parses `const if`/`#if` chains at file or struct scope.
    void ParseStaticConstIf(const char *ctx, const function<void()> &parse_body,
                            bool hash_form = false, bool pre_consumed = false) {
        bool taken = false;
        if (!pre_consumed) Expect(hash_form ? T_HASH : T_CONST, ctx);
        bool conditional = true;
        for (;;) {
            bool cond_ok = true;
            if (conditional) {
                Expect(T_IF, ctx);
                Node *cond = nullptr;
                {
                    CondScope cs(*this);
                    cond = ParseScrutinee();
                }
                cond_ok = !taken && EvalParseConstCond(cond);
            } else {
                cond_ok = !taken;
            }
            if (cond_ok) {
                taken = true;
                Expect(T_LCURLY, ctx);
                parse_body();
                Expect(T_RCURLY, ctx);
            } else {
                SkipBalancedBraces(ctx);
            }
            if (!conditional || !IsNext(T_ELSE)) break;
            if (hash_form) {
                if (IsNext(T_HASH) || IsNext(T_CONST)) conditional = true;
                else conditional = (lex.tok == T_IF);
            } else {
                conditional = IsNext(T_CONST);
            }
        }
    }

    bool AtConstRequires() {
        if ((lex.tok == T_CONST || lex.tok == T_HASH) && lex.PeekTok() == T_IDENT) {
            Lexer ahead = lex;
            ahead.Next();
            return ahead.attr == "requires";
        }
        return false;
    }

    ConstAssert *ParseConstRequiresClause() {
        auto line = CurLine();
        bool is_hash = lex.tok == T_HASH;
        Expect(is_hash ? T_HASH : T_CONST, is_hash ? "#requires" : "const requires");
        if (lex.tok != T_IDENT || lex.attr != "requires")
            Error(is_hash ? "expected 'requires' after '#'" : "expected 'requires' after 'const' in declaration clause");
        lex.Next();
        Node *cond = nullptr;
        {
            CondScope cs(*this);
            cond = ParseScrutinee();
        }
        StrLit *msg = nullptr;
        if (IsNext(T_COMMA)) {
            if (lex.tok != T_STRLIT) Error("const requires message must be a string literal");
            msg = New<StrLit>(CurLine(), lex.sval, lex.smultiline);
            lex.Next();
            Finish(msg);
        } else {
            msg = New<StrLit>(line, "const requires constraint not satisfied", false);
        }
        return Finish(New<ConstAssert>(line, cond, msg));
    }

    bool AtClause() {
        if (lex.tok == T_IDENT && (lex.attr == "requires" || lex.attr == "ensures")) return true;
        return AtConstRequires();
    }

    // The checks a contract lowers to, one per clause, at the clause's line:
    // `if Q {} else { abort("requires failed: Q") }`.
    void PushChecks(vector<Node *> &out, const vector<Node *> &clauses,
                    const vector<string_view> &texts, const char *what) {
        for (size_t i = 0; i < clauses.size(); i++) {
            auto q = clauses[i];
            auto a = New<Call>(q->line, New<Ident>(q->line, ast.propmode ? "__contract_fail" : "abort", curns));
            a->from_contract = true;
            a->args.push_back(New<StrLit>(q->line, cat(what, " failed: ", texts[i])));
            auto fail = New<Block>(q->line);
            fail->stmts.push_back(a);
            auto check = New<IfExpr>(q->line, q->Clone(ast), New<Block>(q->line), fail);
            check->contract = what[0] == 'r' ? 1 : what[0] == 'e' ? 2 : 3;
            out.push_back(check);
        }
    }
    void PushEnsures(vector<Node *> &out) { PushChecks(out, curfn->ensures_, curfn->ensures_src, "ensures"); }

    // A returned value under `ensures`. A name is checked through a reference to it and
    // still returned itself, so a non-fixed result is built in place as before (§4.1):
    // { let result .= xs; checks; xs }. Any other value is evaluated once:
    // { let result = v; checks; result }.
    Node *EnsureResult(Node *v) {
        auto line = v->line;
        auto b = New<Block>(line);
        auto d = New<VarDecl>(line, false);
        d->names.push_back("result");
        auto name = Is<Ident>(v) != nullptr;
        d->byref = name;
        if (!name && curfn && curfn->rets.size() == 1 && curfn->rets[0] &&
            !(curfn->rets[0]->kind == TY_REF && curfn->rets[0]->ref && !curfn->rets[0]->ref->optional))
            d->type = curfn->rets[0];
        d->inits.push_back(name ? v->Clone(ast) : v);
        b->stmts.push_back(d);
        PushEnsures(b->stmts);
        b->tail = name ? v : New<Ident>(line, "result", curns);
        return b;
    }

    // `return` under `ensures`: the value checked before it leaves. Out of line, since
    // ParseExpr's frame is on the stack once per nesting level (the deep-block check).
    Node *EnsureReturn(Return *r, Line line) {
        if (!r->from.empty()) Error("return ... from inside a function with ensures is not supported yet");
        if (r->vals.size() == 1) {
            r->vals[0] = EnsureResult(r->vals[0]);
        } else if (r->vals.empty()) {
            auto b = New<Block>(line);
            PushEnsures(b->stmts);
            b->stmts.push_back(Finish(r));
            return Finish(b);
        }
        return Finish(r);
    }

    // `e?`, `e ? X`, `e ? { e => ... }`, `e ? return/break/continue`:
    // lowered during typecheck once `e`'s type is known.
    int ntries = 0;
    int npars = 0;

    Node *TryOp(Node *e, Line line, Node *dflt = nullptr, TryKind kind = TRY_PROP) {
        auto te = New<TryExpr>(line, e, dflt, kind);
        te->ns = curns;
        return Finish(te);
    }

    // `a ?? d`: a's value where it is good, else d (evaluated only then).
    Node *CoalesceOp(Node *e, Node *dflt, Line line) {
        auto te = New<TryExpr>(line, e, dflt, TRY_COALESCE);
        te->ns = curns;
        return Finish(te);
    }

    // A loop's body after its `invariant P` clauses (docs/design/contracts_smt_comptime.md,
    // C4): each invariant is checked at the start of every iteration, a check the prover
    // drops where it proves the invariant holds on entry and is kept by the body.
    Block *ParseLoopBody(const char *context) {
        vector<Node *> invs;
        vector<string_view> texts;
        while (lex.tok == T_IDENT && lex.attr == "invariant") {
            lex.Next();
            auto from = lex.attr.data();
            invs.push_back(ParseScrutinee());
            texts.push_back(string_view(from, lex.prevend - from));
        }
        auto body = ParseBlockExpr(context);
        if (!invs.empty()) {
            vector<Node *> pre;
            PushChecks(pre, invs, texts, "invariant");
            body->stmts.insert(body->stmts.begin(), pre.begin(), pre.end());
        }
        return body;
    }

    // `distinct` before a parameter's type (§7.1): a keyword only where a
    // type follows it, as `linear` is.
    bool AtDistinct() {
        if (lex.tok != T_IDENT || lex.attr != "distinct") return false;
        auto next = lex.PeekTok();
        return next == T_IDENT || next == T_CONST || next == T_COLONCOLON || IsPrimTypeToken(next);
    }

    // `par` before `for` or `simd for` (§11.3), a statement start.
    bool AtPar() {
        return lex.tok == T_IDENT && lex.attr == "par" &&
               (lex.PeekTok() == T_FOR || lex.PeekTok() == T_SIMD);
    }

    // `checkfree` and `abortfree` likewise, before the rest of a
    // declaration's modifiers (`inline` among them, which is a name to the
    // lexer).
    bool AtCheckfree() {
        if (lex.tok != T_IDENT || (lex.attr != "checkfree" && lex.attr != "abortfree")) return false;
        auto next = lex.PeekTok();
        return next == T_FN || next == T_RECURSIVE || next == T_THREADFN || next == T_SIMD ||
               next == T_EXTERN || next == T_EXPORT || next == T_IDENT;
    }

    // `pure` likewise (docs/design/contracts_smt_comptime.md 3), among a declaration's modifiers.
    bool AtPure() {
        if (lex.tok != T_IDENT || lex.attr != "pure") return false;
        auto next = lex.PeekTok();
        return next == T_FN || next == T_RECURSIVE || next == T_THREADFN || next == T_SIMD ||
               next == T_EXTERN || next == T_EXPORT || next == T_IDENT;
    }

    // The tokens after `deprecated` (and its optional message) are a function
    // declaration. The lexer copy lives here, not in AtDeprecated: that one
    // runs at every statement, and a copy in its frame overflows the native
    // stack on a few thousand nested blocks (the formatter's deep-block check).
    bool DeprecatedIntro() {
        auto copy = lex;
        try {
            copy.Next();
            if (copy.tok == T_STRLIT) copy.Next();
        } catch (CompileError &) {
            return false;
        }
        if (copy.tok == T_FN || copy.tok == T_RECURSIVE || copy.tok == T_THREADFN ||
            copy.tok == T_SIMD || copy.tok == T_EXTERN || copy.tok == T_EXPORT)
            return true;
        return copy.tok == T_IDENT && (copy.attr == "inline" || copy.attr == "checkfree" ||
                                       copy.attr == "abortfree" || copy.attr == "trusted" ||
                                       copy.attr == "pure" || copy.attr == "coro");
    }

    // `deprecated` likewise, first among a declaration's modifiers, with an
    // optional message string before the rest (§7.15). A name everywhere else.
    bool AtDeprecated() {
        if (lex.tok != T_IDENT || lex.attr != "deprecated") return false;
        return DeprecatedIntro();
    }

    // `trusted` likewise (§5.5), before `checkfree` and
    // the rest.
    bool AtTrusted() {
        if (lex.tok != T_IDENT || lex.attr != "trusted") return false;
        auto next = lex.PeekTok();
        return next == T_FN || next == T_RECURSIVE || next == T_THREADFN || next == T_SIMD ||
               next == T_EXTERN || next == T_EXPORT || next == T_IDENT;
    }

    // `coro` likewise, before `fn` (§7.16).
    bool AtCoro() {
        return lex.tok == T_IDENT && lex.attr == "coro" && lex.PeekTok() == T_FN;
    }

    bool AtFnModifier() {
        return AtInline() || AtCheckfree() || AtDeprecated() || AtTrusted() || AtCoro() || AtPure();
    }
    // Whether the code being parsed is in the body of a `coro fn`, where
    // `yield` begins a yield and is a name nowhere else. A function nested
    // in one counts: the checker says that it cannot yield (R7), where a
    // name would only be unknown.
    bool InCoro() const {
        for (auto f = curfn; f; f = f->outer) if (f->iscoro) return true;
        return false;
    }
    bool AtYield() { return lex.tok == T_IDENT && lex.attr == "yield" && InCoro(); }
    // Parsing the value of a `yield`, outside any bracket in it: an `as`
    // there begins the yield's list of answers, not a conversion (§7.16).
    bool yieldvalue = false;
    struct YieldValue {
        Parser &p;
        bool was;
        YieldValue(Parser &_p, bool on) : p(_p), was(_p.yieldvalue) { p.yieldvalue = on; }
        ~YieldValue() { p.yieldvalue = was; }
    };

    // `linear` is a keyword only where a type begins and another type follows
    // it, which no type name is followed by: it stays a name everywhere else.
    bool AtLinear() {
        if (lex.tok != T_IDENT || lex.attr != "linear") return false;
        auto next = lex.PeekTok();
        return next == T_IDENT || next == T_CONST || next == T_COLONCOLON ||
               next == T_LPAREN || IsPrimTypeToken(next);
    }

    // `reduce` is a keyword only directly before `var` (or before `let` or
    // `const`, which ParseVarDecl then rejects): a name everywhere else.
    bool AtReduce() {
        if (lex.tok != T_IDENT || lex.attr != "reduce") return false;
        auto next = lex.PeekTok();
        return next == T_VAR || next == T_LET || next == T_CONST;
    }

    void Expect(TType t, const char *context) {
        if (lex.tok != t)
            Error(cat("expected \'", TName(t), "\' in ", context, ", found \'", TokStr(), "\'"));
        lex.Next();
    }

    string TokStr() {
        switch (lex.tok) {
            case T_IDENT: case T_INTLIT: case T_FLTLIT: return string(lex.attr);
            case T_STRLIT: return "string literal";
            default: return TName(lex.tok);
        }
    }

    string_view ExpectIdent(const char *context) {
        if (lex.tok != T_IDENT)
            Error(cat("expected identifier in ", context, ", found \'", TokStr(), "\'"));
        auto name = lex.attr;
        lex.Next();
        return name;
    }

    // A `>` that may be the first half of a `>>` closing two nested generic lists.
    void ExpectClosingAngle(const char *context) {
        if (lex.tok == T_SHR || lex.tok == T_GT) Role(R_ANGLE_CLOSE);
        if (lex.tok == T_SHR) { lex.tok = T_GT; return; }
        Expect(T_GT, context);
    }

    template<typename T, typename... Args> T *New(Args &&...args) {
        return ast.New<T>(std::forward<Args>(args)...);
    }

    TypeExpr *NewUnresolvedType(string_view name, Line line) {
        auto t = ast.NewType(TY_UNRESOLVED, line);
        t->named = ast.NewDetail<TypeName>();
        t->named->name = name;
        t->named->ns = curns;
        return t;
    }

    // A reference to a declaration: `name`, `ns::name`, or `::name`. The
    // qualified spellings are interned as one string (Ident::name).
    // A qualifier that is one of the file's aliases is replaced by its
    // target, so nothing past the parser sees the alias. `written`, where
    // given, is set to the source text of the name, for diagnostics.
    string_view ParseQualifiedName(const char *context, string_view *written = nullptr) {
        auto start = lex.attr.data();
        auto spelled = [&](string_view leaf) {
            if (written) *written = string_view(start, (size_t)(leaf.data() + leaf.size() - start));
        };
        if (IsNext(T_COLONCOLON)) {
            auto leaf = ExpectIdent(context);
            spelled(leaf);
            return ast.Intern(cat("::", leaf));
        }
        auto name = ExpectIdent(context);
        spelled(name);
        if (!IsNext(T_COLONCOLON)) return name;
        if (auto it = nsaliases.find(name); it != nsaliases.end()) name = it->second;
        auto leaf = ExpectIdent(context);
        spelled(leaf);
        return ast.Intern(cat(name, "::", leaf));
    }

    string_view ParseStorageName(const char *context) {
        auto name = ParseQualifiedName(context);
        while (IsNext(T_DOT)) name = ast.Intern(cat(name, ".", ExpectIdent(context)));
        return name;
    }

    // A top-level declaration's name: `name` in the file's namespace, or
    // `ns::name` / `::name` placing it in that namespace instead, which is
    // how a dump carries every file's namespace in one file. The rest of
    // the declaration is then parsed as written in that namespace.
    string_view ParseDeclName(const char *context) {
        if (lex.tok == T_IDENT && lex.PeekTok() == T_COLONCOLON)
            if (auto it = nsaliases.find(lex.attr); it != nsaliases.end())
                Error(cat("a declaration names its namespace, not an alias: ", lex.attr,
                          " is an alias of ", it->second));
        auto name = lex.tok == T_COLONCOLON ? string_view {} : ExpectIdent(context);
        if (IsNext(T_COLONCOLON)) {
            curns = name;
            name = ExpectIdent(context);
        }
        return name;
    }

    string QualifiedStr(string_view ns, string_view name) {
        return ns.empty() ? string(name) : cat(ns, "::", name);
    }

    // ------------------------------------------------------------------
    // Top level.

    struct PendingBake {
        Ast::BatchBakeItem item;
        Call *baked_call = nullptr;
        VarDecl *auto_const_vd = nullptr;
        string_view curns, filens;
        unordered_map<string_view, string_view> nsaliases;
    };
    vector<PendingBake> pending_bakes;
    bool in_type_size = false;
    bool in_run_scan = false;

    void FlushPendingBakes() {
        if (pending_bakes.empty() || !ast.comptime_batch) { pending_bakes.clear(); return; }
        // Skip unqualified `auto_pure` candidates whose callee is not a declared `pure fn` in scope
        // (avoids wasted sub-AST parse+TC for tuple struct ctors or runtime fns).
        vector<PendingBake> active;
        active.reserve(pending_bakes.size());
        for (auto &pb : pending_bakes) {
            if (pb.item.rq.auto_pure) {
                auto lp = pb.item.rq.call.find('(');
                string_view cname = lp == string_view::npos ? string_view(pb.item.rq.call)
                                                            : string_view(pb.item.rq.call).substr(0, lp);
                if (cname.find("::") == string_view::npos) {
                    bool found_pure = false;
                    for (auto sf : ast.LookupFunctions(cname, pb.curns))
                        if (sf && sf->ispure) { found_pure = true; break; }
                    if (!found_pure && !pb.curns.empty()) {
                        for (auto sf : ast.LookupFunctions(cname, ""))
                            if (sf && sf->ispure) { found_pure = true; break; }
                    }
                    if (!found_pure) continue;
                }
            }
            active.push_back(std::move(pb));
        }
        pending_bakes.clear();
        if (active.empty()) return;
        vector<Ast::BatchBakeItem> batch;
        batch.reserve(active.size());
        for (auto &pb : active) batch.push_back(std::move(pb.item));
        try {
            ast.comptime_batch(batch);
        } catch (CompileError &e) {
            Report(e);
            return;
        }
        for (size_t i = 0; i < active.size(); i++) {
            auto &pb = active[i];
            auto &res = batch[i];
            if (!res.ok || res.rq.type.empty()) continue;
            auto id = ++ast.nbakes;
            ast.shaders[cat("bake\n", id)] = std::move(res.bytes);
            auto tidx = addsource
                ? addsource(cat(lex.filename, "#run", res.rq.nth, ".type"), res.rq.type, res.rq.line)
                : (ast.sources.emplace_back(cat(lex.filename, "#run", res.rq.nth, ".type"),
                                            make_unique<string>(res.rq.type)),
                   (int)ast.sources.size() - 1);
            Parser sub(ast, ast.sources[tidx].first, *ast.sources[tidx].second, tidx);
            sub.curns = pb.curns;
            sub.filens = pb.filens;
            sub.nsaliases = pb.nsaliases;
            auto ty = sub.ParseType();
            if (pb.auto_const_vd) {
                auto ln = pb.auto_const_vd->inits[0]->line;
                auto c = New<Call>(ln, New<Ident>(ln, "__baked", pb.curns));
                c->args.push_back(New<IntLit>(ln, id));
                c->tyargs.push_back(ty);
                pb.auto_const_vd->inits[0] = c;
            } else if (pb.baked_call) {
                pb.baked_call->args[0] = New<IntLit>(pb.baked_call->line, id);
                pb.baked_call->tyargs.clear();
                pb.baked_call->tyargs.push_back(ty);
            }
        }
        pending_bakes.clear();
    }

    void PromoteTopVarsToGlobals() {
        if (!top_block) return;
        for (auto n : top_block->stmts) {
            auto vd = Is<VarDecl>(n);
            if (!vd) continue;
            if (vd->inits.empty() && !vd->isvar)
                Error("let and const global declarations require an initializer");
            if (vd->names.size() != 1) Error("global declarations declare a single name");
            vd->isglobal = true;
            auto name = vd->names[0];
            auto &ns = ast.NS(vd->ns);
            if (ns.globalmap.count(name))
                Error(cat("global name already declared: ", QualifiedStr(vd->ns, name)));
            ns.globalmap[name] = vd;
            // Insert in source line order among root-file globals so `const` initializers see earlier `let`s.
            auto it = ast.globals.end();
            for (auto p = ast.globals.begin(); p != ast.globals.end(); ++p) {
                if ((*p)->line.fileidx == vd->line.fileidx && (*p)->line.line > vd->line.line) {
                    it = p;
                    break;
                }
            }
            ast.globals.insert(it, vd);
            auto dit = ast.topdecls.end();
            for (auto p = ast.topdecls.begin(); p != ast.topdecls.end(); ++p) {
                if ((*p)->line.fileidx == vd->line.fileidx && (*p)->line.line > vd->line.line) {
                    dit = p;
                    break;
                }
            }
            ast.topdecls.insert(dit, vd);
        }
        top_block->stmts.clear();
    }

    // Rewrites `return;` -> `return 0, true;` and `return e;` -> `return e, true;` inside `__top()`,
    // skipping nested functions and function values.
    void RewriteTopReturns(Node *n) {
        if (!n || Is<FnDecl>(n) || Is<FunVal>(n)) return;
        if (auto r = Is<Return>(n)) {
            if (!r->from.empty()) return;
            if (r->vals.empty()) {
                r->vals.push_back(New<IntLit>(r->line, 0));
                r->vals.push_back(New<BoolLit>(r->line, true));
            } else if (r->vals.size() == 1) {
                r->vals.push_back(New<BoolLit>(r->line, true));
            } else {
                Error("top-level `return` takes at most one exit code");
            }
            return;
        }
        if (auto te = Is<TryExpr>(n)) {
            RewriteTopReturns(te->expr);
            if (te->dflt) {
                if (te->kind == TRY_BLOCK) {
                    if (auto fv = Is<FunVal>(te->dflt)) RewriteTopReturns(fv->body);
                } else {
                    RewriteTopReturns(te->dflt);
                }
            }
            return;
        }
        n->Children([&](Node *ch) { RewriteTopReturns(ch); });
    }

    void FinishTopStmts() {
        if (is_sub_parser || fileidx != 0 || !top_block || top_block->stmts.empty()) return;
        auto has_main = ast.NS(filens).functionmap.count("main") != 0;
        if (has_main) {
            if (has_top_exec_stmt)
                Error("a file cannot have both `fn main` and top-level statements");
            PromoteTopVarsToGlobals();
            return;
        }
        if (!has_top_exec_stmt) {
            // Standalone library or non-`__top` platform (e.g. `#platform test;`) with only
            // top-level `let`/`var` globals and no top-level executable statements.
            PromoteTopVarsToGlobals();
            return;
        }
        for (auto s : top_block->stmts) {
            if (auto vd = Is<VarDecl>(s))
                for (auto nm : vd->names) ast.top_locals.insert(nm);
        }
        RewriteTopReturns(top_block);
        auto line = top_block->stmts.front()->line;
        auto trail = New<Return>(line);
        trail->vals.push_back(New<IntLit>(line, 0));
        trail->vals.push_back(New<BoolLit>(line, true));
        top_block->stmts.push_back(trail);

        auto topfn = new SFunction();
        ast.functions.push_back(topfn);
        topfn->name = "__top";
        topfn->ns = filens;
        topfn->qname = ast.QualifiedName(filens, "__top");
        topfn->line = line;
        topfn->end = top_block->stmts.back()->end;
        topfn->is_top = true;
        topfn->has_rets = true;
        topfn->rets.push_back(ast.inttypes[IS_I64]);
        topfn->rets.push_back(ast.booltype);
        topfn->body = top_block;
        ast.NS(filens).functionmap["__top"].push_back(topfn);
        ast.topdecls.push_back(Finish(New<FnDecl>(line, topfn)));

        if (!ast.has_platform) {
            // Default entry: calls `__top()` and exits with its exit code (or 1 on unhandled `?` failure).
            auto mfn = new SFunction();
            ast.functions.push_back(mfn);
            mfn->name = "main";
            mfn->ns = filens;
            mfn->qname = ast.QualifiedName(filens, "main");
            mfn->line = line;
            mfn->end = topfn->end;
            auto mb = New<Block>(line);
            auto vd = New<VarDecl>(line, false);
            vd->names = { "__top_code", "__top_ok" };
            vd->ns = filens;
            vd->inits.push_back(New<Call>(line, New<Ident>(line, "__top", filens)));
            mb->stmts.push_back(vd);
            auto failb = New<Block>(line);
            auto code_nz = New<Binary>(line, T_NEQ, New<Ident>(line, "__top_code", filens), New<IntLit>(line, 0));
            auto tb1 = New<Block>(line); tb1->tail = New<Ident>(line, "__top_code", filens);
            auto eb1 = New<Block>(line); eb1->tail = New<IntLit>(line, 1);
            auto ex1 = New<Call>(line, New<Ident>(line, "::exit", filens));
            ex1->args.push_back(New<IfExpr>(line, code_nz, tb1, eb1));
            failb->stmts.push_back(ex1);
            mb->stmts.push_back(New<IfExpr>(line, New<Unary>(line, T_NOT, New<Ident>(line, "__top_ok", filens)), failb, nullptr));
            auto nzb = New<Block>(line);
            auto ex2 = New<Call>(line, New<Ident>(line, "::exit", filens));
            ex2->args.push_back(New<Ident>(line, "__top_code", filens));
            nzb->stmts.push_back(ex2);
            mb->stmts.push_back(New<IfExpr>(line, New<Binary>(line, T_NEQ, New<Ident>(line, "__top_code", filens), New<IntLit>(line, 0)), nzb, nullptr));
            mfn->body = mb;
            ast.NS(filens).functionmap["main"].push_back(mfn);
            ast.topdecls.push_back(Finish(New<FnDecl>(line, mfn)));
        }
    }

    void ParseTop() {
        if (!is_sub_parser && fileidx == 0) allow_top_stmts = true;
        while (lex.tok != T_EOF) ParseTopDecl();
        FinishTopStmts();
        FlushPendingBakes();
    }

    // A declaration an error is raised in is reported and dropped, whatever
    // it made so far with it, and the parse goes on at the next one
    // (Resync). A function whose body lost a statement is no such error:
    // its body recovered (ParseBlockBody), and the function stands, marked
    // broken; nor is one past the name of a struct, an enum or a function,
    // which stands with what was parsed before the error (ParseMembers).
    void ParseTopDecl() {
        ast.CheckCancel();
        auto mark = ast.Mark();
        auto startp = lex.attr.data();
        pendingdot = nullptr;
        try {
            ParseTopDeclInner();
        } catch (CompileError &e) {
            if (tentative) throw;
            // An incomplete `.` was reported already; the error that
            // followed it is a consequence.
            if (!pendingdot) Report(e);
            pendingdot = nullptr;
            ast.DropSince(mark);
            Resync(true, startp);
        }
    }

    void ParseTopDeclInner() {
        stmt_level = false;
        stmt_ended = false;
        auto line = CurLine();
        auto doc = lex.doc;
        curns = filens;
        switch (lex.tok) {
            case T_NAMESPACE: {
                // `namespace name;`: at most once, ahead of the declarations
                // (imports may come either side of it). `namespace name =
                // target;` is an alias instead, also ahead of them, so it is
                // in place before any reference it rewrites.
                lex.Next();
                if (lex.tok == T_IDENT && lex.PeekTok() == T_ASSIGN) {
                    // Each check runs while its name is the current token,
                    // which is where the error is placed. One that comes
                    // too late is still an alias, reported and kept, so
                    // that each use of it is not an error of its own.
                    if (declseen)
                        ast.Report(lex.Diagnose("a namespace alias must precede all declarations",
                                                lex.tokline, lex.toklinestart));
                    auto name = lex.attr;
                    if (nsaliases.count(name)) Error(cat("namespace alias ", name, " declared twice in this file"));
                    if (name == filens) Error(cat("namespace alias ", name, " is this file's own namespace"));
                    lex.Next();
                    Expect(T_ASSIGN, "namespace alias");
                    if (lex.tok == T_IDENT) {
                        if (lex.attr == name) Error(cat("namespace alias ", name, " names itself"));
                        if (auto it = nsaliases.find(lex.attr); it != nsaliases.end())
                            Error(cat("a namespace alias names a namespace, not an alias: ", lex.attr,
                                      " is an alias of ", it->second));
                    }
                    auto targetline = CurLine();
                    auto target = ExpectIdent("namespace alias");
                    ExpectSemi("namespace alias");
                    nsaliases[name] = target;
                    ast.nsaliases.push_back({ fileidx, name, target, targetline });
                    return;
                }
                if (!filens.empty()) Error("namespace declared twice in this file");
                if (declseen) Error("the namespace declaration must precede all declarations");
                if (lex.tok == T_IDENT && nsaliases.count(lex.attr))
                    Error(cat("namespace ", lex.attr, " is an alias in this file"));
                filens = ExpectIdent("namespace declaration");
                ExpectSemi("namespace declaration");
                // The namespace exists from here, declarations or not, so an
                // alias in another file may name it.
                ast.NS(filens);
                curns = filens;
                return;
            }
            case T_IMPORT: ParseImport(line, false); return;
            case T_HASH:
                if (!IsNoteStart(true)) { ParseRunDirective(line, {}); return; }
                break;
            default: break;
        }
        declseen = true;
        if ((lex.tok == T_AT || lex.tok == T_HASH) && lex.PeekTok() == T_NOT) {
            Note n;
            ParseSingleNote(n, true);
            IsNext(T_SEMI);
            ast.standalone_notes.push_back(std::move(n));
            return;
        }
        vector<Note> notes;
        string_view notedoc;
        if (IsNoteStart(false)) {
            ParseNotes(notes, notedoc);
            line = CurLine();
            doc = notedoc.empty() ? lex.doc : notedoc;
        }
        if (lex.tok == T_HASH) {
            ParseRunDirective(line, std::move(notes));
            return;
        }
        // Contextual: `sealed`, `root`, `soa` before `struct`.
        if (lex.tok == T_IDENT && lex.PeekTok() == T_STRUCT) {
            if (lex.attr == "sealed") { ParseStructDecl(false, false, true, std::move(notes), notedoc); return; }
            if (lex.attr == "root")   { ParseStructDecl(true, false, false, std::move(notes), notedoc); return; }
            if (lex.attr == "soa")    { ParseStructDecl(false, true, false, std::move(notes), notedoc); return; }
        }
        if (lex.tok == T_IDENT && lex.attr == "expect" && notes.empty()) {
            lex.Next();
            auto cond = ParseExpr();
            ExpectSemi("expect");
            auto sf = new SFunction();
            ast.functions.push_back(sf);
            sf->line = line;
            sf->end = PrevEnd();
            sf->ispure = true;
            sf->name = ast.Intern(cat("__gs_expect_", ast.functions.size()));
            sf->ns = curns;
            sf->qname = ast.QualifiedName(sf->ns, sf->name);
            sf->notes.push_back({ "expect", "", "", curns, line, false, NK_VERIFY });
            sf->has_rets = true;
            sf->rets.push_back(ast.NewType(TY_BOOL, line));
            auto ret = New<Return>(line);
            ret->vals.push_back(cond);
            auto b = New<Block>(line);
            b->stmts.push_back(ret);
            sf->body = b;
            ast.NS(sf->ns).functionmap[sf->name].push_back(sf);
            ast.topdecls.push_back(Finish(New<FnDecl>(line, sf)));
            return;
        }
        if (AtFnModifier()) goto fndecl;
        if (AtReduce()) ParseVarDecl(true);   // Rejected there: a global is never a reduction.
        switch (lex.tok) {
            case T_STRUCT: ParseStructDecl(false, false, false, std::move(notes), notedoc); return;
            case T_ENUM:   ParseEnumDecl(std::move(notes), notedoc);   return;
            case T_TYPE: {
                lex.Next();
                auto al = new SAlias();
                ast.aliases.push_back(al);
                al->name = ParseDeclName("type alias");
                al->ns = curns;
                al->qname = ast.QualifiedName(al->ns, al->name);
                al->line = line;
                al->doc = doc;
                al->notes = std::move(notes);
                CheckFreshTypeName(al->ns, al->name);
                Expect(T_ASSIGN, "type alias");
                al->type = ParseType();
                ExpectSemi("type alias");
                al->end = PrevEnd();
                ast.NS(al->ns).aliasmap[al->name] = al;
                ast.topdecls.push_back(Finish(New<AliasDecl>(line, al)));
                return;
            }
            case T_EXTERN: {
                // `extern "lib" {` opens a block of declarations bound from
                // a shared library (§7.10), which the string alone does not
                // tell from a declaration's symbol: the parse reads past it
                // and hands the declaration what it consumed.
                ExternPrefix pre { CurLine(), notedoc.empty() ? lex.doc : notedoc, "", "" };
                auto depth = lex.DepthBefore();
                auto startp = lex.attr.data();
                lex.Next();
                if (lex.tok == T_STRLIT) {
                    pre.cname = lex.sval;
                    lex.Next();
                }
                if (lex.tok == T_LCURLY) {
                    ParseExternBlock(pre.cname, depth, startp);
                    return;
                }
                ast.topdecls.push_back(ParseFnDecl(false, &pre, std::move(notes), notedoc));
                return;
            }
            case T_RECURSIVE: case T_FN: case T_THREADFN: case T_EXPORT:
            case T_SIMD: fndecl: {
                if (allow_top_stmts && notes.empty() && lex.tok == T_SIMD && lex.PeekTok() == T_FOR) {
                    if (!top_block) top_block = New<Block>(line);
                    ParseExprStatement(top_block, false);
                    has_top_exec_stmt = true;
                    return;
                }
                auto fd = ParseFnDecl(false, nullptr, std::move(notes), notedoc);
                ast.topdecls.push_back(fd);
                return;
            }
            case T_REUSABLE: case T_LET: case T_VAR: case T_CONST: {
                if (lex.tok == T_CONST && lex.PeekTok() == T_IF) {
                    if (!notes.empty()) Error("cannot attach note to const if");
                    ParseStaticConstIf("file const if", [&]() {
                        while (lex.tok != T_RCURLY && lex.tok != T_EOF) ParseTopDecl();
                    });
                    return;
                }
                // In the root file, non-const `let`/`var`/`reusable` without `@note` or `ns::`
                // are staged in `top_block` (locals of `__top()` if no `fn main`, else promoted
                // to globals at EOF). `const` always stays global.
                if (allow_top_stmts && lex.tok != T_CONST && notes.empty()) {
                    bool qualified = false;
                    {
                        Lexer ahead = lex;
                        if (ahead.tok == T_REUSABLE) {
                            ahead.Next();
                            if (ahead.tok == T_LBRACKET) { ahead.Next(); if (ahead.tok == T_RBRACKET) ahead.Next(); }
                        }
                        if (ahead.tok == T_LET || ahead.tok == T_VAR) ahead.Next();
                        if (ahead.tok == T_COLONCOLON) qualified = true;
                        else if (ahead.tok == T_IDENT && ahead.PeekTok() == T_COLONCOLON) qualified = true;
                    }
                    if (!qualified) {
                        if (!top_block) top_block = New<Block>(line);
                        auto vd = ParseVarDecl(false);
                        vd->ns = curns;
                        ExpectSemi("variable declaration");
                        top_block->stmts.push_back(vd);
                        return;
                    }
                }
                auto vd = ParseVarDecl(true);
                vd->notes = std::move(notes);
                if (vd->doc.empty()) vd->doc = notedoc;
                ExpectSemi("global declaration");
                // Automatic pure-const baking (`const X = pure_fn(...)` or `const X = ns::pure_fn(...)`).
                if (vd->isconst && !vd->isvar && vd->inits.size() == 1) {
                    if (auto call = Is<Call>(vd->inits[0])) {
                        if (auto id = Is<Ident>(call->callee)) {
                            bool is_qual = id->name.find("::") != string_view::npos;
                            auto is_skip_builtin = [](string_view nm) {
                                return nm == "min" || nm == "max" || nm == "abs" || nm == "clamp" ||
                                       nm == "len" || nm == "cap" || nm == "str" || nm == "copy" ||
                                       nm == "clone" || nm == "hash" || nm == "floor" || nm == "ceil" ||
                                       nm == "round" || nm == "sqrt" || nm == "trunc" || nm == "print" ||
                                       nm == "eprint" || nm == "panic" || nm == "assert" || nm == "format" ||
                                       nm == "__baked";
                            };
                            bool maybe_pure = is_qual || !is_skip_builtin(id->name);
                            if (!ast.comptime_batch) {
                                // Parallel sub-AST has no comptime runner: bail to serial parse if this might bake.
                                if (maybe_pure) ast.needs_serial_bake = true;
                            } else if (maybe_pure) {
                                string call_txt;
                                call->Dump(call_txt, 0);
                                if (!call_txt.empty()) {
                                    auto rq = MakeRequest(call->line, call_txt.data(), call_txt.data() + call_txt.size());
                                    PopulateRequest(rq);
                                    rq.value = true;
                                    rq.auto_pure = true;
                                    pending_bakes.push_back({ { std::move(rq), {}, false }, nullptr, vd,
                                                              curns, filens, nsaliases });
                                }
                            }
                        }
                    }
                }
                ast.topdecls.push_back(vd);
                return;
            }
            default:
                if (allow_top_stmts && notes.empty()) {
                    if (!top_block) top_block = New<Block>(line);
                    if (lex.tok == T_DEFER) {
                        top_block->stmts.push_back(ParseDefer());
                    } else {
                        ParseExprStatement(top_block, false);
                    }
                    has_top_exec_stmt = true;
                    return;
                }
                Error(cat("top-level declaration expected, found \'", TokStr(), "\'"));
        }
    }

    // `import a.b;`, `import std, os, fs;`, or `#import a.b;` (only a #run's program has it).
    void ParseImport(Line line, bool comptimeonly) {
        lex.Next();
        bool multi = false;
        do {
            Import imp;
            imp.line = multi ? CurLine() : line;
            imp.relative = IsNext(T_DOT);
            imp.path = ExpectIdent("import");
            while (IsNext(T_DOT)) Append(imp.path, "/", ExpectIdent("import"));
            // `from` is an identifier here, as in `return x from f`.
            if (lex.tok == T_IDENT && lex.attr == "from") {
                if (multi) Error("a sourced import cannot be combined with a comma-separated import list");
                if (imp.relative || imp.path.find('/') != string::npos)
                    Error("a sourced import names one package: import name from \"source\";");
                lex.Next();
                if (lex.tok != T_STRLIT) Error("expected the package's source, a string, after from");
                imp.source = lex.sval;
                lex.Next();
                imp.end = PrevEnd();
                imp.comptimeonly = comptimeonly;
                if (fileidx == 0) AppendImport(ast.root_imports_src, imp);
                imports.push_back(imp);
                break;
            }
            imp.end = PrevEnd();
            imp.comptimeonly = comptimeonly;
            if (fileidx == 0) AppendImport(ast.root_imports_src, imp);
            imports.push_back(imp);
            if (!IsNext(T_COMMA)) break;
            multi = true;
        } while (true);
        ExpectSemi("import");
        // Not a topdecl: the driver inlines the imported file's decls,
        // which keeps a dump of the program self-contained.
        if (!multi) imports.back().end = PrevEnd();
    }

    // The file this one's text is part of: itself, or for text a #run emitted, the file
    // that #run is in, however deep.
    int OriginFile() {
        auto f = fileidx;
        while (ast.runsites.count(f)) f = ast.runsites[f].fileidx;
        return f;
    }

    // The comptime programs' side of the parser (docs/goose_spec.md 11.4). `#insert #run
    // f(args);` stands where a declaration or a statement may, and `#insert #run f(args)` in an
    // expression; the text f emits is parsed in place of it, as declarations of this file, as
    // statements of the block, or as the expression. `#run f(args)` in an expression is the
    // value f gives, as static data. The expression after `#run` is handed to the driver
    // as written, to be the main of a program of its own.
    bool AtWord(string_view word) { return lex.tok == T_IDENT && lex.attr == word; }

    bool IsNoteStart(bool allow_standalone = false) const {
        if (lex.tok == T_AT) return allow_standalone || lex.PeekTok() != T_NOT;
        if (lex.tok != T_HASH) return false;
        auto [nt, nattr] = lex.PeekTokAttr();
        if (nt == T_NOT) return allow_standalone;
        if (nt == T_DOT || nt == T_COLONCOLON) return true;
        if (nt == T_IF || nt == T_FOR || nt == T_IMPORT || nt == T_TAGSTR) return false;
        if (nt == T_IDENT) {
            if (nattr == "assert" || nattr == "requires" || nattr == "run" || nattr == "insert" ||
                nattr == "check" || nattr == "platform" || nattr == "import_file" || nattr == "import_dir")
                return false;
            return true;
        }
        return false;
    }

    void ParseSingleNote(Note &n, bool standalone) {
        n.line = CurLine();
        n.ns = curns;
        n.standalone = standalone;
        n.kind = (lex.tok == T_HASH) ? NK_COMPTIME : NK_VERIFY;
        const char *sigil = n.kind == NK_COMPTIME ? "#" : "@";
        lex.Next(); // consume '#' or '@'
        if (standalone) { Role(R_UNARY); Expect(T_NOT, n.kind == NK_COMPTIME ? "standalone #!note" : "standalone @!note"); }
        auto expr_begin = lex.attr.data();
        if (lex.tok == T_DOT && lex.PeekTok() == T_LCURLY) {
            lex.Next(); // '.'
            Role(R_LIST);
            lex.Next(); // '{'
            int depth = 1;
            while (depth > 0) {
                if (lex.tok == T_EOF) Error(cat("unterminated ", sigil, ".{...} note"));
                if (lex.tok == T_LCURLY) { Role(R_LIST); depth++; }
                else if (lex.tok == T_RCURLY) { depth--; if (depth == 0) break; }
                lex.Next();
            }
            lex.Next(); // consume '}'
            if (lex.prevend > expr_begin) n.expr_src.assign(expr_begin, lex.prevend);
            return;
        }
        if (lex.tok == T_HASH) {
            lex.Next(); // '#'
            if (lex.tok == T_TAGSTR) lex.Next();
            else Error(cat("expected tagged string literal after ", sigil, "#"));
            if (lex.prevend > expr_begin) n.expr_src.assign(expr_begin, lex.prevend);
            return;
        }
        if (lex.tok == T_TAGSTR) {
            lex.Next();
            if (lex.prevend > expr_begin) n.expr_src.assign(expr_begin, lex.prevend);
            return;
        }
        string qname;
        bool qualified = false;
        if (IsNext(T_COLONCOLON)) { qname = "::"; qualified = true; }
        qname += ExpectIdent(n.kind == NK_COMPTIME ? "#note" : "@note");
        while (IsNext(T_COLONCOLON)) {
            qualified = true;
            qname += "::";
            qname += ExpectIdent(n.kind == NK_COMPTIME ? "#note" : "@note");
        }
        n.name = ast.Intern(qname);
        if (n.kind == NK_VERIFY && IsComptimeReservedNote(n.name))
            Error(cat("comptime/codegen attribute `", n.name, "` must use `#` sigil, not `@`"));
        if (n.kind == NK_COMPTIME && IsVerifyReservedNote(n.name))
            Error(cat("verification attribute `", n.name, "` must use `@` sigil, not `#`"));
        bool structured = standalone || qualified;
        if (lex.tok == T_LT) {
            structured = true;
            Role(R_ANGLE_OPEN);
            lex.Next();
            int depth = 1;
            while (depth > 0) {
                if (lex.tok == T_EOF) Error(cat("unterminated generic arguments in ", sigil, "note"));
                if (lex.tok == T_LT) { Role(R_ANGLE_OPEN); depth++; }
                else if (lex.tok == T_GT) { Role(R_ANGLE_CLOSE); depth--; if (depth == 0) break; }
                else if (lex.tok == T_SHR) { Role(R_ANGLE_CLOSE); Role(R_ANGLE_CLOSE); depth -= 2; if (depth <= 0) break; }
                lex.Next();
            }
            lex.Next();
        }
        if (lex.tok == T_LPAREN) {
            lex.Next();
            auto begin = lex.attr.data();
            auto depth = 1;
            while (depth > 0) {
                if (lex.tok == T_EOF) Error(cat("unterminated ", sigil, "note(...) arguments"));
                if (lex.tok == T_LPAREN) depth++;
                else if (lex.tok == T_RPAREN) { depth--; if (depth == 0) break; }
                else if (lex.tok == T_LCURLY) Role(R_LIST);
                lex.Next();
            }
            if (lex.prevend > begin) n.args.assign(begin, lex.prevend);
            lex.Next();
        } else if (lex.tok == T_LCURLY) {
            structured = true;
            Role(R_LIST);
            lex.Next();
            auto depth = 1;
            while (depth > 0) {
                if (lex.tok == T_EOF) Error(cat("unterminated ", sigil, "note {...} literal"));
                if (lex.tok == T_LCURLY) { Role(R_LIST); depth++; }
                else if (lex.tok == T_RCURLY) { depth--; if (depth == 0) break; }
                lex.Next();
            }
            lex.Next();
        }
        if (structured && lex.prevend > expr_begin) n.expr_src.assign(expr_begin, lex.prevend);
    }

    void ParseNotes(vector<Note> &out, string_view &doc) {
        while (IsNoteStart(false)) {
            if (doc.empty() && !lex.doc.empty()) doc = lex.doc;
            Note n;
            ParseSingleNote(n, false);
            out.push_back(std::move(n));
        }
    }

    // Splits a tagged triple-quoted string into literal segments and `${expr}` holes
    // (`$${` escapes literal `${`). Always produces segs.size() == holes.size() + 1.
    void SplitTaggedString(string_view raw, vector<string> &segs, vector<string> &holes) {
        string cur;
        for (size_t i = 0; i < raw.size(); ) {
            if (i + 2 < raw.size() && raw[i] == '$' && raw[i + 1] == '$' && raw[i + 2] == '{') {
                cur += "${";
                i += 3;
            } else if (i + 1 < raw.size() && raw[i] == '$' && raw[i + 1] == '{') {
                segs.push_back(std::move(cur));
                cur.clear();
                i += 2;
                size_t start = i;
                int depth = 1;
                while (i < raw.size() && depth > 0) {
                    char ch = raw[i];
                    if (ch == '"' || ch == '\'') {
                        char q = ch;
                        i++;
                        while (i < raw.size() && raw[i] != q) {
                            if (raw[i] == '\\' && i + 1 < raw.size()) i++;
                            i++;
                        }
                        if (i < raw.size()) i++;
                        continue;
                    }
                    if (ch == '{') depth++;
                    else if (ch == '}') { depth--; if (depth == 0) break; }
                    i++;
                }
                if (depth != 0) Error("unterminated ${...} interpolation in tagged string");
                auto hole = raw.substr(start, i - start);
                auto a = hole.find_first_not_of(" \t\r\n");
                if (a == string_view::npos) Error("empty ${} interpolation in tagged string");
                auto b = hole.find_last_not_of(" \t\r\n");
                holes.emplace_back(hole.substr(a, b - a + 1));
                i++; // skip '}'
            } else {
                cur += raw[i++];
            }
        }
        segs.push_back(std::move(cur));
    }

    string_view ResolveTagNS(string_view tag) const {
        if (auto it = nsaliases.find(tag); it != nsaliases.end()) return it->second;
        return tag;
    }

    // Lazily emits `struct __GsInterpN<T0,...>` and `pure fn __gs_interp_N<T0,...>` once per arity.
    void EnsureInterpHelper(size_t arity, Line line) {
        auto sname = ast.Intern(cat("__GsInterp", arity));
        if (ast.NS("").structmap.count(sname)) return;
        string code;
        Append(code, "struct __GsInterp", arity, "<");
        for (size_t i = 0; i < arity; i++) Append(code, i ? ", " : "", "T", i);
        code += "> { ";
        for (size_t i = 0; i < arity; i++) Append(code, i ? ", " : "", "_", i, ": T", i);
        Append(code, " }\npure fn __gs_interp_", arity, "<");
        for (size_t i = 0; i < arity; i++) Append(code, i ? ", " : "", "T", i);
        code += ">(";
        for (size_t i = 0; i < arity; i++) Append(code, i ? ", " : "", "_", i, ": T", i);
        Append(code, ") -> __GsInterp", arity, "<");
        for (size_t i = 0; i < arity; i++) Append(code, i ? ", " : "", "T", i);
        Append(code, "> { return __GsInterp", arity, "<");
        for (size_t i = 0; i < arity; i++) Append(code, i ? ", " : "", "T", i);
        code += "> { ";
        for (size_t i = 0; i < arity; i++) Append(code, i ? ", " : "", "_", i, ": _", i);
        code += " }; }\n";
        auto idx = addsource
            ? addsource(cat("<interp", arity, ">"), std::move(code), line)
            : (ast.sources.emplace_back(cat("<interp", arity, ">"), make_unique<string>(std::move(code))),
               (int)ast.sources.size() - 1);
        Parser sub(ast, ast.sources[idx].first, *ast.sources[idx].second, idx);
        sub.is_sub_parser = true;
        sub.addsource = addsource;
        sub.ParseTop();
    }

    // Lazily emits `struct __GsStrInterpN<T0,...>` and `fn format<T0,...>` once per arity
    // for lazy ordinary string interpolation (`let s = "a ${x}"; print(s);`).
    void EnsureStrInterpHelper(size_t arity, Line line) {
        auto sname = ast.Intern(cat("__GsStrInterp", arity));
        if (ast.NS("").structmap.count(sname)) return;
        string code;
        Append(code, "struct __GsStrInterp", arity, "<");
        for (size_t i = 0; i < arity; i++) Append(code, i ? ", " : "", "T", i);
        Append(code, "> { segs: (const u8[:])[", arity + 1, "]");
        for (size_t i = 0; i < arity; i++) Append(code, ", _", i, ": T", i);
        Append(code, " }\nfn format<");
        for (size_t i = 0; i < arity; i++) Append(code, i ? ", " : "", "T", i);
        Append(code, ">(out: u8[>..]&, v: const __GsStrInterp", arity, "<");
        for (size_t i = 0; i < arity; i++) Append(code, i ? ", " : "", "T", i);
        code += ">&) {\n";
        for (size_t i = 0; i < arity; i++) {
            Append(code, "    if v.segs[", i, "].len > 0 { out.append(v.segs[", i, "]); }\n");
            Append(code, "    format(out, v._", i, ");\n");
        }
        Append(code, "    if v.segs[", arity, "].len > 0 { out.append(v.segs[", arity, "]); }\n}\n");
        auto idx = addsource
            ? addsource(cat("<strinterp", arity, ">"), std::move(code), line)
            : (ast.sources.emplace_back(cat("<strinterp", arity, ">"), make_unique<string>(std::move(code))),
               (int)ast.sources.size() - 1);
        Parser sub(ast, ast.sources[idx].first, *ast.sources[idx].second, idx);
        sub.is_sub_parser = true;
        sub.addsource = addsource;
        sub.ParseTop();
    }

    Node *ParseInterpHole(const string &curfile, Line line, size_t i, string &&hole_src) {
        auto hname = cat(curfile, ":", line.line, "#${", i, "}");
        auto idx = addsource
            ? addsource(hname, std::move(hole_src), line)
            : (ast.sources.emplace_back(hname, make_unique<string>(std::move(hole_src))),
               (int)ast.sources.size() - 1);
        Parser sub(ast, ast.sources[idx].first, *ast.sources[idx].second, idx);
        sub.is_sub_parser = true;
        sub.curns = curns;
        sub.filens = filens;
        sub.nsaliases = nsaliases;
        sub.curfn = curfn;
        sub.addsource = addsource;
        sub.imports = imports;
        sub.inputs = inputs;
        sub.dirinputs = dirinputs;
        auto expr = sub.ParseExpr();
        if (sub.lex.tok != T_EOF) sub.Error("unexpected tokens after expression in ${...}");
        for (auto &pb : sub.pending_bakes) pending_bakes.push_back(std::move(pb));
        return expr;
    }

    // `tag"""s0 ${e0} s1"""` -> `tag::from_quote(s0)` (0 holes) or
    // `tag::from_interpolation([s0, s1], ::__gs_interp_N(e0, ...))` (N holes).
    Node *ParseTaggedExpr(Line line) {
        auto tag = ResolveTagNS(lex.stag);
        auto raw = lex.sval;
        auto multi = lex.smultiline;
        lex.Next();
        auto end = PrevEnd();
        vector<string> segs, holes;
        SplitTaggedString(raw, segs, holes);
        if (holes.empty()) {
            auto fn = Finish(New<Ident>(line, ast.Intern(cat(tag, "::from_quote")), curns), end);
            auto c = New<Call>(line, fn);
            c->args.push_back(Finish(New<StrLit>(line, std::move(segs[0]), multi), end));
            return Finish(c, end);
        }
        string curfile(lex.filename);
        EnsureInterpHelper(holes.size(), line);
        auto arr = New<ArrayLit>(line);
        for (auto &s : segs) arr->elems.push_back(Finish(New<StrLit>(line, std::move(s), false), end));
        auto icall = New<Call>(line, Finish(New<Ident>(line, ast.Intern(cat("::__gs_interp_", holes.size())), curns), end));
        for (size_t i = 0; i < holes.size(); i++)
            icall->args.push_back(ParseInterpHole(curfile, line, i, std::move(holes[i])));
        if (fileidx >= 0 && fileidx < (int)ast.sources.size()) lex.filename = ast.sources[fileidx].first;
        auto fn = Finish(New<Ident>(line, ast.Intern(cat(tag, "::from_interpolation")), curns), end);
        auto c = New<Call>(line, fn);
        c->args.push_back(Finish(arr, end));
        c->args.push_back(Finish(icall, end));
        return Finish(c, end);
    }

    // `#tag"""..."""` -> ComptimeRequest calling `tag::expand(file, line, segs, holes)`.
    Ast::ComptimeRequest MakeTaggedRequest(Line line, string_view tag, string_view raw) {
        tag = ResolveTagNS(tag);
        vector<string> segs, holes;
        SplitTaggedString(raw, segs, holes);
        string call;
        Append(call, tag, "::expand(");
        EscapeString(call, lex.filename, '"');
        Append(call, ", ", line.line, ", [");
        for (size_t i = 0; i < segs.size(); i++) {
            if (i) call += ", ";
            EscapeString(call, segs[i], '"');
        }
        call += "], [";
        for (size_t i = 0; i < holes.size(); i++) {
            if (i) call += ", ";
            EscapeString(call, holes[i], '"');
        }
        call += "])";
        // Forward only the tag's own module import (plus #imports) so #html"""..."""
        // in an app file does not parse or cache-couple to unrelated runtime imports.
        string tag_imports;
        for (auto &imp : imports) {
            auto sl = imp.path.find_last_of('/');
            string_view tail = sl == string::npos ? string_view(imp.path) : string_view(imp.path).substr(sl + 1);
            if (imp.comptimeonly || tail == tag) AppendImport(tag_imports, imp);
        }
        return { string(lex.filename), "", line, std::move(tag_imports), std::move(call), ++runs };
    }

    static void AppendImport(string &out, const Import &imp) {
        Append(out, "import ", imp.relative ? "." : "");
        for (auto c : imp.path) out += c == '/' ? '.' : c;
        if (!imp.source.empty()) Append(out, " from \"", imp.source, "\"");
        out += ";\n";
    }

    bool AtHashInsert() {
        if (lex.tok != T_HASH) return false;
        auto next = lex;
        next.Next();
        return next.tok == T_IDENT && next.attr == "insert";
    }

    bool AtHashTag() {
        if (lex.tok != T_HASH) return false;
        auto next = lex;
        next.Next();
        return next.tok == T_TAGSTR;
    }

    // `insert # run` after the first `#`. When `whole_program` is non-null, also accepts
    // `#insert(whole_program)` and `#insert(whole_program, produce|assemble)`.
    void ExpectInsertRun(bool *whole_program = nullptr, int *phase_out = nullptr) {
        if (!AtWord("insert")) Error("expected #insert #run expression; #import module; or #import_file \"path\" as name; after #");
        lex.Next();
        if (IsNext(T_LPAREN)) {
            if (!whole_program) Error("#insert(whole_program) is only valid at file scope");
            if (!AtWord("whole_program")) Error("expected `whole_program` in #insert(...)");
            lex.Next();
            if (IsNext(T_COMMA)) {
                if (AtWord("produce")) {
                    lex.Next();
                    if (phase_out) *phase_out = 0;
                } else if (AtWord("assemble")) {
                    lex.Next();
                    if (phase_out) *phase_out = 1;
                } else {
                    Error("expected `produce` or `assemble` after comma in #insert(whole_program, ...)");
                }
            }
            Expect(T_RPAREN, "#insert(whole_program)");
            *whole_program = true;
        }
        Expect(T_HASH, "directive");
        if (!AtWord("run")) Error("expected #run after #insert");
        lex.Next();
    }

    Ast::ComptimeRequest MakeRequest(Line line, const char *begin, const char *end) {
        if (end <= begin) Error("expected an expression after #run");
        return { string(lex.filename), "", line, "", string(begin, end), ++runs };
    }

    // The expression of `#insert #run expr;` as far as its `;`, which is consumed.
    Ast::ComptimeRequest ParseRunToSemi(Line line) {
        auto begin = lex.attr.data();
        for (auto depth = 0; lex.tok != T_SEMI || depth > 0; lex.Next()) {
            if (lex.tok == T_EOF) Error("expected ; after the #run expression");
            if (lex.tok == T_LPAREN || lex.tok == T_LBRACKET || lex.tok == T_LCURLY) depth++;
            if (lex.tok == T_RPAREN || lex.tok == T_RBRACKET || lex.tok == T_RCURLY) depth--;
        }
        auto rq = MakeRequest(line, begin, lex.prevend);
        lex.Next();
        return rq;
    }

    // Runs the program of `rq` and gives its result (text, or a value's bytes with its type
    // in rq.type), or false where nothing ran: no compiler runs it (the formatter), or it
    // failed, which is reported.
    void PopulateRequest(Ast::ComptimeRequest &rq) {
        rq.files = inputs;
        rq.dirs = dirinputs;
        if (rq.imports.empty()) {
            set<string> seen_imps;
            for (auto &imp : imports) {
                string line;
                AppendImport(line, imp);
                if (seen_imps.insert(line).second) rq.imports += line;
            }
        }
        if (!nsaliases.empty()) {
            vector<pair<string, string>> sorted_al;
            sorted_al.reserve(nsaliases.size());
            for (auto &[k, v] : nsaliases) sorted_al.push_back({ string(k), string(v) });
            sort(sorted_al.begin(), sorted_al.end());
            for (auto &[k, v] : sorted_al) {
                string al_line = cat("namespace ", k, " = ", v, ";\n");
                if (rq.imports.find(al_line) == string::npos) rq.imports += al_line;
            }
        }
        rq.origin = ast.sources[OriginFile()].first;
    }

    bool RunProgram(Ast::ComptimeRequest &rq, Line line, string &name, string &result) {
        if (in_run_scan || !ast.comptime || !addsource) return false;
        if (tentative) Error("#run in a place the parser tries before it knows what it is");
        PopulateRequest(rq);
        auto depth = 0;
        for (auto f = fileidx; ast.runsites.count(f); f = ast.runsites[f].fileidx) depth++;
        if (depth >= 8) Error("#run nests too deep: its text emits a #run, which emits one again");
        name = cat(rq.file, "#run", rq.nth);
        try {
            result = ast.comptime(rq, name);
        } catch (CompileError &e) {
            // An error that has its own place (comptime.fail) is reported as it is.
            if (!e.diags.empty() && e.diags[0].where.fileidx < 0) {
                for (auto &d : e.diags) ast.Report(d);
                return false;
            }
            Diagnostic d;
            d.where = LocOf(line);
            d.message = e.msg;
            ast.Report(d);
            return false;
        }
        return true;
    }

    // Parses the text a run emitted as a file of its own, in place of the directive: `f` reads
    // it from the parser's lexer, which is that file's for the while.
    template<typename F> void ParseEmitted(const string &name, string text, Line site, F f) {
        auto idx = addsource(name, std::move(text), site);
        auto &src = ast.sources[idx];
        auto saved = lex;
        auto savedfile = fileidx;
        lex = Lexer(src.first, src.second->c_str(), idx, src.second->c_str() + src.second->size());
        fileidx = idx;
        try {
            f();
        } catch (...) {
            lex = saved;
            fileidx = savedfile;
            throw;
        }
        lex = saved;
        fileidx = savedfile;
    }

    // `#insert #run f(args);`, `#check #run f(args);`, or `#tag"""..."""` at file scope.
    void ParseRunDirective(Line line, vector<Note> notes) {
        lex.Next();
        if (lex.tok == T_IMPORT) {
            if (!notes.empty()) Error("cannot attach notes to #import");
            return ParseImport(line, true);
        }
        if (lex.tok == T_IF) {
            if (!notes.empty()) Error("cannot attach notes to #if");
            ParseStaticConstIf("file #if", [&]() {
                while (lex.tok != T_RCURLY && lex.tok != T_EOF) ParseTopDecl();
            }, true, true);
            return;
        }
        if (AtWord("assert")) {
            if (!notes.empty()) Error("cannot attach notes to #assert");
            ast.top_const_asserts.push_back(static_cast<ConstAssert *>(ParseConstAssert(true, true)));
            return;
        }
        if (AtWord("import_file")) {
            if (!notes.empty()) Error("cannot attach notes to #import_file");
            return ParseImportFile();
        }
        if (AtWord("import_dir")) {
            if (!notes.empty()) Error("cannot attach notes to #import_dir");
            return ParseImportDir();
        }
        if (AtWord("platform")) {
            if (!notes.empty()) Error("cannot attach notes to #platform");
            return ParsePlatformDirective(line);
        }
        if (AtWord("check")) {
            lex.Next();
            Ast::ComptimeRequest rq;
            if (lex.tok == T_TAGSTR) {
                rq = MakeTaggedRequest(line, lex.stag, lex.sval);
                lex.Next();
                IsNext(T_SEMI);
            } else {
                Expect(T_HASH, "directive");
                if (lex.tok == T_TAGSTR) {
                    rq = MakeTaggedRequest(line, lex.stag, lex.sval);
                    lex.Next();
                    IsNext(T_SEMI);
                } else {
                    if (!AtWord("run")) Error("expected #run after #check");
                    lex.Next();
                    rq = ParseRunToSemi(line);
                }
            }
            PopulateRequest(rq);
            rq.notes = std::move(notes);
            ast.check_requests.push_back(std::move(rq));
            return;
        }
        if (!notes.empty()) Error("cannot attach notes to #insert / tagged directive");
        Ast::ComptimeRequest rq;
        bool whole_program = false;
        int wp_phase = 0;
        if (lex.tok == T_TAGSTR) {
            rq = MakeTaggedRequest(line, lex.stag, lex.sval);
            lex.Next();
            IsNext(T_SEMI);
        } else {
            ExpectInsertRun(&whole_program, &wp_phase);
            rq = ParseRunToSemi(line);
        }
        if (whole_program) {
            if (tentative) Error("#insert(whole_program) in a place the parser tries before it knows what it is");
            declseen = true;
            if (!ast.comptime) return;
            PopulateRequest(rq);
            int pkg = (fileidx >= 0 && fileidx < (int)ast.filepkg.size()) ? ast.filepkg[fileidx] : 0;
            ast.whole_program_inserts.push_back({ std::move(rq), pkg, filens, nsaliases, wp_phase });
            return;
        }
        string name, text;
        if (!RunProgram(rq, line, name, text)) return;
        auto idx = addsource(name, std::move(text), line);
        Parser sub(ast, ast.sources[idx].first, *ast.sources[idx].second, idx);
        sub.is_sub_parser = true;
        sub.allow_top_stmts = allow_top_stmts;
        sub.top_block = top_block;
        sub.has_top_exec_stmt = has_top_exec_stmt;
        sub.filens = filens;
        sub.nsaliases = nsaliases;
        sub.declseen = true;
        sub.addsource = addsource;
        sub.ParseTop();
        top_block = sub.top_block;
        has_top_exec_stmt = sub.has_top_exec_stmt;
        imports.insert(imports.end(), sub.imports.begin(), sub.imports.end());
        inputs.insert(inputs.end(), sub.inputs.begin(), sub.inputs.end());
        dirinputs.insert(dirinputs.end(), sub.dirinputs.begin(), sub.dirinputs.end());
    }

    // `#platform name;` or `#platform name(field = val, ...);` in the root file.
    // Desugars to: immediate `prelude(Params)` (#insert #run), deferred post-import `entry`/`entry_test`/
    // `entry_sim(Params)` (#insert #run), and post-typecheck `check(Params)` (#check #run).
    void ParsePlatformDirective(Line line) {
        if (OriginFile() != 0) Error("`#platform` may only appear in the root file");
        if (ast.platform.active) Error("only one `#platform` directive may appear per program");
        if (declseen) Error("`#platform` must precede all declarations");
        lex.Next();
        auto pname = ExpectIdent("#platform");
        string params_fields;
        if (IsNext(T_LPAREN)) {
            bool first = true;
            while (lex.tok != T_RPAREN && lex.tok != T_EOF) {
                auto k = ExpectIdent("#platform parameter");
                Expect(T_ASSIGN, "#platform parameter");
                auto vbegin = lex.attr.data();
                int depth = 0;
                while (lex.tok != T_EOF && (depth > 0 || (lex.tok != T_COMMA && lex.tok != T_RPAREN))) {
                    if (lex.tok == T_LPAREN || lex.tok == T_LBRACKET || lex.tok == T_LCURLY) depth++;
                    else if ((lex.tok == T_RPAREN || lex.tok == T_RBRACKET || lex.tok == T_RCURLY) && depth > 0) depth--;
                    lex.Next();
                }
                auto vend = lex.prevend;
                if (vend <= vbegin) Error("expected value in #platform parameter");
                if (!first) params_fields += ", ";
                first = false;
                Append(params_fields, k, ": ", string_view(vbegin, (size_t)(vend - vbegin)));
                if (!IsNext(T_COMMA)) break;
            }
            Expect(T_RPAREN, "#platform parameters");
        }
        ExpectSemi("#platform");
        auto end = PrevEnd();

        auto pmod = cat("platform/", pname);
        auto params_src = cat(pname, "::Params { ", params_fields, " }");
        Import pimp;
        pimp.path = pmod;
        pimp.line = line;
        pimp.end = end;
        pimp.is_platform = true;
        imports.push_back(pimp);

        ast.has_platform = true;
        ast.platform.name = string(pname);
        ast.platform.import_path = pmod;
        ast.platform.params_src = params_src;
        ast.platform.imports_src = cat("import platform.", pname, ";\n");
        ast.platform.line = line;
        ast.platform.active = true;

        // Run `prelude` hook immediately if the platform module defines it.
        if (ast.platform_has_hook && ast.platform_has_hook(pname, "prelude")) {
            Ast::ComptimeRequest rq;
            rq.file = string(lex.filename);
            rq.line = line;
            rq.imports = ast.platform.imports_src;
            rq.call = cat(pname, "::prelude(", params_src, ")");
            rq.nth = ++runs;
            rq.origin = ast.sources[OriginFile()].first;
            string name, text;
            if (RunProgram(rq, line, name, text) && !text.empty()) {
                auto idx = addsource(name, std::move(text), line);
                Parser sub(ast, ast.sources[idx].first, *ast.sources[idx].second, idx);
                sub.is_sub_parser = true;
                sub.allow_top_stmts = allow_top_stmts;
                sub.top_block = top_block;
                sub.has_top_exec_stmt = has_top_exec_stmt;
                sub.filens = filens;
                sub.nsaliases = nsaliases;
                sub.declseen = false;
                sub.addsource = addsource;
                sub.ParseTop();
                top_block = sub.top_block;
                has_top_exec_stmt = sub.has_top_exec_stmt || (sub.top_block && !sub.top_block->stmts.empty());
                nsaliases = std::move(sub.nsaliases);
                imports.insert(imports.end(), sub.imports.begin(), sub.imports.end());
                inputs.insert(inputs.end(), sub.inputs.begin(), sub.inputs.end());
                dirinputs.insert(dirinputs.end(), sub.dirinputs.begin(), sub.dirinputs.end());
            }
        }
    }

    // `#import_dir "path";`: grants Tier-2 `#run` read capability to files inside `path`.
    void ParseImportDir() {
        lex.Next();
        if (lex.tok != T_STRLIT) Error("expected a directory path string after #import_dir");
        auto path = string(lex.sval);
        lex.Next();
        if (IsNext(T_AS)) (void)ExpectIdent("#import_dir");
        ExpectSemi("#import_dir");
        dirinputs.push_back(std::move(path));
    }

    // `#import_file "path" as name;`: the file a #run's program may read, which the program
    // sees as `let name: const u8[:]` (docs/goose_spec.md 11.4).
    void ParseImportFile() {
        auto line = CurLine();
        lex.Next();
        if (lex.tok != T_STRLIT) Error("expected the file's path, a string, after #import_file");
        auto path = string(lex.sval);
        lex.Next();
        Expect(T_AS, "#import_file");
        auto name = string(ExpectIdent("#import_file"));
        for (auto &in : inputs)
            if (in.first == name) Error(cat("duplicate #import_file name: ", name));
        ExpectSemi("#import_file");
        inputs.emplace_back(name, path);
        ast.import_files.push_back({ line, name, path, string(filens) });
    }

    // `#insert #run f(args);` or `#tag"""..."""` in a block: the emitted statements go here.
    void ParseInsertStatements(Block *b) {
        auto line = CurLine();
        lex.Next();
        Ast::ComptimeRequest rq;
        if (lex.tok == T_TAGSTR) {
            rq = MakeTaggedRequest(line, lex.stag, lex.sval);
            lex.Next();
            IsNext(T_SEMI);
        } else {
            ExpectInsertRun();
            rq = ParseRunToSemi(line);
        }
        string name, text;
        if (!RunProgram(rq, line, name, text)) return;
        ParseEmitted(name, std::move(text), line, [&] {
            while (lex.tok != T_EOF) {
                stmt_level = false;
                stmt_ended = false;
                if (!ParseStatement(b))
                    Error("the emitted statements end the block: a guard or a tail expression cannot "
                          "stand in a #insert #run");
            }
        });
    }

    // `#run f(args)`, `#insert #run f(args)`, and `#tag"""..."""` in an expression.
    Node *ParseRunExpr(Line line) {
        lex.Next();
        if (pm_exp_bodies && AtWord("body")) {
            lex.Next();
            Expect(T_LPAREN, "#body(i)");
            if (lex.tok != T_INTLIT || lex.ival < 0 || (size_t)lex.ival >= pm_exp_bodies->size())
                Error("#body(i) index out of range for #match_expansion arms");
            auto idx = (size_t)lex.ival;
            lex.Next();
            Expect(T_RPAREN, "#body(i)");
            return (*pm_exp_bodies)[idx]->Clone(ast);
        }
        if (lex.tok == T_TAGSTR) {
            auto rq = MakeTaggedRequest(line, lex.stag, lex.sval);
            lex.Next();
            auto end = PrevEnd();
            string name, result;
            if (!RunProgram(rq, line, name, result)) return Finish(New<IntLit>(line, 0), end);
            Node *e = nullptr;
            ParseEmitted(name, std::move(result), line, [&] {
                e = ParseExpr();
                if (lex.tok != T_EOF) Error("#tag\"\"\"...\"\"\" in an expression emits one expression");
            });
            return e;
        }
        auto insert = AtWord("insert");
        if (insert) {
            lex.Next();
            Expect(T_HASH, "directive");
        }
        if (!AtWord("run")) Error("expected #run or #insert #run after #");
        lex.Next();
        auto begin = lex.attr.data();
        bool scan_broken = false;
        {
            auto sub = Sub(lex.tok == T_LCURLY ? false : no_struct_lit);
            auto mark = ast.Mark();
            bool saved_rs = in_run_scan;
            in_run_scan = true;
            try {
                if (lex.tok == T_LCURLY) {
                    auto blk = ParseBlockExpr("#run block");
                    scan_broken = blk && blk->brokenat >= 0;
                } else {
                    ParsePostfix();
                }
            } catch (...) {
                in_run_scan = saved_rs;
                ast.DropSince(mark);
                throw;
            }
            in_run_scan = saved_rs;
            ast.DropSince(mark);
        }
        auto end = PrevEnd();
        if (in_run_scan || scan_broken) return Finish(New<IntLit>(line, 0), end);
        auto rq = MakeRequest(line, begin, lex.prevend);
        rq.value = !insert;
        if (!insert && !in_type_size && ast.comptime_batch && !tentative) {
            PopulateRequest(rq);
            auto c = New<Call>(line, Finish(New<Ident>(line, "__baked", curns), end));
            c->args.push_back(Finish(New<IntLit>(line, 0), end));
            c->tyargs.push_back(ast.inttypes[IS_I64]);
            Finish(c, end);
            pending_bakes.push_back({ { std::move(rq), {}, false }, c, nullptr, curns, filens, nsaliases });
            return c;
        }
        string name, result;
        auto ran = RunProgram(rq, line, name, result);
        if (insert) {
            if (!ran) return Finish(New<IntLit>(line, 0), end);
            Node *e = nullptr;
            ParseEmitted(name, std::move(result), line, [&] {
                e = ParseExpr();
                if (lex.tok != T_EOF) Error("#insert #run in an expression emits one expression");
            });
            return e;
        }
        // The value: its bytes are static data under a number, and the call to `__baked` of the
        // type the program gave says which. Where no program ran, or the editor had no result,
        // the call has no data, which the checker reports where the editor's check asks.
        if (!ran) return Finish(New<IntLit>(line, 0), end);
        auto type = !rq.type.empty() ? rq.type : string("i64");
        auto c = New<Call>(line, Finish(New<Ident>(line, "__baked", curns), end));
        if (!rq.type.empty()) {
            c->args.push_back(Finish(New<IntLit>(line, ++ast.nbakes), end));
            ast.shaders[cat("bake\n", ast.nbakes)] = std::move(result);
        } else {
            c->args.push_back(Finish(New<IntLit>(line, 0), end));
        }
        auto tidx = addsource(cat(lex.filename, "#run", rq.nth, ".type"), type, line);
        Parser sub(ast, ast.sources[tidx].first, *ast.sources[tidx].second, tidx);
        sub.curns = curns;
        sub.filens = filens;
        sub.nsaliases = nsaliases;
        c->tyargs.push_back(sub.ParseType());
        if (sub.lex.tok != T_EOF) sub.Error("the type of a #run's value, then nothing");
        return Finish(c, end);
    }

    void CheckFreshTypeName(string_view ns, string_view name) {
        if (auto n = ast.FindNS(ns); n && n->TypeNameExists(name))
            Error(cat("type name already declared: ", QualifiedStr(ns, name)));
    }

    // `kept`, where given, is moved past each whole parameter (ParseMembers).
    void ParseGenerics(vector<GenericParam> &generics, Ast::DeclMark *kept = nullptr,
                       bool allow_integer = false) {
        if (lex.tok != T_LT) return;
        Role(R_ANGLE_OPEN);
        lex.Next();
        for (;;) {
            GenericParam g;
            if (IsNext(T_TI64)) {
                if (!allow_integer) Error("integer generic parameters are supported only on ordinary functions");
                g.integer = true;
            }
            g.line = CurLine();
            if (IsNext(T_CONST)) {
                if (g.integer) Error("const generic parameter cannot also be i64");
                g.isconst = true;
                g.name = ExpectIdent("const generic parameter");
                Expect(T_COLON, "const generic parameter type");
                g.bound = ParseType();
            } else {
                g.name = ExpectIdent("generic parameter list");
                if (IsNext(T_COLON)) {
                    if (g.integer) Error("an integer generic parameter takes no type bound");
                    g.bound = ParseType();
                }
            }
            for (auto &prev : generics)
                if (prev.name == g.name) Error(cat("duplicate type parameter name: ", g.name));
            generics.push_back(g);
            KeepMember(kept);
            if (!IsNext(T_COMMA)) break;
            if (lex.tok == T_GT || lex.tok == T_SHR) break;
        }
        ExpectClosingAngle("generic parameter list");
    }

    // A declaration's type parameters have lexical priority over every
    // namespace (§11.1). Mark their uses before whole-program name resolution
    // can mistake them for an unrelated struct, enum or alias. Do this after
    // parsing the declaration so bounds can also name later parameters, and
    // include nested functions, which inherit the enclosing type parameters.
    void BindGenericNames(size_t firsttype, const vector<GenericParam> &generics) {
        for (auto i = firsttype; i < ast.alltypes.size(); i++) {
            auto t = ast.alltypes[i];
            if (t->kind == TY_ARRAY && t->arr->sizeexpr) {
                if (auto id = Is<Ident>(t->arr->sizeexpr); id && !id->extentmatched) {
                    for (auto &g : generics) if (id->name == g.name) {
                        id->extentmatched = true;
                        id->generic_extent = g.integer;
                        if (g.integer) t->arr->sizeparam = g.name;
                        break;
                    }
                }
            }
            if (t->kind != TY_UNRESOLVED) continue;
            for (auto &g : generics)
                if (!g.isconst && t->named->name == g.name) {
                    t->kind = TY_GENERIC;
                    t->named->integerparam = g.integer;
                    break;
                }
        }
    }

    void ParseStructDecl(bool isroot = false, bool issoa = false, bool issealed = false,
                         vector<Note> notes = {}, string_view notedoc = {}) {
        auto firsttype = ast.alltypes.size();
        auto line = CurLine();
        auto doc = notedoc.empty() ? lex.doc : notedoc;
        auto depth = lex.DepthBefore();
        auto startp = lex.attr.data();
        if (isroot || issoa || issealed) lex.Next();
        Expect(T_STRUCT, "struct declaration");
        auto st = new SStruct();
        st->isroot = isroot;
        st->issoa = issoa;
        st->issealed = issealed;
        ast.structs.push_back(st);
        st->name = ParseDeclName("struct declaration");
        st->ns = curns;
        st->qname = ast.QualifiedName(st->ns, st->name);
        st->line = line;
        st->doc = doc;
        st->notes = std::move(notes);
        CheckFreshTypeName(st->ns, st->name);
        ParseMembers(st->broken, depth, startp, [&](Ast::DeclMark &kept) {
            auto parse_invariant = [&]() {
                if (!st->issealed)
                    Error("struct `invariant` requires `sealed struct`");
                lex.Next();
                st->invariants.push_back(ParseScrutinee());
                KeepMember(&kept);
            };
            ParseGenerics(st->generics, &kept);
            while (AtConstRequires() || (lex.tok == T_IDENT && lex.attr == "invariant")) {
                if (AtConstRequires()) {
                    st->const_requires.push_back(ParseConstRequiresClause());
                    KeepMember(&kept);
                } else {
                    parse_invariant();
                }
            }
            if (lex.tok == T_LPAREN) {
                // Newtype / positional tuple struct: `struct Kr(i64)` or `struct Pair<A, B>(A, B)` (Phase 27C P3.2).
                st->istuple = true;
                Role(R_LIST);
                lex.Next();
                int fi = 0;
                while (lex.tok != T_RPAREN) {
                    Field f;
                    f.line = CurLine();
                    f.name = ast.Intern(cat("_", fi++));
                    f.type = ParseType();
                    st->fields.push_back(std::move(f));
                    KeepMember(&kept);
                    if (!IsNext(T_COMMA)) break;
                }
                Expect(T_RPAREN, "tuple struct declaration");
                // Stage 37A: 1-line branded sealed newtypes (`sealed struct UserId(i64) invariant self._0 > 0;`).
                while (lex.tok == T_IDENT && lex.attr == "invariant") parse_invariant();
                IsNext(T_SEMI);
                return;
            }
            if (lex.tok == T_LCURLY) Role(R_LIST);
            Expect(T_LCURLY, "struct declaration");
            ParseFieldList(st->fields, "struct body", &kept);
            Expect(T_RCURLY, "struct declaration");
        });
        st->end = PrevEnd();
        BindGenericNames(firsttype, st->generics);
        ast.NS(st->ns).structmap[st->name] = st;
        ast.topdecls.push_back(Finish(New<StructDecl>(line, st)));
    }

    // `kept`, where given, is moved past each whole field (ParseMembers).
    void ParseFieldList(vector<Field> &fields, const char *context,
                        Ast::DeclMark *kept = nullptr) {
        while (lex.tok != T_RCURLY) {
            if ((lex.tok == T_CONST || lex.tok == T_HASH) && lex.PeekTok() == T_IF) {
                ParseStaticConstIf("struct const if", [&]() {
                    ParseFieldList(fields, context, kept);
                }, lex.tok == T_HASH);
                IsNext(T_COMMA);
                continue;
            }
            Field f;
            f.line = CurLine();
            f.doc = lex.doc;
            if (IsNoteStart(false)) {
                ParseNotes(f.notes, f.doc);
                f.line = CurLine();
                if (f.doc.empty()) f.doc = lex.doc;
            }
            if (IsNext(T_PAD)) {
                if (!f.notes.empty()) Error("cannot attach note to pad");
                f.ispad = true;
                if (lex.tok == T_INTLIT) {
                    if (lex.iuns || lex.ival > MAX_VALUE_SIZE)
                        Error("padding exceeds the 2^48 byte limit (§10.4)");
                    f.padsize = lex.ival;
                    lex.Next();
                }
            } else {
                // `sealed` first, a name where a colon follows it.
                if (lex.tok == T_IDENT && lex.attr == "sealed" &&
                    (lex.PeekTok() == T_IDENT || lex.PeekTok() == T_LET || lex.PeekTok() == T_CONST)) {
                    if (strcmp(context, "struct body") != 0)
                        Error("only a struct's fields are sealed");
                    f.sealed = true;
                    lex.Next();
                }
                // `const f: T` is `let f: const T` (§3.2).
                auto constq = IsNext(T_CONST);
                f.isconst = constq || IsNext(T_LET);
                f.line = CurLine();
                f.name = ExpectIdent(context);
                for (auto &prev : fields)
                    if (!prev.ispad && prev.name == f.name)
                        Error(cat("duplicate field name: ", f.name));
                Expect(T_COLON, context);
                f.type = ParseType();
                if (constq) f.type = ast.ConstOf(f.type);
                if (IsNext(T_ASSIGN)) f.defaultval = ParseExpr();
            }
            fields.push_back(f);
            KeepMember(kept);
            if (!IsNext(T_COMMA)) break;
        }
    }

    void ParseEnumDecl(vector<Note> notes = {}, string_view notedoc = {}) {
        auto firsttype = ast.alltypes.size();
        auto line = CurLine();
        auto doc = notedoc.empty() ? lex.doc : notedoc;
        auto depth = lex.DepthBefore();
        auto startp = lex.attr.data();
        lex.Next();
        auto en = new SEnum();
        ast.enums.push_back(en);
        en->name = ParseDeclName("enum declaration");
        en->ns = curns;
        en->qname = ast.QualifiedName(en->ns, en->name);
        en->line = line;
        en->doc = doc;
        en->notes = std::move(notes);
        CheckFreshTypeName(en->ns, en->name);
        ParseMembers(en->broken, depth, startp, [&](Ast::DeclMark &kept) {
            ParseGenerics(en->generics, &kept);
            while (AtConstRequires()) {
                en->const_requires.push_back(ParseConstRequiresClause());
                KeepMember(&kept);
            }
            if (lex.tok == T_LCURLY) Role(R_LIST);
            Expect(T_LCURLY, "enum declaration");
            function<void()> parse_variants = [&]() {
                while (lex.tok != T_RCURLY && lex.tok != T_EOF) {
                    if ((lex.tok == T_CONST || lex.tok == T_HASH) && lex.PeekTok() == T_IF) {
                        ParseStaticConstIf("enum const if", parse_variants, lex.tok == T_HASH);
                        IsNext(T_COMMA);
                        continue;
                    }
                    SVariant v;
                    ParseNotes(v.notes, v.doc);
                    v.line = CurLine();
                    if (v.doc.empty()) v.doc = lex.doc;
                    v.name = ExpectIdent("enum variant");
                    for (auto &prev : en->variants)
                        if (prev.name == v.name) Error(cat("duplicate variant name: ", v.name));
                    if (lex.tok == T_LCURLY) {
                        Role(R_LIST);
                        lex.Next();
                        v.has_payload = true;
                        ParseFieldList(v.fields, "variant body");
                        Expect(T_RCURLY, "enum variant");
                    }
                    en->variants.push_back(v);
                    KeepMember(&kept);
                    if (!IsNext(T_COMMA)) break;
                }
            };
            parse_variants();
            Expect(T_RCURLY, "enum declaration");
        });
        en->end = PrevEnd();
        BindGenericNames(firsttype, en->generics);
        ast.NS(en->ns).enummap[en->name] = en;
        ast.topdecls.push_back(Finish(New<EnumDecl>(line, en)));
    }

    bool InFetchedPackage() const {
        return ast.FetchedOrBuiltinFile(fileidx);
    }

    // An `extern` a caller consumed before ParseFnDecl, with its string: a
    // declaration's own in the deprecated spelling (ParseTopDecl), or the
    // library of the extern block the declaration is a member of
    // (ParseExternBlock), where the member is written without `extern`.
    struct ExternPrefix {
        Line line;
        string_view doc;    // The documentation above the declaration (Lexer::doc).
        string cname;       // The deprecated `extern "sym" fn`'s symbol, or empty.
        string dylib;       // The block's library; empty outside a block.
    };

    // `extern "lib" { ... }` (§7.10): declarations bound from the shared
    // library `lib` as the program starts. Each member is an extern fn with
    // the block's library and goes into topdecls as the declaration it is;
    // the dump prints the block back around the run of them (Ast::Dump).
    // An error in a member loses that member, and the parse goes on at the
    // next member a skip of the rest finds (SkipBody), or past the block.
    void ParseExternBlock(const string &lib, int depth, const char *startp) {
        if (lib.empty()) Error("an extern block names the library it binds from: extern \"lib\" {");
        Expect(T_LCURLY, "extern block");
        auto broken = false;
        while (lex.DepthBefore() > depth && lex.tok != T_RCURLY && lex.tok != T_EOF) {
            curns = filens;
            ExternPrefix pre { CurLine(), lex.doc, "", lib };
            auto memberp = lex.attr.data();
            ParseMembers(broken, depth, startp, [&](Ast::DeclMark &kept) {
                ast.topdecls.push_back(ParseFnDecl(false, &pre));
                kept = ast.Mark();
            });
            // The skip stops before a keyword only a declaration starts
            // with, which may be the one the lost member failed at (an
            // `extern` of its own, say): past it, or the error repeats.
            if (lex.attr.data() == memberp) NextSkipping();
        }
        // The completed members already stand in the namespace. Keep them
        // through a missing closing brace or a lexer error just past it.
        if (lex.DepthBefore() > depth)
            ParseMembers(broken, depth, startp, [&](Ast::DeclMark &) {
                Expect(T_RCURLY, "extern block");
            });
    }

    FnDecl *ParseFnDecl(bool nested, const ExternPrefix *pre = nullptr,
                        vector<Note> notes = {}, string_view notedoc = {}) {
        auto firsttype = ast.alltypes.size();
        auto line = pre ? pre->line : CurLine();
        auto startp = lex.attr.data();
        auto sf = new SFunction();
        ast.functions.push_back(sf);
        sf->line = line;
        sf->doc = pre ? pre->doc : (notedoc.empty() ? lex.doc : notedoc);
        sf->notes = std::move(notes);
        sf->isnested = nested;
        sf->outer = curfn;
        auto inblock = pre && !pre->dylib.empty();
        if (pre) {
            sf->isextern = true;
            sf->cname = pre->cname;
            sf->dylib = pre->dylib;
            if (inblock && lex.tok == T_STRLIT)
                Error(cat("a member's symbol follows its signature: fn name(...) = \"", lex.sval,
                          "\"; (§7.10)"));
        }
        // `extern "sym" fn`, the symbol before the signature: deprecated
        // for the `= "sym"` after it, and warned of once the name is known.
        auto oldcname = pre && !inblock && !pre->cname.empty();
        auto oldline = line;
        if (AtDeprecated()) {
            sf->isdeprecated = true;
            lex.Next();
            if (lex.tok == T_STRLIT) {
                sf->deprecatemsg = lex.sval;
                lex.Next();
            }
        }
        string_view claim;   // `checkfree` or `abortfree`.
        auto quals = [&]() {
            while (AtCheckfree() || AtTrusted() || AtPure()) {
                if (AtCheckfree()) {
                    if (claim == lex.attr) Error(cat(claim, " repeated in a function declaration"));
                    if (!claim.empty())
                        Error("abortfree says that no bounds check is left as well: checkfree is "
                              "not written beside it");
                    claim = lex.attr;
                } else if (AtTrusted()) {
                    if (sf->trusted) Error("trusted repeated in a function declaration");
                    sf->trusted = true;
                } else {
                    if (sf->ispure) Error("pure repeated in a function declaration");
                    sf->ispure = true;
                }
                lex.Next();
            }
        };
        quals();
        if (lex.tok == T_EXPORT) {
            if (sf->isextern) Error("export fn cannot be extern");
            sf->isexport = true;
            if (nested) Error("export fn must be declared at top level");
            lex.Next();
            if (lex.tok == T_STRLIT) {
                sf->cname = lex.sval;
                lex.Next();
            }
        }
        if (lex.tok == T_EXTERN) {
            if (sf->isexport) Error("export fn cannot be extern");
            if (inblock)
                Error("a declaration in an extern block is written without extern: the block's "
                      "extern covers it");
            if (sf->isextern) Error("extern repeated in a function declaration");
            sf->isextern = true;
            if (nested) Error("extern fn must be declared at top level");
            oldline = CurLine();
            lex.Next();
            if (lex.tok == T_STRLIT) {
                sf->cname = lex.sval;
                oldcname = true;
                lex.Next();
            }
        }
        quals();
        if (!claim.empty() && sf->isextern)
            Error(cat("extern fn cannot be ", claim, ": it has no body to check"));
        if (sf->trusted && sf->isextern)
            Error("extern fn cannot be trusted: its linear parameters and results are C's to "
                  "account for already");
        // A nested function is part of the body it is declared in.
        sf->checkfree = !claim.empty() || (nested && curfn && curfn->checkfree);
        sf->abortfree = claim == "abortfree" || (nested && curfn && curfn->abortfree);
        if (IsNext(T_SIMD)) {
            if (sf->isextern) Error("extern fn cannot be simd: it has no body to compile");
            sf->issimd = true;
        }
        if (AtInline()) {
            if (sf->isextern) Error("extern fn cannot be inline: it has no body to copy");
            if (sf->isexport) Error("export fn cannot be inline: its C wrapper calls it");
            if (sf->issimd) Error("simd fn cannot be inline: its callers would run the baseline only");
            sf->isinline = true;
            lex.Next();
        }
        sf->isrec = IsNext(T_RECURSIVE);
        if (sf->isinline && sf->isrec) Error("recursive fn cannot be inline");
        if (AtCoro()) {
            // A coroutine's frame is sized by its whole call tree, which a
            // recursion would leave without a bound (§7.16).
            if (sf->isrec) Error("coro fn cannot be recursive: its frame holds its whole call tree");
            if (sf->isextern) Error("extern fn cannot be a coro fn: it has no body to suspend");
            if (sf->isexport) Error("export fn cannot be a coro fn: C has no frame to resume it with");
            if (sf->isinline) Error("coro fn cannot be inline: what a resume runs is its body already");
            if (sf->issimd) Error("coro fn cannot be simd");
            if (sf->trusted) Error("coro fn cannot be trusted");
            if (nested) Error("coro fn must be declared at top level");
            sf->iscoro = true;
            lex.Next();
        }
        // Contextual: `pure` is accepted before `fn` (both `pure fn` / `pure extern fn` and `extern pure fn`).
        if (lex.tok == T_IDENT && lex.attr == "pure" && lex.PeekTok() == T_FN) {
            if (sf->ispure) Error("pure repeated in a function declaration");
            sf->ispure = true;
            lex.Next();
        }
        if (lex.tok == T_THREADFN) {
            if (sf->isinline) Error("thread_fn cannot be inline");
            sf->isthread = true;
            if (nested) Error("thread_fn must be declared at top level");
            lex.Next();
        } else {
            Expect(T_FN, "function declaration");
        }
        if (nested) {
            sf->name = ExpectIdent("function declaration");
            if (lex.tok == T_COLONCOLON)
                Error("a nested function cannot be declared into a namespace");
        } else {
            sf->name = ParseDeclName("function declaration");
        }
        sf->ns = curns;
        sf->qname = ast.QualifiedName(sf->ns, sf->name);
        // A coroutine's name is its frame's type as well (DeclareFrame).
        if (sf->iscoro)
            if (auto n = ast.FindNS(sf->ns); n && n->TypeNameExists(sf->name)) {
                auto other = n->structmap.find(sf->name);
                Error(other != n->structmap.end() && other->second->coro
                          ? cat("coro fn ", QualifiedStr(sf->ns, sf->name), " is already "
                                "declared: a coroutine's name is its frame's type, so it has no "
                                "overloads")
                          : cat("coro fn ", QualifiedStr(sf->ns, sf->name), " declares a type "
                                "of its name, its frame, and that type name is already declared"));
            }
        // A top-level function's header recovers from its errors: the
        // function stands, with no body (SFunction::brokensig). A nested one
        // is lost with the statement it is, as the block recovers.
        auto header = [&](Ast::DeclMark *kept) {
            ParseGenerics(sf->generics, kept,
                          !sf->iscoro && !sf->isextern && !sf->isexport && !sf->isthread);
            if (lex.tok == T_LPAREN) Role(R_LIST);
            Expect(T_LPAREN, "function declaration");
            // Stage 32D: Detect irrefutable destructuring parameter (`Point { x, y }`, `Shape.Rect { w, h }`,
            // `Kr(v)`, `.{ a, b }`, `[a, b]`, `&Point { x, y }`) or anonymous Case-Fn unit variant (`Shape.Dot`).
            while (lex.tok != T_RPAREN) {
                Param p;
                if (lex.tok == T_HASH) { string_view pdoc; ParseNotes(p.notes, pdoc); }
                p.isvar = IsNext(T_VAR);
                p.line = CurLine();
                bool is_pat_param = !sf->isextern && LooksLikePatHeader(true, true);
                if (is_pat_param) {
                    if (lex.tok == T_BITAND) { Role(R_UNARY); lex.Next(); p.pat_byref = true; }
                    auto rp = ParseRPat(false, false);
                    p.name = ast.Intern(cat("__pm_p", ++pm_syn_seq));
                    if (rp->kind == RP_VARIANT && !rp->type_name.empty()) {
                        // Case-Function header: `Shape.Rect { w, h }` or bare `Shape.Dot`!
                        auto adt = NewUnresolvedType(rp->type_name, rp->line);
                        auto vt = ast.NewType(TY_VARIANT, rp->line);
                        vt->var = ast.NewDetail<TypeVariant>();
                        vt->var->adt = adt;
                        vt->var->name = rp->name;
                        p.type = p.pat_byref ? ast.RefTo(vt, rp->line) : vt;
                        p.pat_inferred_type = true;
                        if (rp->subs.empty()) {
                            p.anon_unit_param = true;
                        } else {
                            p.pat = rp->subs[0];
                        }
                    } else if (rp->kind == RP_STRUCT && !rp->type_name.empty()) {
                        p.pat = rp;
                        if (IsNext(T_COLON)) {
                            p.isdistinct = AtDistinct();
                            if (p.isdistinct) lex.Next();
                            p.type = ParseType();
                        } else {
                            auto nt = NewUnresolvedType(rp->type_name, rp->line);
                            p.type = p.pat_byref ? ast.RefTo(nt, rp->line) : nt;
                            p.pat_inferred_type = true;
                        }
                    } else if (rp->kind == RP_NEWTYP) {
                        p.pat = rp;
                        if (IsNext(T_COLON)) {
                            p.isdistinct = AtDistinct();
                            if (p.isdistinct) lex.Next();
                            p.type = ParseType();
                        } else {
                            auto nt = NewUnresolvedType(rp->name, rp->line);
                            p.type = p.pat_byref ? ast.RefTo(nt, rp->line) : nt;
                            p.pat_inferred_type = true;
                        }
                    } else {
                        p.pat = rp;
                        if (IsNext(T_COLON)) {
                            p.isdistinct = AtDistinct();
                            if (p.isdistinct) lex.Next();
                            p.type = ParseType();
                        }
                    }
                } else {
                    p.name = ExpectIdent("parameter list");
                    for (auto &g : sf->generics)
                        if (g.integer && g.name == p.name)
                            Error(cat("parameter ", p.name, " shadows an integer generic parameter"));
                    for (auto &prev : sf->params)
                        if (prev.name == p.name) Error(cat("duplicate parameter name: ", p.name));
                    if (IsNext(T_COLON)) {
                        p.isdistinct = AtDistinct();
                        if (p.isdistinct) lex.Next();
                        p.type = ParseType();
                    }
                }
                if (sf->iscoro && !p.type)
                    Error(cat("coro fn parameter ", p.name, " needs a type: the parameters are "
                              "the fields of the coroutine's frame"));
                if (IsNext(T_ASSIGN)) {
                    // A default is a value of the parameter's type (§7.1), which
                    // an untyped parameter has only from an argument.
                    if (!p.type)
                        Error(cat("parameter ", p.name, " has a default but no type: an untyped "
                                  "parameter takes its type from its argument (§7.1)"));
                    if (sf->isthread)
                        Error(cat("thread_fn parameter ", p.name, " cannot have a default: "
                                  "thread_spawn passes every argument (§11.2)"));
                    p.defaultval = ParseExpr();
                } else if (!sf->params.empty() && sf->params.back().defaultval) {
                    Error(cat("parameter ", p.name, " needs a default: only trailing parameters "
                              "have defaults, and ", sf->params.back().name,
                              " before it has one (§7.1)"));
                }
                sf->params.push_back(p);
                KeepMember(kept);
                if (!IsNext(T_COMMA)) break;
            }
            Expect(T_RPAREN, "function declaration");
            if (IsNext(T_ARROW)) {
                // Declaration headers take a bare comma-separated return type list.
                sf->has_rets = true;
                for (;;) {
                    auto name = ParseResultName(sf);
                    sf->rets.push_back(ParseType());
                    sf->retnames.push_back(name);
                    KeepMember(kept);
                    if (!IsNext(T_COMMA)) break;
                }
            }
            if (sf->iscoro) {
                // `yield Y`: what each yield hands the resumer. `resume X`:
                // what each resume passes, the value of a yield (§7.16).
                if (lex.tok == T_IDENT && lex.attr == "yield") {
                    lex.Next();
                    sf->yieldtype = ParseType();
                    KeepMember(kept);
                }
                if (lex.tok == T_IDENT && lex.attr == "resume") {
                    lex.Next();
                    sf->resumetype = ParseType();
                    KeepMember(kept);
                }
                if (lex.tok == T_IDENT && lex.attr == "yield")
                    Error("a coro fn's yield type is written before its resume type");
            }
            // Dual-system contract bridge (Hazard #1):
            //  * Upstream BCE clauses (`sf->clause` / `sf->promise`) handle linear
            //    integer/length comparisons joined by `&&` (plus all named-result `ensures`).
            //  * Gfork Z3 contracts (`sf->requires_` / `sf->ensures_`) handle `extern fn`
            //    contracts, implicit `result`, `old(...)`, scalar/struct ref params,
            //    fields, booleans/`||`/`!`, floats, calls, and `const requires`.
            auto expr_uses_ident = [](Node *root, string_view target) {
                bool found = false;
                function<void(Node *)> w = [&](Node *n) {
                    if (!n || found) return;
                    if (auto id = Is<Ident>(n); id && id->name == target) { found = true; return; }
                    n->Children(w);
                };
                w(root);
                return found;
            };
            auto is_scalar_ref_param = [&](string_view nm) {
                for (auto &p : sf->params)
                    if (p.name == nm)
                        return p.type && p.type->kind == TY_REF && p.type->ref && p.type->ref->sub &&
                               p.type->ref->sub->kind != TY_ARRAY;
                return false;
            };
            auto has_param_named = [&](string_view nm) {
                for (auto &p : sf->params) if (p.name == nm) return true;
                return false;
            };
            auto is_const_global = [&](string_view nm) {
                auto check_vd = [&](const VarDecl *g) {
                    if (!g || g->isvar) return false;
                    for (auto &n : g->names) if (n == nm) return true;
                    return false;
                };
                for (auto g : ast.globals) if (check_vd(g)) return true;
                if (top_block)
                    for (auto s : top_block->stmts)
                        if (auto g = Is<VarDecl>(s); check_vd(g)) return true;
                return false;
            };
            auto is_bce_promise_ident = [&](string_view nm) {
                for (auto &p : sf->params) {
                    if (p.name != nm) continue;
                    if (p.isvar) return false;
                    if (p.type && p.type->kind == TY_REF && p.type->ref && p.type->ref->sub &&
                        p.type->ref->sub->kind != TY_ARRAY)
                        return false;
                    if (p.type && p.type->kind == TY_ARRAY && p.type->arr &&
                        p.type->arr->akind != A_FIXED)
                        return false;
                    return true;
                }
                // Non-param identifier: allow known immutable (`let`/`const`) globals
                // (e.g. `W * H`), route mutable `var` globals to Gfork Z3 `sf->ensures_`.
                return is_const_global(nm);
            };
            function<bool(Node *, bool)> is_bce_operand = [&](Node *n, bool promise_only) -> bool {
                if (!n) return false;
                if (Is<IntLit>(n)) return true;
                if (auto id = Is<Ident>(n))
                    return promise_only ? is_bce_promise_ident(id->name) : !is_scalar_ref_param(id->name);
                if (auto d = Is<Dot>(n)) {
                    if (d->name != "len") return false;
                    if (promise_only) {
                        auto oid = Is<Ident>(d->obj);
                        return oid && is_bce_promise_ident(oid->name);
                    }
                    Node *cur = d->obj;
                    while (auto dd = Is<Dot>(cur)) cur = dd->obj;
                    return Is<Ident>(cur) != nullptr;
                }
                if (auto u = Is<Unary>(n); u && u->op == T_MINUS) return is_bce_operand(u->child, promise_only);
                if (auto ac = Is<AsCast>(n)) return is_bce_operand(ac->child, promise_only);
                if (auto b = Is<Binary>(n)) {
                    switch (b->op) {
                        case T_PLUS: case T_MINUS: case T_MUL: case T_DIV: case T_MOD:
                        case T_BITAND: case T_SHL: case T_SHR:
                            return is_bce_operand(b->left, promise_only) && is_bce_operand(b->right, promise_only);
                        default: return false;
                    }
                }
                return false;
            };
            function<bool(Node *, bool)> is_bce_cond = [&](Node *n, bool promise_only) -> bool {
                if (!n) return false;
                auto b = Is<Binary>(n);
                if (!b) return false;
                if (b->op == T_ANDAND)
                    return is_bce_cond(b->left, promise_only) && is_bce_cond(b->right, promise_only);
                switch (b->op) {
                    case T_LT: case T_LTEQ: case T_GT: case T_GTEQ: case T_EQ: case T_NEQ:
                        return is_bce_operand(b->left, promise_only) && is_bce_operand(b->right, promise_only);
                    default: return false;
                }
            };
            string_view clause_src;
            auto parse_clauses = [&]() {
                while (AtClause()) {
                    if (lex.tok == T_CONST || lex.tok == T_HASH) {
                        sf->const_requires.push_back(ParseConstRequiresClause());
                        continue;
                    }
                    auto req = lex.attr == "requires";
                    auto word = req ? "requires" : "ensures";
                    auto a = req ? "a requires clause" : "an ensures clause";
                    auto section = req ? " (§7.17)" : " (§7.18)";
                    if (sf->iscoro)
                        Error(cat("coro fn cannot have ", a, ": no call ",
                                  req ? "runs its body" : "waits for its return", section));
                    if (sf->isextern && !req && sf->HasNamedResult())
                        Error("extern fn cannot have an ensures clause: it has no body to prove it in (§7.18)");
                    if (req && sf->promise)
                        Error("a function's requires clause is written before its ensures clause (§7.18)");
                    Role(R_UNARY);
                    lex.Next();
                    if (lex.tok == T_LCURLY)
                        Error(cat(word, " is followed by the condition every ",
                                  req ? "call meets" : "return establishes", section));
                    auto from = lex.attr.data();
                    size_t olds_before = sf->olds.size();
                    auto saved_ts = in_type_size;
                    in_type_size = true;
                    oldsink = req ? nullptr : &sf->olds;
                    Node *clause = nullptr;
                    try { clause = ParseScrutinee(); } catch (...) { oldsink = nullptr; in_type_size = saved_ts; throw; }
                    oldsink = nullptr;
                    in_type_size = saved_ts;
                    auto src = string_view(from, lex.prevend - from);
                    if (lex.tok == T_ASSIGN && !sf->isextern) {
                        // Distinguish expression-bodied functions (`requires cond = expr;`) from
                        // accidental assignment inside a clause (`requires n = 1 { ... }`).
                        auto is_expr_body = [&]() -> bool {
                            auto is_cont = [](TType t) {
                                return t == T_ELSE || t == T_PLUS || t == T_MINUS ||
                                       t == T_MUL || t == T_DIV || t == T_MOD ||
                                       t == T_ANDAND || t == T_OROR || t == T_DOT ||
                                       t == T_EQ || t == T_NEQ || t == T_LT || t == T_LTEQ ||
                                       t == T_GT || t == T_GTEQ || t == T_BITAND || t == T_BITOR ||
                                       t == T_XOR || t == T_SHL || t == T_SHR ||
                                       t == T_AS || t == T_LBRACKET || t == T_LPAREN || t == T_QQ;
                            };
                            auto is_clause_kw = [](const Lexer &l) {
                                return l.tok == T_IDENT && (l.attr == "requires" || l.attr == "ensures");
                            };
                            auto ends_expr_body = [&](const Lexer &l) {
                                return l.tok == T_SEMI || l.tok == T_EOF || l.tok == T_RCURLY ||
                                       (l.NewlineBefore() && l.tok != T_LCURLY && !is_cont(l.tok) && !is_clause_kw(l));
                            };
                            Lexer pk = lex;
                            pk.silent = true;
                            pk.Next();
                            int pdepth = 0, bdepth = 0, cdepth = 0;
                            bool saw_tok = false;
                            bool expr_brace_ctx = (pk.tok == T_IF || pk.tok == T_MATCH || pk.tok == T_LCURLY);
                            TType prev_tok = T_EOF;
                            for (int guard = 0; guard < 4096 && pk.tok != T_EOF; guard++) {
                                if (saw_tok && pdepth == 0 && bdepth == 0 && cdepth == 0 &&
                                    pk.NewlineBefore() && pk.tok != T_LCURLY && !is_cont(pk.tok) && !is_clause_kw(pk))
                                    return true;
                                saw_tok = true;
                                if ((pk.tok == T_SEMI || pk.tok == T_RCURLY) &&
                                    pdepth == 0 && bdepth == 0 && cdepth == 0) return true;
                                if (pk.tok == T_LPAREN) pdepth++;
                                else if (pk.tok == T_RPAREN && pdepth > 0) pdepth--;
                                else if (pk.tok == T_LBRACKET) bdepth++;
                                else if (pk.tok == T_RBRACKET && bdepth > 0) bdepth--;
                                else if (pk.tok == T_LCURLY) {
                                    if (pdepth == 0 && bdepth == 0 && cdepth == 0) {
                                        bool is_expr_brace = expr_brace_ctx || prev_tok == T_ELSE;
                                        if (!is_expr_brace) {
                                            // Struct literal: `Type { }`, `Type { .. }`, `Type { field: ... }`.
                                            Lexer inside = pk;
                                            inside.Next();
                                            if (inside.tok == T_RCURLY || inside.tok == T_DOTDOT ||
                                                (inside.tok == T_IDENT && inside.PeekTok() == T_COLON))
                                                is_expr_brace = true;
                                        }
                                        // Skip balanced `{ ... }` and check whether expression ends or continues.
                                        int inner = 1;
                                        pk.Next();
                                        while (inner > 0 && pk.tok != T_EOF && ++guard < 4096) {
                                            if (pk.tok == T_LCURLY) inner++;
                                            else if (pk.tok == T_RCURLY) inner--;
                                            pk.Next();
                                        }
                                        if (pk.tok == T_SEMI) return true;
                                        if (is_cont(pk.tok)) { prev_tok = T_RCURLY; continue; }
                                        return is_expr_brace && ends_expr_body(pk);
                                    }
                                    cdepth++;
                                } else if (pk.tok == T_RCURLY && cdepth > 0) cdepth--;
                                prev_tok = pk.tok;
                                pk.Next();
                            }
                            return saw_tok && pdepth == 0 && bdepth == 0 && cdepth == 0 && pk.tok == T_EOF;
                        };
                        if (!is_expr_body()) Error(cat(a, " compares with ==, not =", section));
                    }
                    if (lex.tok == T_ARROW) Error(cat(a, " follows the function's results", section));
                    if (sf->isextern) {
                        (req ? sf->requires_ : sf->ensures_).push_back(clause);
                        (req ? sf->requires_src : sf->ensures_src).push_back(src);
                    } else if (req) {
                        if (!sf->clause && sf->requires_.empty() && is_bce_cond(clause, false)) {
                            sf->clause = clause;
                            clause_src = src;
                            KeepMember(kept);
                        } else {
                            if (sf->clause) {
                                // Demote prior linear clause to Z3 requires_ with its original source text.
                                sf->requires_.push_back(sf->clause);
                                sf->requires_src.push_back(clause_src);
                                sf->clause = nullptr;
                                clause_src = {};
                            }
                            sf->requires_.push_back(clause);
                            sf->requires_src.push_back(src);
                        }
                    } else {
                        bool used_old = sf->olds.size() > olds_before;
                        bool used_implicit_result = !sf->HasNamedResult() && !has_param_named("result") &&
                                                    expr_uses_ident(clause, "result");
                        if (sf->HasNamedResult()) {
                            if (used_old)
                                Error("old(...) is not supported with a named-result ensures clause yet (use unnamed result)");
                            if (sf->promise)
                                Error("a function has one ensures clause: join its conditions with && (§7.18)");
                            sf->promise = clause;
                            KeepMember(kept);
                        } else if (!used_old && !used_implicit_result && !sf->promise &&
                                   sf->ensures_.empty() && is_bce_cond(clause, true)) {
                            sf->promise = clause;
                            KeepMember(kept);
                        } else {
                            sf->ensures_.push_back(clause);
                            sf->ensures_src.push_back(src);
                        }
                    }
                }
            };
            parse_clauses();
            if (sf->isextern && sf->ispure)
                for (auto &p : sf->params)
                    if (p.type && p.type->kind == TY_REF && !p.type->cq &&
                        !(p.type->ref && p.type->ref->sub && p.type->ref->sub->cq))
                        Error(cat("a pure extern fn takes no reference parameter: ", p.name,
                                  " could be written by C"));
            if (sf->isextern) {
                // The symbol where a body would go: `fn delay(ms: u32) = "SDL_Delay";`.
                if (IsNext(T_ASSIGN)) {
                    if (lex.tok != T_STRLIT)
                        Error("an extern fn's symbol is a string: fn name(...) = \"symbol\"; (§7.10)");
                    if (oldcname)
                        Error(cat("extern fn ", sf->name, " names its symbol twice, as \"", sf->cname,
                                  "\" and \"", lex.sval, "\": write only = \"", lex.sval, "\""));
                    sf->cname = lex.sval;
                    lex.Next();
                } else if (oldcname && !InFetchedPackage()) {
                    ast.Warn(LocOf(oldline),
                             cat("extern \"", sf->cname, "\" fn is deprecated: write the symbol after "
                                 "the signature, extern fn ", sf->name, "(...) = \"", sf->cname,
                                 "\"; (§7.10)"));
                }
                parse_clauses();
                if (!sf->requires_.empty() || !sf->ensures_.empty()) {
                    if (!sf->olds.empty())
                        Error("old(...) is not supported in an extern fn contract");
                    if (!sf->ensures_.empty() && sf->rets.size() > 1)
                        Error("ensures on a function with several results is not supported yet");
                }
                if (sf->cname.empty()) sf->cname = string(sf->name);
                // The runtime entry points that read every stack top through
                // the registry rather than through their arguments.
                sf->readsalltops = sf->cname == "gs_trim_memory";
                sf->takesloc = sf->cname == "gs_slice_pool_place" ||
                               sf->cname == "gs_slice_pool_free" ||
                               sf->cname == "gs_slice_pool_regrow" ||
                               sf->cname == "gs_slice_pool_trim";
                ExpectSemi("extern declaration");
            } else {
                if (!sf->requires_.empty() || !sf->ensures_.empty()) {
                    if (!sf->ensures_.empty() && sf->rets.size() > 1)
                        Error("ensures on a function with several results is not supported yet");
                }
                if (kept && lex.tok != T_LCURLY && lex.tok != T_ASSIGN) {
                    // A missing body is the header's error.
                    Expect(T_LCURLY, "function body");
                }
            }
        };
        // A block's member leaves its errors to the block (ParseExternBlock).
        if (nested || inblock) header(nullptr);
        else ParseMembers(sf->brokensig, -1, startp, [&](Ast::DeclMark &kept) { header(&kept); });
        if (!sf->isextern && !sf->brokensig) {
            if (sf->isexport && sf->cname.empty()) sf->cname = string(sf->name);
            // The enclosing function returns when the body ends, on the
            // throw of an error the declaration is lost to included.
            struct FnScope {
                Parser &p;
                SFunction *saved;
                FnScope(Parser &_p, SFunction *sf) : p(_p), saved(_p.curfn) { p.curfn = sf; }
                ~FnScope() { p.curfn = saved; }
            } fs(*this, sf);
            if (IsNext(T_ASSIGN)) {
                // Single-expression function body (`fn f(x: i64) = x * x` or void `fn g(r) = r.ok()`):
                // always placed in `b->tail` so inferred return types work for non-void expressions
                // while void tails remain valid void functions (`TypeCheck::CheckBody`).
                auto expr = ParseExpr();
                ExpectSemi("function body");
                auto b = New<Block>(expr->line);
                bool ensures_uses_result = false;
                if (sf->rets.empty() && !sf->ensures_.empty()) {
                    for (auto sv : sf->ensures_src) {
                        for (size_t pos = sv.find("result"); pos != string_view::npos; pos = sv.find("result", pos + 6)) {
                            bool lb = pos == 0 || (!isalnum((unsigned char)sv[pos - 1]) && sv[pos - 1] != '_');
                            bool rb = pos + 6 >= sv.size() || (!isalnum((unsigned char)sv[pos + 6]) && sv[pos + 6] != '_');
                            if (lb && rb) { ensures_uses_result = true; break; }
                        }
                        if (ensures_uses_result) break;
                    }
                }
                if (sf->rets.empty() && !sf->ensures_.empty() && !ensures_uses_result) b->stmts.push_back(expr);
                else b->tail = expr;
                sf->body = Finish(b, expr->end);
            } else {
                sf->body = ParseBlockExpr("function body");
            }
            // The contract as checks (C1): requires (both `sf->requires_` & `sf->clause`) at entry
            // after destructuring headers and BEFORE `old(...)` snapshots, ensures at return/tail.
            ApplyFnContractChecks(sf, sf->body);
        }
        sf->end = PrevEnd();
        if (sf->iscoro && !sf->brokensig) DeclareFrame(sf);
        BindGenericNames(firsttype, sf->generics);
        // Only the root file's `fn main` is the program entry; an imported
        // file's main is ignored entirely (§11.1), letting a runnable file
        // double as an importable library.
        // Text a #run emitted is its including file's own, so it may define the entry.
        if (!nested && !(sf->name == "main" && OriginFile() != 0))
            ast.NS(sf->ns).functionmap[sf->name].push_back(sf);
        return Finish(New<FnDecl>(line, sf));
    }

    // `at: ` ahead of a result's type (§7.3).
    SFunction::ResultName ParseResultName(SFunction *sf) {
        if (lex.tok != T_IDENT || lex.PeekTok() != T_COLON) return {};
        SFunction::ResultName r { {}, CurLine() };
        r.name = ExpectIdent("result list");
        for (auto &p : sf->params)
            if (p.name == r.name) Error(cat("result ", r.name, " has the name of a parameter (§7.3)"));
        for (auto &g : sf->generics)
            if (g.name == r.name)
                Error(cat("result ", r.name, " has the name of a generic parameter (§7.3)"));
        for (auto &prev : sf->retnames)
            if (prev.name == r.name) Error(cat("duplicate result name: ", r.name));
        lex.Next();
        return r;
    }

    // The asserts that check sf's linear `clause`, placed at `insert_at` (after destructuring headers, before `__old`).
    size_t RequireAtEntry(SFunction *sf, Block *body, size_t insert_at = 0) {
        vector<Node *> checks;
        EachConjunct(sf->clause, [&](Node *cond) {
            auto c = New<Call>(cond->line, New<Ident>(cond->line, "::assert", curns));
            c->args.push_back(cond);
            c->req = ast.NewRequirement({ sf, cond });
            checks.push_back(Finish(c, cond->end));
        });
        auto &stmts = body->stmts;
        stmts.insert(stmts.begin() + (ptrdiff_t)insert_at, checks.begin(), checks.end());
        if (body->brokenat >= (int)insert_at) body->brokenat += (int)checks.size();
        return checks.size();
    }

    // What a `coro fn` declares beside the function (§7.16):
    // its frame, a struct of the function's name whose fields are the
    // parameters, followed by the state the coroutine keeps (SStruct::coro);
    // and the function a `resume` of such a frame calls, which takes the
    // frame by reference and the resume value, and has the same body.
    void DeclareFrame(SFunction *sf) {
        auto st = new SStruct();
        ast.structs.push_back(st);
        st->name = sf->name;
        st->ns = sf->ns;
        st->qname = sf->qname;
        st->line = sf->line;
        st->end = sf->end;
        st->doc = sf->doc;
        st->coro = sf;
        st->generics = sf->generics;
        for (auto &p : sf->params) {
            Field f;
            f.name = p.name;
            f.line = p.line;
            f.type = p.type;
            f.defaultval = p.defaultval;
            f.isconst = !p.isvar;
            st->fields.push_back(f);
        }
        // The state's type is each instance's own (TypeCheck::GetStructInst).
        Field state;
        state.name = "coro#";
        state.line = sf->line;
        state.type = ast.voidtype;
        state.hidden = true;
        st->fields.push_back(state);
        sf->frame = st;
        auto rf = new SFunction();
        ast.functions.push_back(rf);
        rf->name = sf->name;
        rf->ns = sf->ns;
        rf->qname = sf->qname;
        rf->line = sf->line;
        rf->end = sf->end;
        rf->generics = sf->generics;
        rf->checkfree = sf->checkfree;
        rf->abortfree = sf->abortfree;
        rf->body = sf->body;
        rf->broken = sf->broken;
        rf->coro = sf;
        auto ft = NewUnresolvedType(sf->name, sf->line);
        ft->named->ns = sf->ns;
        for (auto &g : sf->generics) ft->named->args.push_back(NewUnresolvedType(g.name, g.line));
        Param frame;
        frame.name = "frame#";
        frame.line = sf->line;
        frame.type = ast.RefTo(ft, sf->line);
        rf->params.push_back(frame);
        if (sf->resumetype) {
            Param resumed;
            resumed.name = "resumed#";
            resumed.line = sf->line;
            resumed.type = sf->resumetype;
            rf->params.push_back(resumed);
        }
        sf->resumefn = rf;
        if (!sf->rets.empty()) {
            // fn(frame#) -> results {
            //     if frame#.coro#.tag# != DONE { abort("..."); }
            //     return frame#.coro#.result#0, ...;
            // }
            auto xf = new SFunction();
            ast.functions.push_back(xf);
            xf->name = sf->name;
            xf->ns = sf->ns;
            xf->qname = sf->qname;
            xf->line = sf->line;
            xf->end = sf->end;
            xf->generics = sf->generics;
            xf->isinline = true;
            xf->iscororesult = true;
            xf->has_rets = true;
            xf->rets = sf->rets;
            xf->params.push_back(frame);
            auto line = sf->line;
            auto statefield = [&](string_view field) {
                return New<Dot>(line, New<Dot>(line, New<Ident>(line, "frame#", curns), "coro#"),
                                field);
            };
            auto fail = New<Block>(line);
            auto abort = New<Call>(line, New<Ident>(line, "::abort", curns));
            abort->args.push_back(New<StrLit>(
                line, cat("result() of a coroutine that has not finished: coro fn ", sf->qname)));
            fail->stmts.push_back(abort);
            auto body = New<Block>(line);
            body->stmts.push_back(New<IfExpr>(
                line, New<Binary>(line, T_NEQ, statefield("tag#"), New<IntLit>(line, CORO_TAG_DONE)),
                fail, nullptr));
            auto ret = New<Return>(line);
            for (size_t i = 0; i < sf->rets.size(); i++)
                ret->vals.push_back(statefield(ast.Intern(cat("result#", i))));
            body->stmts.push_back(ret);
            xf->body = body;
            sf->resultfn = xf;
        }
        ast.NS(st->ns).structmap[st->name] = st;
    }

    VarDecl *ParseVarDecl(bool isglobal) {
        auto line = CurLine();
        auto doc = lex.doc;
        auto reusable = 0;
        if (IsNext(T_REUSABLE)) {
            reusable = RU_SLOTS;
            if (IsNext(T_LBRACKET)) {
                Expect(T_RBRACKET, "reusable[]");
                reusable = RU_SLICES;
            }
        }
        auto isreduce = AtReduce();
        if (isreduce) lex.Next();
        bool isvar, isconst = false;
        if (IsNext(T_VAR)) isvar = true;
        else if (IsNext(T_LET)) isvar = false;
        else if (IsNext(T_CONST)) { isvar = false; isconst = true; }
        else { Error("let, var or const expected"); }
        if (isreduce && !isvar)
            Error("reduce marks a var, which the iterations of a par for or simd for accumulate "
                  "(§11.3): a let or const is never written");
        if (isreduce && isglobal)
            Error("reduce marks a function's local var (§11.3): a global is never a reduction");
        auto vd = New<VarDecl>(line, isvar);
        vd->isconst = isconst;
        vd->isreduce = isreduce;
        vd->reusable = reusable;
        vd->isglobal = isglobal;
        vd->doc = doc;
        // Stage 32D: Local irrefutable destructuring `let/var Point { x, y } = p`, `.{ a, b }`, `Kr(v)`, `[a, b]`.
        bool is_pat_decl = !isglobal && !isconst && !reusable && LooksLikePatHeader(false, false);
        if (is_pat_decl) {
            vd->pat = ParseRPat(false, false);
            vd->ns = curns;
            if (IsNext(T_COLON)) vd->type = ParseType();
            if (IsNext(T_DOTASSIGN)) vd->byref = true;
            else Expect(T_ASSIGN, "destructuring declaration");
            vd->inits.push_back(ParseExpr());
            return Finish(vd);
        }
        for (;;) {
            vd->names.push_back(isglobal ? ParseDeclName("global declaration")
                                         : ExpectIdent("variable declaration"));
            if (!IsNext(T_COMMA)) break;
        }
        vd->ns = curns;
        if (IsNext(T_COLON)) vd->type = ParseType();
        // `x .= e` declares a reference bound to e, where `x = e` would
        // copy a fixed-size pointee (§3.8).
        if (IsNext(T_DOTASSIGN)) vd->byref = true;
        if (vd->byref || IsNext(T_ASSIGN)) {
            for (;;) {
                vd->inits.push_back(ParseExpr());
                if (!IsNext(T_COMMA)) break;
            }
        }
        if (isglobal) {
            // A var global may leave its initial value to its type (§11.1);
            // a let or const one would keep that value for good.
            if (vd->inits.empty() && !vd->isvar)
                Error("let and const global declarations require an initializer");
            if (vd->names.size() != 1) Error("global declarations declare a single name");
            auto name = vd->names[0];
            auto &ns = ast.NS(vd->ns);
            if (ns.globalmap.count(name))
                Error(cat("global name already declared: ", QualifiedStr(vd->ns, name)));
            ns.globalmap[name] = vd;
            ast.globals.push_back(vd);
        }
        return Finish(vd);
    }

    // ------------------------------------------------------------------
    // Types.

    TypeExpr *ParseType() {
        // `const` qualifies the first reference or slice built on the base
        // type (§9.5): `const u8[:]` is a slice of read-only bytes, `const
        // Foo&` a reference to a read-only Foo, `const (u8[:])&` a reference
        // to a read-only slice value. Where no reference or slice follows,
        // the value's contents are read-only: `const i64[3]`.
        // `linear` qualifies the same one (§5.5):
        // `linear Node&` is a handle, `linear u8[:]` a run, `linear Window` a
        // value that is itself the claim. It comes before `const`.
        auto linearq = AtLinear();
        if (linearq) lex.Next();
        auto constq = IsNext(T_CONST);
        auto t = ParseTypePrimary();
        auto qualify = [&](TypeExpr *n) {
            n->cq = constq;
            n->lq = linearq;
            constq = linearq = false;
        };
        // Postfix type operators, applied left to right.
        for (;;) {
            auto line = CurLine();
            switch (lex.tok) {
                case T_LBRACKET: {
                    lex.Next();
                    if (IsNext(T_COLON)) {
                        Expect(T_RBRACKET, "slice type");
                        auto sl = ast.NewType(TY_SLICE, line);
                        sl->sub = t;
                        qualify(sl);
                        t = sl;
                        continue;
                    }
                    auto a = ast.NewType(TY_ARRAY, line);
                    a->arr = ast.NewDetail<TypeArray>();
                    a->arr->sub = t;
                    if (IsNext(T_RBRACKET)) { a->arr->akind = A_VAR; t = a; continue; }
                    if (IsNext(T_DOTDOT)) {
                        a->arr->akind = A_LIMITED;
                        if (lex.tok != T_RBRACKET) a->arr->sizeexpr = ParseTypeSizeExpr();
                    } else if (lex.tok == T_GT) {
                        Role(R_GLUE);
                        lex.Next();
                        if (lex.tok == T_DOTDOT) Role(R_GLUE);
                        Expect(T_DOTDOT, "resizable array type");
                        if (lex.tok == T_LT) Role(R_GLUE);
                        a->arr->akind = IsNext(T_LT) ? A_GROWSHRINK : A_GROW;
                    } else if (IsPrimTypeToken(lex.tok)) {
                        a->arr->akind = A_VAR;
                        a->arr->lenstorage = ParseLengthStorage("array length type");
                    } else {
                        a->arr->akind = A_FIXED;
                        a->arr->sizeexpr = ParseTypeSizeExpr();
                    }
                    Expect(T_RBRACKET, "array type");
                    t = a;
                    continue;
                }
                case T_BITAND: {
                    Role(R_TYPE_POSTFIX);
                    lex.Next();
                    auto r = ast.NewType(TY_REF, line);
                    r->ref = ast.NewDetail<TypeRef>();
                    r->ref->sub = t;
                    qualify(r);
                    if (lex.tok == T_LT) Role(R_ANGLE_OPEN);
                    if (IsNext(T_LT)) {
                        r->ref->lenstorage = ParseLengthStorage("relative reference width");
                        // `T&<u32 in pool>`: offsets measured from a named
                        // global pool rather than from the field (§3.9).
                        if (IsNext(T_IN)) {
                            r->ref->poolline = CurLine();
                            r->ref->poolname = ParseStorageName("relative reference pool");
                            r->ref->poolns = curns;
                        }
                        ExpectClosingAngle("relative reference width");
                    }
                    t = r;
                    continue;
                }
                case T_QUESTION: {
                    Role(R_TYPE_POSTFIX);
                    lex.Next();
                    if (t->kind == TY_REF) {
                        // T&? is the same type as T?; the reference becomes nullable.
                        if (t->ref->optional) Error("type is already optional");
                        t->ref->optional = true;
                    } else {
                        auto o = ast.NewType(TY_REF, line);
                        o->ref = ast.NewDetail<TypeRef>();
                        o->ref->sub = t;
                        o->ref->optional = true;
                        qualify(o);
                        t = o;
                    }
                    continue;
                }
                case T_QQ:
                    // `??` is the error sugar's token (6.7); after a type it is a second `?`.
                    Error("type is already optional");
                case T_DOTDOT: {
                    Role(R_TYPE_POSTFIX);
                    lex.Next();
                    // Only ADTs have a variable mode; at parse time those are names.
                    if (t->kind != TY_UNRESOLVED)
                        Error("variable mode (..) applies only to ADT type names");
                    if (t->named->varmode) Error("type is already variable-mode");
                    t->named->varmode = true;
                    continue;
                }
                case T_DOT: {
                    lex.Next();
                    auto name = ExpectIdent("variant type");
                    t = ast.VariantOf(t, name, nullptr, line);
                    continue;
                }
                default:
                    if (constq) t = ast.ConstOf(t);
                    if (linearq) t = ast.LinearOf(t);
                    return t;
            }
        }
    }

    // Array length fields and relative reference widths: unsigned storage
    // types and varint only (varint is unsigned-encoded in this position).
    int ParseLengthStorage(const char *context) {
        int s;
        switch (lex.tok) {
            case T_TU8:     s = IS_U8;     break;
            case T_TU16:    s = IS_U16;    break;
            case T_TU32:    s = IS_U32;    break;
            case T_TU64:    s = IS_U64;    break;
            case T_TVARINT: s = IS_VARINT; break;
            default:
                Error(cat("unsigned integer storage type or varint expected in ", context,
                          ", found \'", TokStr(), "\'"));
        }
        lex.Next();
        return s;
    }

    // A constant expression in type position: T[k] sizes, T[..k] capacities.
    Node *ParseTypeSizeExpr() {
        auto sub = Sub();
        auto saved_ts = in_type_size;
        in_type_size = true;
        auto r = ParseExpr();
        in_type_size = saved_ts;
        return r;
    }

    TypeExpr *ParseGenericArg() {
        auto al = CurLine();
        if (lex.tok == T_INTLIT) {
            auto lit = New<IntLit>(al, lex.ival, lex.attr, lex.iuns);
            lex.Next();
            Finish(lit);
            return ast.NewConstValType(lit, nullptr, al);
        }
        if (lex.tok == T_MINUS && lex.PeekTok() == T_INTLIT) {
            lex.Next();
            auto lit = New<IntLit>(al, lex.ival, lex.attr, lex.iuns);
            lex.Next();
            Finish(lit);
            auto u = Finish(New<Unary>(al, T_MINUS, lit));
            return ast.NewConstValType(u, nullptr, al);
        }
        if (lex.tok == T_TRUE || lex.tok == T_FALSE) {
            auto lit = New<BoolLit>(al, lex.tok == T_TRUE);
            lex.Next();
            Finish(lit);
            return ast.NewConstValType(lit, nullptr, al);
        }
        if (lex.tok == T_STRLIT) {
            auto lit = New<StrLit>(al, lex.sval, lex.smultiline);
            lex.Next();
            Finish(lit);
            return ast.NewConstValType(lit, nullptr, al);
        }
        return ParseType();
    }

    TypeExpr *ParseTypePrimary() {
        auto line = CurLine();
        if (IsPrimTypeToken(lex.tok)) {
            auto t = ast.PrimTypeForToken(lex.tok);
            lex.Next();
            auto upto = lex.tok == T_IDENT && lex.attr == "upto";
            if (t->kind == TY_INT && !forbindtype && (lex.tok == T_IN || upto)) {
                // `u32 in a` / `u32 in? a` / `u32 upto a` (spec §3.11).
                if (!IsUnsigned(t->intstorage))
                    Error(cat("an index type is unsigned (u8, u16, u32 or u64), not ",
                              IntStorageName(t->intstorage)));
                lex.Next();
                auto opt = !upto && lex.tok == T_QUESTION;
                if (opt) lex.Next();
                auto it = ast.NewType(TY_INT, line);
                it->intstorage = t->intstorage;
                it->ix = ast.NewDetail<TypeIndex>();
                it->ix->upto = upto;
                it->ix->opt = opt;
                it->ix->line = CurLine();
                it->ix->name = ParseStorageName(upto ? "bound type" : "index type");
                it->ix->ns = curns;
                // It takes no postfix: `u32 in nodes[>..]` would read as an
                // index into `nodes[>..]`.
                if (lex.tok == T_LBRACKET || lex.tok == T_BITAND || lex.tok == T_QUESTION ||
                    lex.tok == T_DOTDOT || lex.tok == T_DOT)
                    Error(cat("an index type takes no postfix: parenthesize it, as in (",
                              IntStorageName(it->intstorage),
                              upto ? " upto " : opt ? " in? " : " in ", it->ix->name, ")",
                              TokStr()));
                return it;
            }
            return t;
        }
        switch (lex.tok) {
            case T_IDENT: case T_COLONCOLON: {
                string_view written;
                auto t = NewUnresolvedType(ParseQualifiedName("type", &written), line);
                t->named->written = written;
                if (lex.tok == T_LT) Role(R_ANGLE_OPEN);
                if (IsNext(T_LT)) {
                    for (;;) {
                        t->named->args.push_back(ParseGenericArg());
                        if (!IsNext(T_COMMA)) break;
                        if (lex.tok == T_GT || lex.tok == T_SHR) break;
                    }
                    ExpectClosingAngle("type argument list");
                }
                return t;
            }
            case T_STRUCT: {
                // Inline anonymous structural record type: `struct { id: i64, name: const u8[:] }` (Phase 27C P1).
                lex.Next();
                auto st = new SStruct();
                st->isanon = true;
                st->ns = curns;
                st->name = ast.Intern(cat("__anon_t", ast.structs.size()));
                st->qname = st->name;
                st->line = line;
                ast.structs.push_back(st);
                if (lex.tok == T_LCURLY) Role(R_LIST);
                Expect(T_LCURLY, "structural record type");
                ParseFieldList(st->fields, "structural record type", nullptr);
                for (auto &f : st->fields) {
                    if (f.ispad || f.isconst || f.defaultval || !f.notes.empty())
                        Error("anonymous structural record type `struct { ... }` only allows plain `name: Type` fields");
                }
                Expect(T_RCURLY, "structural record type");
                return ast.StructOf(st, {}, line);
            }
            case T_FN: {
                lex.Next();
                auto t = ast.NewType(TY_FN, line);
                t->fn = ast.NewDetail<TypeFn>();
                if (lex.tok == T_LPAREN) Role(R_LIST);
                if (IsNext(T_LPAREN)) {
                    t->fn->has_sig = true;
                    while (lex.tok != T_RPAREN) {
                        t->fn->args.push_back(ParseType());
                        if (!IsNext(T_COMMA)) break;
                    }
                    Expect(T_RPAREN, "function type");
                    if (IsNext(T_ARROW)) {
                        // Multiple return types in a function *type* need parens.
                        if (lex.tok == T_LPAREN) Role(R_LIST);
                        if (IsNext(T_LPAREN)) {
                            while (lex.tok != T_RPAREN) {
                                t->fn->rets.push_back(ParseType());
                                if (!IsNext(T_COMMA)) break;
                            }
                            Expect(T_RPAREN, "function type return list");
                        } else {
                            t->fn->rets.push_back(ParseType());
                        }
                    }
                }
                return t;
            }
            case T_LPAREN: {
                // Grouping, e.g. (Sexp..&<varint>)[varint].
                lex.Next();
                auto forbind = forbindtype;
                forbindtype = false;
                auto t = ParseType();
                forbindtype = forbind;
                Expect(T_RPAREN, "parenthesized type");
                return t;
            }
            default:
                Error(cat("type expected, found \'", TokStr(), "\'"));
        }
    }

    // ------------------------------------------------------------------
    // Expressions.

    // The expression state a construct parses its parts in: whether a name
    // may be followed by a struct literal or trailing block (no_struct_lit
    // says not), and whether the parts are on a statement's spine
    // (stmt_level). Operands, arguments and bracketed positions leave the
    // spine, so a block-ended construct inside them does not end the
    // statement. The enclosing state returns when the guard ends, on the
    // throw of an error a tentative parse backtracks over included.
    struct Context {
        Parser &p;
        bool nsl, sl, se;
        Context(Parser &_p, bool nostructlit, bool onspine)
            : p(_p), nsl(_p.no_struct_lit), sl(_p.stmt_level), se(_p.stmt_ended) {
            p.no_struct_lit = nostructlit;
            p.stmt_level = onspine;
            p.stmt_ended = false;
        }
        ~Context() {
            p.no_struct_lit = nsl;
            p.stmt_level = sl;
            p.stmt_ended = se;
        }
    };
    // An operand, argument or bracketed position: off the spine, struct
    // literals allowed unless the position says otherwise.
    Context Sub(bool nostructlit = false) { return Context(*this, nostructlit, false); }

    // `yield`, `yield e`, and either with `as V` or `as (V1, V2)` after it
    // (§7.16). The value is a whole expression, as a return's
    // is, so a yield inside a larger one is written in parentheses.
    Node *ParseYield() {
        auto line = CurLine();
        Role(R_UNARY);
        lex.Next();
        auto sub = Sub(no_struct_lit);
        Node *val = nullptr;
        if (!lex.NewlineBefore()) {
            switch (lex.tok) {
                case T_SEMI: case T_RCURLY: case T_RPAREN: case T_RBRACKET: case T_COMMA: case T_AS:
                    break;
                default: {
                    YieldValue yv(*this, true);
                    val = ParseExpr();
                }
            }
        }
        auto y = New<Yield>(line, val);
        if (IsNext(T_AS)) {
            y->hasas = true;
            auto name = [&]() {
                auto l = CurLine();
                if (lex.tok != T_IDENT)
                    Error(cat("after a yield's value, `as` names the variants the yield accepts "
                              "as its answer (§7.16), and \'", TokStr(), "\' is not "
                              "one; a cast of the value is written yield (e as T)"));
                y->as.push_back({ ExpectIdent("the variants a yield accepts"), l });
            };
            if (lex.tok == T_LPAREN) {
                Role(R_LIST);
                lex.Next();
                for (;;) {
                    name();
                    if (!IsNext(T_COMMA) || lex.tok == T_RPAREN) break;
                }
                Expect(T_RPAREN, "the variants a yield accepts");
            } else {
                name();
            }
        }
        return Finish(y);
    }

    Node *ParseExpr() {
        auto line = CurLine();
        if (AtYield()) return ParseYield();
        // `par for`, `simd for`, `par simd for` (§11.3); `par` is a name
        // anywhere else.
        auto par = 0;
        if (lex.tok == T_IDENT && lex.attr == "par" &&
            (lex.PeekTok() == T_FOR || lex.PeekTok() == T_SIMD)) {
            lex.Next();
            par |= PF_PAR;
        }
        if (lex.tok == T_SIMD && (par || lex.PeekTok() == T_FOR)) {
            lex.Next();
            par |= PF_SIMD;
            if (lex.tok != T_FOR) Error("simd before a loop starts a `simd for`: for expected");
        }
        if (par) {
            auto e = ParseFor(par);
            if (stmt_level) stmt_ended = true;
            return e;
        }
        if (stmt_level && (lex.tok == T_HASH || lex.tok == T_CONST) && lex.PeekTok() == T_IF) {
            auto e = ParseConstIf(false);
            stmt_ended = true;
            return e;
        }
        switch (lex.tok) {
            case T_IF: {
                auto e = ParseIf();
                if (stmt_level) stmt_ended = true;
                return e;
            }
            case T_MATCH: {
                auto e = ParseMatch();
                if (stmt_level) stmt_ended = true;
                return e;
            }
            case T_BLOCK: {
                lex.Next();
                auto e = Finish(New<EarlyBlock>(line, ParseBlockExpr("block expression")));
                if (stmt_level) stmt_ended = true;
                return e;
            }
            case T_LCURLY: {
                // A bare block as an expression -- a match arm of several
                // statements, say -- is an ordinary scope, not a `break`
                // target: `break` inside it still leaves the enclosing loop.
                auto e = ParseBlockExpr("block");
                if (stmt_level) stmt_ended = true;
                return e;
            }
            case T_WHILE: {
                lex.Next();
                auto saved_gc = in_guard_cond;
                in_guard_cond = false;
                Node *cond = nullptr;
                try { cond = ParseScrutinee(); } catch (...) { in_guard_cond = saved_gc; throw; }
                in_guard_cond = saved_gc;
                auto e = Finish(New<While>(line, cond, ParseLoopBody("while body")));
                if (stmt_level) stmt_ended = true;
                return e;
            }
            case T_LOOP: {
                lex.Next();
                auto e = Finish(New<LoopExpr>(line, ParseLoopBody("loop body")));
                if (stmt_level) stmt_ended = true;
                return e;
            }
            case T_FOR: {
                auto e = ParseFor();
                if (stmt_level) stmt_ended = true;
                return e;
            }
            case T_GUARD:
                Error("guard is a statement: it guards the rest of the block it is in");
            case T_DEFER:
                Error("defer is a statement: it runs its body when the block it is in ends");
            case T_RETURN: {
                lex.Next();
                auto sub = Sub(no_struct_lit);
                auto r = New<Return>(line);
                if (lex.tok != T_SEMI && lex.tok != T_RCURLY && !lex.NewlineBefore() && !AtReturnFrom()) {
                    for (;;) {
                        r->vals.push_back(ParseExpr());
                        if (!IsNext(T_COMMA)) break;
                    }
                }
                if (AtReturnFrom()) {
                    lex.Next();
                    r->from = ParseQualifiedName("return from");
                    r->ns = curns;
                }
                if (curfn && !curfn->ensures_.empty()) return EnsureReturn(r, line);
                return Finish(r);
            }
            case T_BREAK: {
                lex.Next();
                auto sub = Sub(no_struct_lit);
                auto val = (lex.tok != T_SEMI && lex.tok != T_RCURLY && !lex.NewlineBefore())
                               ? ParseExpr() : nullptr;
                return Finish(New<Break>(line, val));
            }
            case T_CONTINUE:
                lex.Next();
                return Finish(New<Continue>(line));
            default:
                return ParseBinary(1);
        }
    }

    // Scrutinee positions (if/while/for/match/guard headers) disallow struct
    // literals and trailing blocks so the following `{` reads as the body.
    Node *ParseScrutinee() {
        auto sub = Sub(true);
        YieldValue yv(*this, false);
        return ParseExpr();
    }

    Node *ParseIf() {
        auto line = CurLine();
        lex.Next();
        auto saved_gc = in_guard_cond;
        in_guard_cond = false;
        Node *cond = nullptr;
        try { cond = ParseScrutinee(); } catch (...) { in_guard_cond = saved_gc; throw; }
        in_guard_cond = saved_gc;
        auto thenb = ParseBlockExpr("if body");
        Node *elseb = nullptr;
        if (IsNext(T_ELSE))
            elseb = lex.tok == T_IF ? ParseIf() : ParseBlockExpr("else body");
        return Finish(New<IfExpr>(line, cond, thenb, elseb));
    }

    Node *ParseFor(int par = 0) {
        auto line = CurLine();
        lex.Next();
        if (lex.tok == T_BITAND) Role(R_UNARY);
        auto top_byref = IsNext(T_BITAND);
        // Stage 32D: `for [&]Point { x, y }[, i] in pts`, `for .{ a, b } in rows`, `for [a, b] in pairs`.
        RPat *fpat = nullptr;
        string_view var;
        bool loop_byref = top_byref;
        if (LooksLikePatHeader(false, false)) {
            fpat = ParseRPat(false, false);
            var = ast.Intern(cat("__pm_for_", ++pm_syn_seq));
            if (RPatHasByRef(fpat)) loop_byref = true;
        } else {
            var = ExpectIdent("for binding");
        }
        TypeExpr *vartype = nullptr, *idxtype = nullptr;
        string_view idxvar;
        {
            // Restored on the throw of an error a tentative parse backtracks over too.
            struct Scope {
                bool &f, saved;
                Scope(bool &_f) : f(_f), saved(_f) { f = true; }
                ~Scope() { f = saved; }
            } fs(forbindtype);
            if (IsNext(T_COLON)) vartype = ParseType();
            if (IsNext(T_COMMA)) {
                idxvar = ExpectIdent("for index binding");
                if (IsNext(T_COLON)) idxtype = ParseType();
            }
        }
        Expect(T_IN, "for statement");
        Node *iter;
        {
            auto sub = Sub(true);
            iter = ParseExpr();
            if (IsNext(T_DOTDOT)) iter = Finish(New<RangeExpr>(line, iter, ParseExpr()));
        }
        auto f = New<ForLoop>(line, loop_byref, var, idxvar, iter, ParseLoopBody("for body"));
        f->pat = fpat;
        if (fpat && f->body) {
            auto vd = New<VarDecl>(line, false);
            vd->pat = fpat;
            vd->byref = top_byref;
            vd->synthetic_header = true;
            vd->ns = curns;
            vd->inits.push_back(Finish(New<Ident>(line, var, curns)));
            f->body->stmts.insert(f->body->stmts.begin(), Finish(vd));
        }
        f->vartype = vartype;
        f->idxtype = idxtype;
        f->par = par;
        return Finish(f);
    }

    Node *ParseMatch() {
        auto line = CurLine();
        lex.Next();
        string_view exp_name;
        vector<Node *> exp_args;
        Node *first_sc = nullptr;
        vector<Node *> extra_sc;
        if (lex.tok == T_HASH) {
            // Stage 32D: `#match_expansion`: `match #name(scrutinee[, args...]) { ... }`
            lex.Next();
            exp_name = ParseQualifiedName("match expansion");
            Expect(T_LPAREN, "match expansion");
            first_sc = ParseExpr();
            while (IsNext(T_COMMA)) exp_args.push_back(ParseExpr());
            Expect(T_RPAREN, "match expansion");
        } else {
            first_sc = ParseScrutinee();
            while (IsNext(T_COMMA)) extra_sc.push_back(ParseScrutinee());
        }
        auto m = New<MatchExpr>(line, first_sc);
        m->extra_scrutinees = std::move(extra_sc);
        m->expansion_name = exp_name;
        m->expansion_args = std::move(exp_args);
        auto open = lex.attr.data();
        Expect(T_LCURLY, "match expression");
        bool any_comma = false;
        ParseArms(m->arms, 1 + m->extra_scrutinees.size(), &any_comma);
        if (ArmsTakeComma(m->arms) && (any_comma || m->arms.size() <= 1)) RoleAt(open, R_LIST);
        Expect(T_RCURLY, "match expression");
        if (m->arms.empty()) Error("match must have at least one arm");
        // Stage 32D: Jai-style `#match_expansion`: run comptime expander and splice `#body(i)` inline!
        if (!m->expansion_name.empty() && ast.comptime && !tentative) {
            auto esc = [](const string &raw) {
                string out = "\"";
                for (size_t i = 0; i < raw.size(); i++) {
                    unsigned char c = (unsigned char)raw[i];
                    if (c == '\\') out += "\\\\";
                    else if (c == '"') out += "\\\"";
                    else if (c == '$' && i + 1 < raw.size() && raw[i + 1] == '{') out += "$$";
                    else if (c == '\n') out += "\\n";
                    else if (c == '\r') out += "\\r";
                    else if (c == '\t') out += "\\t";
                    else if (c == 0) out += "\\0";
                    else out.push_back((char)c);
                }
                out.push_back('"');
                return out;
            };
            string sc_src;
            m->scrutinee->Dump(sc_src, 0);
            string call_src = cat(m->expansion_name, "(", esc(sc_src), ", [");
            vector<Node *> arm_bodies;
            for (size_t i = 0; i < m->arms.size(); i++) {
                if (!m->arms[i].body || m->arms[i].expansion)
                    Error("#match_expansion does not support const for/const if arms");
                if (i) call_src += ", ";
                string ps;
                DumpPattern(ps, m->arms[i].pat, 0);
                if (m->arms[i].guard) {
                    ps += " if ";
                    m->arms[i].guard->Dump(ps, 0);
                }
                call_src += esc(ps);
                arm_bodies.push_back(m->arms[i].body);
            }
            call_src += "]";
            for (auto a : m->expansion_args) {
                string as;
                a->Dump(as, 0);
                Append(call_src, ", ", esc(as));
            }
            call_src += ")";
            Ast::ComptimeRequest rq;
            rq.file = lex.filename;
            rq.line = line;
            rq.call = call_src;
            rq.value = false;
            rq.nth = ++runs;
            string ename, emitted;
            if (RunProgram(rq, line, ename, emitted)) {
                auto saved_bodies = pm_exp_bodies;
                pm_exp_bodies = &arm_bodies;
                Node *exp_node = nullptr;
                try {
                    ParseEmitted(ename, std::move(emitted), line, [&] {
                        exp_node = ParseExpr();
                    });
                } catch (...) {
                    pm_exp_bodies = saved_bodies;
                    throw;
                }
                pm_exp_bodies = saved_bodies;
                m->lowered = exp_node;
            }
        }
        return Finish(m);
    }

    // A match's arms up to its `}`: `pattern => expr`, or a `const for` or
    // `const if` whose fragments are arms, separated by commas, a last comma
    // optional.
    void ParseArms(vector<MatchArm> &arms, size_t nscrut = 1, bool *any_comma = nullptr) {
        auto sub = Sub();
        YieldValue yv(*this, false);
        while (lex.tok != T_RCURLY) {
            MatchArm arm;
            if ((lex.tok == T_CONST || lex.tok == T_HASH) && lex.PeekTok() == T_FOR) {
                arm.expansion = ParseConstFor(false, true);
            } else if ((lex.tok == T_CONST || lex.tok == T_HASH) && lex.PeekTok() == T_IF) {
                arm.expansion = ParseConstIf(false, true);
            } else {
                arm.pat = ParsePattern(nscrut);
                if (IsNext(T_IF)) arm.guard = ParseExpr();
                Expect(T_FATARROW, "match arm");
                MatchArmScope ma(*this, true);
                arm.body = ParseExpr();
            }
            arms.push_back(arm);
            if (IsNext(T_COMMA)) {
                if (any_comma) *any_comma = true;
            } else {
                if (lex.tok == T_RCURLY || !lex.NewlineBefore()) break;
                if (lex.prevtokstart) RoleAt(lex.prevtokstart, R_ASI_END);
            }
        }
    }

    // Whether a comma may follow the last arm: not where it ends in a
    // `return` without `from`, whose values a comma would continue, or a
    // `break` with no value, which would take what follows the comma as its
    // value; a `break`'s value ends the arm as the arm would.
    bool ArmsTakeComma(const vector<MatchArm> &arms) {
        if (arms.empty() || !arms.back().body) return true;
        for (auto n = arms.back().body;;) {
            if (auto b = Is<Break>(n)) {
                if (!b->val) return false;
                n = b->val;
                continue;
            }
            if (auto r = Is<Return>(n)) return !r->from.empty();
            return true;
        }
    }

    // Stage 32D: Returns true if a string literal contains a complex `${pat: ext}` hole
    // (nested pattern or non-builtin extractor) that needs recursive `RPat` parsing/lowering.
    static bool IsBuiltinStrCapType(string_view t) {
        return t == "i64" || t == "u64" || t == "i32" || t == "u32" ||
               t == "i16" || t == "u16" || t == "i8" || t == "u8" || t == "bool";
    }
    static bool IsSimpleIntRangeSpec(string_view t) {
        auto p = t.find("..");
        if (p == string_view::npos) return false;
        auto lo = t.substr(0, p);
        auto hi = t.substr(p + (p + 2 < t.size() && t[p + 2] == '=' ? 3 : 2));
        auto is_int = [](string_view s) {
            while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
            while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
            if (s.empty()) return false;
            size_t i = (s[0] == '-' ? 1 : 0);
            if (i >= s.size()) return false;
            for (; i < s.size(); i++) if (s[i] < '0' || s[i] > '9') return false;
            return true;
        };
        return is_int(lo) && is_int(hi);
    }
    static size_t ScanPatHoleEnd(const string &raw, size_t start) {
        size_t depth = 1, j = start;
        char quote = 0;
        while (j < raw.size() && depth > 0) {
            char c = raw[j];
            if (quote) {
                if (c == '\\' && j + 1 < raw.size()) { j += 2; continue; }
                if (c == quote) quote = 0;
                j++;
                continue;
            }
            if (c == '"' || c == '\'') { quote = c; j++; continue; }
            if (c == '{') depth++;
            else if (c == '}') depth--;
            if (depth > 0) j++;
        }
        return depth == 0 ? j : string::npos;
    }

    static bool StrLitNeedsRichPat(const string &raw) {
        for (size_t i = 0; i < raw.size(); ) {
            if (raw[i] == '$' && i + 2 < raw.size() && raw[i + 1] == '$' && raw[i + 2] == '{') { i += 3; continue; }
            if (raw[i] == '$' && i + 1 < raw.size() && raw[i + 1] == '$') { i += 2; continue; }
            if (raw[i] == '$' && i + 1 < raw.size() && raw[i + 1] == '{') {
                size_t j = ScanPatHoleEnd(raw, i + 2);
                if (j == string::npos) return false;
                string_view hole(raw.data() + i + 2, j - (i + 2));
                // Check if hole is plain `name`, `_`, `name: builtin_type`, or `name: lo..=hi`.
                auto trim = [](string_view s) {
                    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
                    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
                    return s;
                };
                auto is_ident = [](string_view s) {
                    if (s.empty()) return false;
                    auto c0 = s[0];
                    if (!((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_')) return false;
                    for (size_t k = 1; k < s.size(); k++) {
                        auto c = s[k];
                        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'))
                            return false;
                    }
                    return true;
                };
                auto colon = hole.find(':');
                if (colon == string_view::npos) {
                    if (!is_ident(trim(hole))) return true;
                } else {
                    auto lhs = trim(hole.substr(0, colon));
                    auto rhs = trim(hole.substr(colon + 1));
                    if (!is_ident(lhs)) return true;
                    if (!IsBuiltinStrCapType(rhs) && !IsSimpleIntRangeSpec(rhs)) return true;
                }
                i = j + 1;
                continue;
            }
            i++;
        }
        return false;
    }

    void ParseRPatStrHoles(RPat *p, const string &raw, Line line) {
        p->strlits.clear();
        p->strholes.clear();
        string cur;
        auto push_hole = [&](const string &hole_src) {
            p->strlits.push_back(std::move(cur));
            cur.clear();
            auto hname = cat(lex.filename, ":", line.line, "#pat");
            int fidx = addsource
                ? addsource(hname, string(hole_src), line)
                : (ast.sources.emplace_back(hname, make_unique<string>(hole_src)),
                   (int)ast.sources.size() - 1);
            Parser sub(ast, ast.sources[fidx].first, *ast.sources[fidx].second, fidx);
            sub.is_sub_parser = true;
            sub.curns = curns;
            sub.filens = filens;
            sub.nsaliases = nsaliases;
            sub.curfn = curfn;
            sub.addsource = addsource;
            RPatStrHole h;
            h.line = line;
            h.sub = sub.ParseRPat(true, false);
            if (sub.IsNext(T_COLON)) {
                if (IsBuiltinStrCapType(sub.lex.attr)) {
                    h.builtin_type = ast.Intern(string(sub.lex.attr));
                    sub.lex.Next();
                } else {
                    auto save = sub.lex;
                    bool is_rng = false;
                    if (sub.lex.tok == T_INTLIT || sub.lex.tok == T_MINUS ||
                        sub.lex.tok == T_IDENT || sub.lex.tok == T_COLONCOLON) {
                        try {
                            auto r = sub.ParseRPatAtom(false);
                            if (r->kind == RP_INT && r->hi && sub.lex.tok == T_EOF) {
                                h.range_pat = r;
                                is_rng = true;
                            }
                        } catch (CompileError &) {}
                    }
                    if (!is_rng) {
                        sub.lex = save;
                        h.ext = sub.ParseExpr();
                    }
                }
            }
            if (sub.lex.tok != T_EOF) sub.Error("unexpected token in ${...} string pattern hole");
            p->strholes.push_back(std::move(h));
        };
        for (size_t i = 0; i < raw.size(); ) {
            if (raw[i] == '$' && i + 2 < raw.size() && raw[i + 1] == '$' && raw[i + 2] == '{') {
                cur += "${"; i += 3; continue;
            }
            if (raw[i] == '$' && i + 1 < raw.size() && raw[i + 1] == '$') {
                cur.push_back('$'); i += 2; continue;
            }
            if (raw[i] == '{' && i + 1 < raw.size() && raw[i + 1] == '{') {
                cur.push_back('{'); i += 2; continue;
            }
            if (raw[i] == '}' && i + 1 < raw.size() && raw[i + 1] == '}') {
                cur.push_back('}'); i += 2; continue;
            }
            if (raw[i] == '$' && i + 1 < raw.size() && raw[i + 1] == '{') {
                size_t j = ScanPatHoleEnd(raw, i + 2);
                if (j == string::npos) Error("unterminated ${...} capture in string pattern");
                push_hole(string(raw.data() + i + 2, j - (i + 2)));
                i = j + 1;
                continue;
            }
            if (raw[i] == '{') {
                size_t j = i + 1;
                auto is_id_start = [](char c) {
                    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
                };
                auto is_id_cont = [](char c) {
                    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
                };
                if (j < raw.size() && is_id_start(raw[j])) {
                    size_t k = j + 1;
                    while (k < raw.size() && is_id_cont(raw[k])) k++;
                    if (k < raw.size() && raw[k] == '}') {
                        push_hole(string(raw.data() + j, k - j));
                        i = k + 1;
                        continue;
                    }
                }
            }
            cur.push_back(raw[i++]);
        }
        p->strlits.push_back(std::move(cur));
    }

    RPat *ParseRPatStructBody(Line line, string_view type_name) {
        Expect(T_LCURLY, "struct pattern");
        auto p = ast.NewRPat(line, RP_STRUCT);
        p->type_name = type_name;
        p->ns = curns;
        while (lex.tok != T_RCURLY) {
            if (IsNext(T_DOTDOT)) {
                p->has_rest = true;
                IsNext(T_COMMA);
                break;
            }
            auto fline = CurLine();
            bool byref = false;
            if (lex.tok == T_BITAND) { Role(R_UNARY); lex.Next(); byref = true; }
            auto fname = ExpectIdent("struct pattern field");
            RPat *fpat = nullptr;
            if (IsNext(T_COLON)) {
                if (byref) Error("write `field: &name` rather than `&field: pat`");
                fpat = ParseRPat(true, false);
            } else {
                fpat = ast.NewRPat(fline, RP_BIND);
                fpat->name = fname;
                fpat->byref = byref;
                fpat->ns = curns;
            }
            p->fields.push_back({ fname, fpat, fline });
            if (!IsNext(T_COMMA)) break;
        }
        Expect(T_RCURLY, "struct pattern");
        return p;
    }

    RPat *ParseRPatBits(Line line) {
        Expect(T_LPAREN, "#bits pattern");
        auto p = ast.NewRPat(line, RP_BITS);
        p->ns = curns;
        while (lex.tok != T_RPAREN) {
            auto fline = CurLine();
            if (IsNext(T_DOTDOT)) {
                RPatBitField bf;
                bf.line = fline;
                bf.is_rest = true;
                if (lex.tok == T_IDENT) { bf.name = lex.attr; lex.Next(); }
                p->bitfields.push_back(std::move(bf));
                p->has_rest = true;
                IsNext(T_COMMA);
                break;
            }
            RPatBitField bf;
            bf.line = fline;
            bf.name = ExpectIdent("#bits field name");
            Expect(T_COLON, "#bits field spec");
            if (lex.tok == T_IDENT || lex.tok == T_TU8 || lex.tok == T_TI8 || lex.tok == T_TU16 ||
                lex.tok == T_TI16 || lex.tok == T_TU32 || lex.tok == T_TI32 || lex.tok == T_TU64 ||
                lex.tok == T_TI64) {
                bf.spec = lex.attr;
                lex.Next();
            } else {
                Error("#bits width specifier expected (u8, u16be, u32le, u64be, u1..u7, bytes)");
            }
            if (bf.spec == "bytes") {
                Expect(T_LPAREN, "bytes(len)");
                bf.len_expr = ParseExpr();
                Expect(T_RPAREN, "bytes(len)");
            }
            if (lex.tok == T_IDENT && lex.attr == "is") {
                lex.Next();
                bf.sub = ParseRPat(true, false);
            } else if (IsNext(T_EQ)) {
                bf.sub = ParseRPatAtom(false);
            }
            p->bitfields.push_back(std::move(bf));
            if (!IsNext(T_COMMA)) break;
        }
        Expect(T_RPAREN, "#bits pattern");
        return p;
    }

    // Stage 32D: Shared lookahead for irrefutable destructuring headers across `fn`, `let`/`var`, `for`, and closures.
    bool LooksLikePatHeader(bool allow_variant, bool allow_leading_ref) {
        auto save = lex;
        auto rmark = RoleMark();
        bool ok = false;
        if (allow_leading_ref && lex.tok == T_BITAND) lex.Next();
        if (lex.tok == T_LBRACKET || (lex.tok == T_DOT && lex.PeekTok() == T_LCURLY)) {
            ok = true;
        } else if (lex.tok == T_IDENT || lex.tok == T_COLONCOLON) {
            try {
                Tentatively t(*this);
                (void)ParseQualifiedName("pattern");
                if (lex.tok == T_LCURLY || lex.tok == T_LPAREN || (allow_variant && lex.tok == T_DOT))
                    ok = true;
            } catch (CompileError &) {}
        }
        lex = save;
        DropRoles(rmark);
        return ok;
    }

    // Whether `{ ... }` at the current lexer position is a struct pattern (not an `if` body block)
    // when parsing inside `expr is Pat`.
    bool LooksLikeStructPatInIs() {
        if (lex.tok != T_LCURLY) return false;
        if (!no_struct_lit) return true;
        auto save = lex;
        auto rmark = RoleMark();
        bool ok = false;
        try {
            Tentatively t(*this);
            (void)ParseRPatStructBody(CurLine(), "");
            // Inside `if cond { thenb }`, a struct pattern MUST be followed by `{`, `&&`, `||`, `|`, or `)`.
            // Inside `guard cond else { ... }` / `guard cond;`, `else` or `;` also follows.
            ok = (lex.tok == T_LCURLY || lex.tok == T_ANDAND || lex.tok == T_OROR ||
                  lex.tok == T_BITOR || lex.tok == T_RPAREN ||
                  (in_guard_cond && (lex.tok == T_ELSE || lex.tok == T_SEMI)));
        } catch (CompileError &) { ok = false; }
        lex = save;
        DropRoles(rmark);
        return ok;
    }

    RPat *ParseRPatAtom(bool in_is) {
        auto line = CurLine();
        if (lex.tok == T_IDENT && lex.attr == "_") {
            lex.Next();
            return ast.NewRPat(line, RP_WILD);
        }
        if (lex.tok == T_TRUE || lex.tok == T_FALSE) {
            auto p = ast.NewRPat(line, RP_BOOL);
            p->bool_val = (lex.tok == T_TRUE);
            lex.Next();
            return p;
        }
        if (lex.tok == T_HASH) {
            lex.Next();
            auto tag = ExpectIdent("# pattern");
            if (tag == "bits") return ParseRPatBits(line);
            Error(cat("unknown # pattern: #", tag));
        }
        if (lex.tok == T_LBRACKET) {
            lex.Next();
            auto p = ast.NewRPat(line, RP_SLICE);
            p->ns = curns;
            while (lex.tok != T_RBRACKET) {
                if (IsNext(T_DOTDOT)) {
                    if (p->rest_pos >= 0) Error("slice pattern may have at most one `..` rest binding");
                    p->rest_pos = (int)p->subs.size();
                    p->has_rest = true;
                    if (lex.tok == T_IDENT && lex.attr != "_") {
                        p->name = lex.attr;
                        lex.Next();
                    } else if (lex.tok == T_IDENT && lex.attr == "_") {
                        lex.Next();
                    }
                } else {
                    p->subs.push_back(ParseRPat(true, false));
                }
                if (!IsNext(T_COMMA)) break;
            }
            Expect(T_RBRACKET, "slice/array pattern");
            return p;
        }
        if (lex.tok == T_STRLIT) {
            auto sl = New<StrLit>(line, lex.sval, lex.smultiline);
            lex.Next();
            auto p = ast.NewRPat(line, RP_STR);
            p->lo = Finish(sl);
            p->ns = curns;
            if (StrLitNeedsRichPat(sl->val)) ParseRPatStrHoles(p, sl->val, line);
            return p;
        }
        if (lex.tok == T_MINUS || lex.tok == T_INTLIT) {
            auto p = ast.NewRPat(line, RP_INT);
            p->lo = ParsePatternBound();
            if (IsNext(T_DOTDOT)) p->hi = ParsePatternBound();
            else if (IsNext(T_DOTDOTEQ)) { p->inclusive = true; p->hi = ParsePatternBound(); }
            return p;
        }
        if (lex.tok == T_DOT) {
            lex.Next();
            if (lex.tok == T_LCURLY) return ParseRPatStructBody(line, "");
            auto vline = CurLine();
            auto vname = ExpectIdent("variant pattern");
            auto p = ast.NewRPat(vline, RP_VARIANT);
            p->name = vname;
            p->explicit_dot = true;
            p->ns = curns;
            if (!lex.NewlineBefore() && lex.tok == T_LPAREN) {
                lex.Next();
                if (lex.tok != T_RPAREN) p->subs.push_back(ParseRPat(true, false));
                Expect(T_RPAREN, "variant pattern");
            } else if ((!in_is && lex.tok == T_LCURLY) || (in_is && !lex.NewlineBefore() && LooksLikeStructPatInIs())) {
                p->subs.push_back(ParseRPatStructBody(CurLine(), ""));
            } else if (!lex.NewlineBefore() &&
                       (lex.tok == T_BITAND ||
                        (lex.tok == T_IDENT && lex.attr != "if" && (!in_is || lex.attr != "is")))) {
                auto bline = CurLine();
                auto b = ast.NewRPat(bline, RP_BIND);
                if (lex.tok == T_BITAND) { Role(R_UNARY); lex.Next(); b->byref = true; }
                b->name = ExpectIdent("variant binding");
                b->ns = curns;
                p->subs.push_back(b);
            }
            return p;
        }
        if (lex.tok == T_BITAND) {
            Role(R_UNARY);
            lex.Next();
            auto p = ast.NewRPat(line, RP_BIND);
            p->byref = true;
            p->name = ExpectIdent("reference pattern binding");
            p->ns = curns;
            return p;
        }
        if (lex.tok == T_IDENT || lex.tok == T_COLONCOLON) {
            auto qname = ParseQualifiedName("pattern");
            // `Enum.Variant` (optionally with `(sub)` or `{ fields }` or `binder`)
            if (IsNext(T_DOT)) {
                auto vname = ExpectIdent("variant name");
                auto p = ast.NewRPat(line, RP_VARIANT);
                p->type_name = qname;
                p->name = vname;
                p->ns = curns;
                if (!lex.NewlineBefore() && lex.tok == T_LPAREN) {
                    lex.Next();
                    if (lex.tok != T_RPAREN) p->subs.push_back(ParseRPat(true, false));
                    Expect(T_RPAREN, "variant pattern");
                } else if ((!in_is && lex.tok == T_LCURLY) || (in_is && !lex.NewlineBefore() && LooksLikeStructPatInIs())) {
                    p->subs.push_back(ParseRPatStructBody(CurLine(), ""));
                } else if (!lex.NewlineBefore() &&
                           (lex.tok == T_BITAND ||
                            (lex.tok == T_IDENT && lex.attr != "if" && (!in_is || lex.attr != "is")))) {
                    auto bline = CurLine();
                    auto b = ast.NewRPat(bline, RP_BIND);
                    if (lex.tok == T_BITAND) { Role(R_UNARY); lex.Next(); b->byref = true; }
                    b->name = ExpectIdent("variant binding");
                    b->ns = curns;
                    p->subs.push_back(b);
                }
                return p;
            }
            // `Struct { f, g: p, .. }`
            if ((!in_is && lex.tok == T_LCURLY) || (in_is && !lex.NewlineBefore() && LooksLikeStructPatInIs())) {
                return ParseRPatStructBody(line, qname);
            }
            // `Kr(v)` / `Variant(sub)` / `Extractor(a, b)`
            if (!lex.NewlineBefore() && lex.tok == T_LPAREN) {
                lex.Next();
                auto p = ast.NewRPat(line, RP_NEWTYP);
                p->name = qname;
                p->ns = curns;
                while (lex.tok != T_RPAREN) {
                    p->subs.push_back(ParseRPat(true, false));
                    if (!IsNext(T_COMMA)) break;
                }
                Expect(T_RPAREN, "pattern");
                return p;
            }
            // Constant integer range `LO..HI` or `LO..=HI`
            if (lex.tok == T_DOTDOT || lex.tok == T_DOTDOTEQ) {
                auto p = ast.NewRPat(line, RP_INT);
                p->lo = Finish(New<Ident>(line, qname, curns));
                if (IsNext(T_DOTDOTEQ)) p->inclusive = true;
                else lex.Next();
                p->hi = ParsePatternBound();
                return p;
            }
            // Bare variant with payload binder `Some x` / `Some &x`
            if (qname.find("::") == string_view::npos && !lex.NewlineBefore() &&
                (lex.tok == T_BITAND ||
                 (lex.tok == T_IDENT && lex.attr != "if" && (!in_is || lex.attr != "is")))) {
                auto p = ast.NewRPat(line, RP_VARIANT);
                p->name = qname;
                p->ns = curns;
                auto bline = CurLine();
                auto b = ast.NewRPat(bline, RP_BIND);
                if (lex.tok == T_BITAND) { Role(R_UNARY); lex.Next(); b->byref = true; }
                b->name = ExpectIdent("match binding");
                b->ns = curns;
                p->subs.push_back(b);
                return p;
            }
            auto p = ast.NewRPat(line, RP_BIND);
            p->name = qname;
            p->ns = curns;
            return p;
        }
        Error(cat("pattern expected, found \'", TokStr(), "\'"));
    }

    RPat *ParseRPat(bool allow_or = true, bool in_is = false) {
        auto first = ParseRPatAtom(in_is);
        if (!allow_or || lex.tok != T_BITOR) return first;
        auto orp = ast.NewRPat(first->line, RP_OR);
        orp->subs.push_back(first);
        while (IsNext(T_BITOR)) orp->subs.push_back(ParseRPatAtom(in_is));
        return orp;
    }

    // Converts a simple flat `RPat` back to legacy `Pattern` so flat enum/int/StrPat keeps 100%
    // identical fast-path checking, exhaustiveness & codegen (zero regressions!).
    bool TryPopulateFlatPattern(RPat *rp, Pattern &out) {
        if (!rp) return false;
        if (rp->kind == RP_WILD) { out.kind = P_WILDCARD; return true; }
        if (rp->kind == RP_INT) {
            out.kind = P_LIST;
            out.items.push_back({ rp->lo, rp->hi, rp->inclusive, rp->variantowner });
            return true;
        }
        if (rp->kind == RP_STR && rp->strholes.empty()) {
            out.kind = P_LIST;
            out.items.push_back({ rp->lo, nullptr, false, nullptr });
            return true;
        }
        if (rp->kind == RP_BIND && !rp->byref) {
            out.kind = P_LIST;
            out.items.push_back({ Finish(New<Ident>(rp->line, rp->name, rp->ns)), nullptr, false, nullptr });
            return true;
        }
        if (rp->kind == RP_VARIANT && rp->type_name.empty()) {
            if (rp->subs.empty()) {
                out.kind = P_LIST;
                out.items.push_back({ Finish(New<Ident>(rp->line, rp->name, rp->ns)), nullptr, false, nullptr });
                return true;
            }
            if (rp->subs.size() == 1 && rp->subs[0]->kind == RP_BIND) {
                out.kind = P_LIST;
                out.items.push_back({ Finish(New<Ident>(rp->line, rp->name, rp->ns)), nullptr, false, nullptr });
                out.binder = rp->subs[0]->name;
                out.byref = rp->subs[0]->byref;
                return true;
            }
        }
        return false;
    }

    Pattern ParsePattern(size_t nscrut = 1) {
        Pattern p;
        if (nscrut > 1) {
            auto tp = ast.NewRPat(CurLine(), RP_TUPLE);
            tp->subs.push_back(ParseRPat(true, false));
            while (IsNext(T_COMMA)) tp->subs.push_back(ParseRPat(true, false));
            if (tp->subs.size() != nscrut)
                Error(cat("match arm has ", tp->subs.size(), " pattern(s), expected ", nscrut));
            p.kind = P_LIST;
            p.rpat = tp;
            return p;
        }
        auto first = ParseRPat(true, false);
        if (lex.tok == T_COMMA) {
            // Legacy comma-separated or-list (`1, 2, 3 => ...` or `.A, .B => ...`).
            vector<RPat *> list = { first };
            while (IsNext(T_COMMA)) {
                auto nxt = ParseRPat(true, false);
                if (nxt->kind == RP_WILD) Error("_ cannot be listed with other patterns");
                list.push_back(nxt);
            }
            if (first->kind == RP_WILD) Error("_ cannot be listed with other patterns");
            // Check if all items are flat (legacy fast path).
            bool all_flat = true;
            Pattern flat;
            flat.kind = P_LIST;
            for (auto item : list) {
                Pattern tmp;
                if (!TryPopulateFlatPattern(item, tmp) || !tmp.binder.empty() || tmp.items.size() != 1) {
                    all_flat = false; break;
                }
                flat.items.push_back(tmp.items[0]);
            }
            if (all_flat) return flat;
            auto orp = ast.NewRPat(first->line, RP_OR);
            orp->subs = std::move(list);
            p.kind = P_LIST;
            p.rpat = orp;
            return p;
        }
        if (TryPopulateFlatPattern(first, p)) return p;
        p.kind = P_LIST;
        p.rpat = first;
        return p;
    }

    // A pattern's value or range bound: a literal (integer or string), or the
    // name of a constant/variant, integer bounds maybe negated.
    Node *ParsePatternBound() {
        auto line = CurLine();
        if (lex.tok == T_MINUS) Role(R_UNARY);
        auto neg = IsNext(T_MINUS);
        auto operandline = CurLine();
        if (!neg && lex.tok == T_STRLIT) {
            auto n = New<StrLit>(line, lex.sval, lex.smultiline);
            lex.Next();
            return Finish(n);
        }
        if (!neg && lex.tok == T_DOT) {
            lex.Next();
            auto vline = CurLine();
            auto name = ExpectIdent("variant pattern");
            return Finish(New<Ident>(vline, name, curns));
        }
        if (lex.tok == T_IDENT || lex.tok == T_COLONCOLON) {
            Node *n = Finish(New<Ident>(operandline, ParseQualifiedName("match pattern"), curns));
            return neg ? Finish(New<Unary>(line, T_MINUS, n)) : n;
        }
        if (lex.tok != T_INTLIT)
            Error(cat("integer constant expected in match pattern, found \'", TokStr(), "\'"));
        if (neg && lex.iuns && lex.ival != INT64_MIN)
            Error("negated literal too large for i64");
        // Unsigned arithmetic: the one admitted u64 literal negates to i64.min.
        auto val = neg ? (int64_t)(0u - (uint64_t)lex.ival) : lex.ival;
        auto n = New<IntLit>(line, val, neg ? string_view {} : lex.attr, !neg && lex.iuns);
        lex.Next();
        return Finish(n);
    }

    // Bitwise operators bind tighter than comparisons (as in Rust, unlike
    // C), so `x & mask != 0` tests the masked bits (Appendix D).
    int BinPrec(TType t) {
        switch (t) {
            case T_MUL: case T_DIV: case T_MOD:                return 11;
            case T_PLUS: case T_MINUS:                         return 10;
            case T_SHL: case T_SHR:                            return 9;
            case T_BITAND:                                     return 8;
            case T_XOR:                                        return 7;
            case T_BITOR:                                      return 6;
            case T_LT: case T_GT: case T_LTEQ: case T_GTEQ:    return 5;
            case T_EQ: case T_NEQ: case T_DOTEQ: case T_DOTNEQ: return 4;
            case T_ANDAND:                                     return 3;
            case T_OROR:                                       return 2;
            case T_QQ:                                         return 1;
            default:                                           return 0;
        }
    }

    // `from` is a keyword only in `return ... from f` (§7.9): the identifier
    // `from` followed by another identifier. Elsewhere it is an ordinary
    // name, so `from`/`to` parameters stay available.
    bool AtReturnFrom() {
        if (lex.tok != T_IDENT || lex.attr != "from") return false;
        Lexer save = lex;
        lex.Next();
        auto isfrom = lex.tok == T_IDENT || lex.tok == T_COLONCOLON;
        lex = save;
        return isfrom;
    }

    // Single pattern after `expr is ...` (Stage 32D: supports full recursive `RPat`!).
    Pattern ParseIsPattern() {
        Pattern p;
        auto rp = ParseRPat(true, true);
        if (TryPopulateFlatPattern(rp, p)) return p;
        p.kind = P_LIST;
        p.rpat = rp;
        return p;
    }

    Node *ParseBinary(int minprec) {
        auto l = ParseUnary();
        for (;;) {
            if (stmt_ended || AtNextMatchArmLine()) return l;  // Stop at trailing block or next newline match arm.
            // Contextual infix `expr is Pat` at equality precedence (4) (Phase 27C P3.3).
            if (minprec <= 4 && !lex.NewlineBefore() && lex.tok == T_IDENT && lex.attr == "is") {
                auto line = CurLine();
                Role(R_UNARY);
                lex.Next();
                auto pat = ParseIsPattern();
                l = Finish(New<IsExpr>(line, l, std::move(pat), curns));
                continue;
            }
            auto prec = BinPrec(lex.tok);
            if (prec < minprec || !prec) return l;
            auto op = lex.tok;
            auto line = CurLine();
            lex.Next();
            Node *r;
            {
                auto sub = Sub(no_struct_lit);
                r = ParseBinary(prec + 1);  // All binary operators left-associate.
            }
            l = op == T_QQ ? CoalesceOp(l, r, line) : Finish(New<Binary>(line, op, l, r));
        }
    }

    Node *ParseUnary() {
        auto line = CurLine();
        switch (lex.tok) {
            case T_MINUS: case T_NOT: case T_BITNOT: case T_BITAND: {
                auto op = lex.tok;
                Role(R_UNARY);
                lex.Next();
                auto sub = Sub(no_struct_lit);
                return Finish(New<Unary>(line, op, ParseUnary()));
            }
            default:
                return ParsePostfix();
        }
    }

    Node *ParsePostfix() {
        auto e = ParsePrimary();
        for (;;) {
            if (stmt_ended || AtNextMatchArmLine()) return e;  // Stop at trailing block or next newline match arm.
            auto line = CurLine();
            switch (lex.tok) {
                case T_LPAREN:
                    if (lex.NewlineBefore()) return e;
                    // A call is anchored where its callee is.
                    Role(R_LIST);
                    lex.Next();
                    e = ParseCallRest(e, {}, e->line);
                    continue;
                case T_LBRACKET:
                    if (stmt_level && lex.NewlineBefore()) return e;
                    e = ParseIndexOrSlice(e, line);
                    continue;
                case T_DOT: {
                    lex.Next();
                    // Positional tuple/newtype field access: `x.0`, `x.1` -> `x._0`, `x._1` (Phase 27C P3.2).
                    if (lex.tok == T_INTLIT && !lex.attr.empty() &&
                        lex.attr.find_first_not_of("0123456789") == string_view::npos) {
                        auto fname = ast.Intern(cat("_", lex.attr));
                        lex.Next();
                        e = Finish(New<Dot>(line, e, fname, curns));
                        continue;
                    }
                    if (lex.tok != T_IDENT && !tentative) {
                        // A `.` with no name after it, as an editor asking
                        // for completion has one: reported, and kept as a
                        // Dot with an empty name, which the checker checks
                        // for its object's type and stops the body on
                        // (Dot::incomplete). The statement ends here; what
                        // follows is lost with it or stands on its own.
                        ast.Report(lex.Diagnose(cat("expected identifier in field access, found \'",
                                                    TokStr(), "\'"),
                                                lex.tokline, lex.toklinestart));
                        auto d = Finish(New<Dot>(line, e, string_view(), curns));
                        d->incomplete = true;
                        pendingdot = d;
                        if (curfn) curfn->broken = true;
                        return d;
                    }
                    auto name = ExpectIdent("field access");
                    if (lex.tok == T_LT) {
                        // x.f<T>(...): a UFCS call with type arguments, by
                        // the same rule as f<T>(...); else a comparison.
                        auto nameend = PrevEnd();
                        auto save = lex;
                        auto mark = ast.Mark();
                        auto rolemark = RoleMark();
                        vector<TypeExpr *> tyargs;
                        if (TryParseTyArgs(tyargs)) {
                            if (lex.tok == T_LPAREN) {
                                Role(R_LIST);
                                lex.Next();
                                auto d = Finish(New<Dot>(line, e, name, curns), nameend);
                                e = ParseCallRest(d, std::move(tyargs), d->line);
                                continue;
                            }
                            lex = save;
                            ast.DropSince(mark);
                            DropRoles(rolemark);
                        }
                    }
                    // `Ident.Ident {` is a variant literal; anything else a Dot
                    // (fields, UFCS, payload-less variant constants).
                    if (lex.tok == T_LCURLY && !no_struct_lit && Is<Ident>(e)) {
                        auto base = NewUnresolvedType(Is<Ident>(e)->name, e->line);
                        e = ParseStructLitBody(ast.VariantOf(base, name, nullptr, line), line);
                    } else {
                        e = Finish(New<Dot>(line, e, name, curns));
                    }
                    continue;
                }
                case T_QUESTION: {
                    auto qline = lex.tokline;
                    auto qptr = lex.attr.data();
                    lex.Next();
                    auto nl = lex.tokline > qline;
                    // Under optional semicolons, a newline after `?` ends the propagation expression
                    // (`foo()?\nreturn 0` is two statements, not `TRY_RETURN`).
                    if (nl) {
                        e = TryOp(e, line, nullptr, TRY_PROP);
                        continue;
                    }
                    if (lex.tok == T_RETURN) {
                        RoleAt(qptr, R_TRY_CONT);
                        auto rline = CurLine();
                        lex.Next();
                        auto sub = Sub(no_struct_lit);
                        auto r = New<Return>(rline);
                        if (!lex.NewlineBefore() && lex.tok != T_SEMI && lex.tok != T_RCURLY &&
                            lex.tok != T_RPAREN && lex.tok != T_RBRACKET && lex.tok != T_COMMA &&
                            !AtReturnFrom()) {
                            for (;;) {
                                r->vals.push_back(ParseExpr());
                                if (!IsNext(T_COMMA)) break;
                            }
                        }
                        if (AtReturnFrom()) {
                            lex.Next();
                            r->from = ParseQualifiedName("return from");
                            r->ns = curns;
                        }
                        Node *rn = (curfn && !curfn->ensures_.empty()) ? EnsureReturn(r, rline) : Finish(r);
                        e = TryOp(e, line, rn, TRY_RETURN);
                        continue;
                    }
                    if (lex.tok == T_BREAK) {
                        RoleAt(qptr, R_TRY_CONT);
                        auto bline = CurLine();
                        lex.Next();
                        auto sub = Sub(no_struct_lit);
                        Node *val = (!lex.NewlineBefore() && lex.tok != T_SEMI && lex.tok != T_RCURLY &&
                                     lex.tok != T_RPAREN && lex.tok != T_RBRACKET && lex.tok != T_COMMA)
                                        ? ParseExpr()
                                        : nullptr;
                        e = TryOp(e, line, Finish(New<Break>(bline, val)), TRY_BREAK);
                        continue;
                    }
                    if (lex.tok == T_CONTINUE) {
                        RoleAt(qptr, R_TRY_CONT);
                        auto cline = CurLine();
                        lex.Next();
                        e = TryOp(e, line, Finish(New<Continue>(cline)), TRY_CONTINUE);
                        continue;
                    }
                    if (lex.tok == T_LCURLY && !no_struct_lit) {
                        RoleAt(qptr, R_TRY_CONT);
                        auto fv = ParseFunVal();
                        e = TryOp(e, line, fv, TRY_BLOCK);
                        continue;
                    }
                    if (lex.tok == T_IDENT || lex.tok == T_COLONCOLON || lex.tok == T_INTLIT ||
                        lex.tok == T_FLTLIT || lex.tok == T_STRLIT || lex.tok == T_TAGSTR ||
                        lex.tok == T_TRUE || lex.tok == T_FALSE || lex.tok == T_NULLLIT ||
                        lex.tok == T_LPAREN) {
                        RoleAt(qptr, R_TRY_CONT);
                        auto sub = Sub(no_struct_lit);
                        auto mapped = ParsePostfix();
                        e = TryOp(e, line, mapped, TRY_MAP);
                        continue;
                    }
                    e = TryOp(e, line, nullptr, TRY_PROP);
                    continue;
                }
                case T_AS: {
                    if (yieldvalue) return e;   // The yield's own (ParseYield).
                    lex.Next();
                    if (lex.tok == T_NOT) Role(R_GLUE_LEFT);
                    auto unchecked = IsNext(T_NOT);
                    e = Finish(New<AsCast>(line, e, ParseType(), unchecked));
                    continue;
                }
                default:
                    return e;
            }
        }
    }

    // Call arguments; the opening paren has been consumed.
    Node *ParseCallRest(Node *callee, vector<TypeExpr *> tyargs, Line line) {
        auto c = New<Call>(line, callee);
        c->tyargs = std::move(tyargs);
        {
            auto sub = Sub();
            YieldValue yv(*this, false);
            while (lex.tok != T_RPAREN) {
                c->args.push_back(ParseExpr());
                if (!IsNext(T_COMMA)) break;
            }
            Expect(T_RPAREN, "call arguments");
        }
        if (lex.tok == T_LCURLY && !no_struct_lit) {
            c->trailing = ParseFunVal();
            // In statement position a trailing block ends the statement.
            if (stmt_level) stmt_ended = true;
        }
        return Finish(c);
    }

    Node *ParseIndexOrSlice(Node *obj, Line line) {
        lex.Next();
        auto sub = Sub();
        YieldValue yv(*this, false);
        Node *lo = nullptr;
        auto lo_from_end = false;
        auto isslice = lex.tok == T_DOTDOT;
        if (!isslice) {
            if (lex.tok == T_XOR) Role(R_UNARY);
            lo_from_end = IsNext(T_XOR);
            lo = ParseExpr();
            isslice = lex.tok == T_DOTDOT;
        }
        Node *result;
        if (isslice) {
            lex.Next();
            auto sl = New<SliceExpr>(line, obj);
            sl->lo = lo;
            sl->lo_from_end = lo_from_end;
            if (lex.tok != T_RBRACKET) {
                if (lex.tok == T_XOR) Role(R_UNARY);
                sl->hi_from_end = IsNext(T_XOR);
                sl->hi = ParseExpr();
            }
            result = sl;
        } else {
            if (lo_from_end) Error("\'^\' bounds are only valid in slices");
            result = New<Index>(line, obj, lo);
        }
        Expect(T_RBRACKET, "indexing");
        return Finish(result);
    }

    Node *ParsePrimary() {
        auto line = CurLine();
        switch (lex.tok) {
            case T_INTLIT: {
                auto n = New<IntLit>(line, lex.ival, lex.attr, lex.iuns);
                lex.Next();
                return Finish(n);
            }
            case T_FLTLIT: {
                auto n = New<FltLit>(line, lex.fval, lex.attr);
                lex.Next();
                return Finish(n);
            }
            case T_STRLIT: {
                auto raw = lex.sval;
                auto multi = lex.smultiline;
                auto is_raw_triple = lex.attr.size() >= 3 && lex.attr[0] == '"' && lex.attr[1] == '"' && lex.attr[2] == '"';
                lex.Next();
                auto end = PrevEnd();
                // Single-line ordinary strings support `"a ${expr} b"` interpolation (`$${` escapes `${`).
                // Raw `"""..."""` strings stay raw.
                if (!is_raw_triple && raw.find("${") != string::npos) {
                    vector<string> segs, holes;
                    SplitTaggedString(raw, segs, holes);
                    if (holes.empty()) {
                        return Finish(New<StrLit>(line, std::move(segs[0]), false), end);
                    }
                    string curfile(lex.filename);
                    EnsureStrInterpHelper(holes.size(), line);
                    vector<Node *> hnodes;
                    hnodes.reserve(holes.size());
                    for (size_t i = 0; i < holes.size(); i++)
                        hnodes.push_back(ParseInterpHole(curfile, line, i, std::move(holes[i])));
                    if (fileidx >= 0 && fileidx < (int)ast.sources.size()) lex.filename = ast.sources[fileidx].first;
                    return Finish(New<StrInterp>(line, std::move(segs), std::move(hnodes), curns), end);
                }
                return Finish(New<StrLit>(line, std::move(raw), multi), end);
            }
            case T_TAGSTR: return ParseTaggedExpr(line);
            case T_TRUE:  lex.Next(); return Finish(New<BoolLit>(line, true));
            case T_FALSE: lex.Next(); return Finish(New<BoolLit>(line, false));
            case T_NULLLIT: lex.Next(); return Finish(New<NullLit>(line));
            case T_SELF:  lex.Next(); return Finish(New<SelfRef>(line));
            case T_LPAREN: {
                lex.Next();
                auto sub = Sub();
                YieldValue yv(*this, false);
                auto e = ParseExpr();
                Expect(T_RPAREN, "parenthesized expression");
                return e;
            }
            case T_LBRACKET: return ParseArrayLit(line);
            case T_HASH:
                if (lex.PeekTok() == T_IF) return ParseConstIf(false);
                return ParseRunExpr(line);
            case T_CONST:
                if (lex.PeekTok() == T_IF) return ParseConstIf(false);
                Error("expression expected, found 'const'");
            case T_DOT: {
                lex.Next();
                if (lex.tok == T_LCURLY) return ParseStructLitBody(nullptr, line);
                // Bare `.Variant` or `.Variant { ... }` enum shorthand (Phase 27C P1/P3).
                auto vline = CurLine();
                auto vname = ExpectIdent("variant or structural record literal");
                auto end = PrevEnd();
                if (lex.tok == T_LCURLY && !no_struct_lit) {
                    auto t = NewUnresolvedType(vname, vline);
                    t->named->barevariant = true;
                    return ParseStructLitBody(t, line);
                }
                auto id = New<Ident>(vline, vname, curns);
                id->barevariant = true;
                return Finish(id, end);
            }
            case T_IDENT: case T_COLONCOLON: {
                // `old(e)` in an ensures: the value e had at entry, a local the body starts with.
                if (oldsink && lex.tok == T_IDENT && lex.attr == "old" && lex.PeekTok() == T_LPAREN) {
                    lex.Next();
                    lex.Next();
                    auto sub = Sub();
                    auto e = ParseExpr();
                    Expect(T_RPAREN, "old(...)");
                    oldsink->push_back(e);
                    return Finish(New<Ident>(line, ast.Intern(cat("__old", oldsink->size() - 1)), curns));
                }
                if (lex.tok == T_IDENT && lex.PeekTok() == T_LT && IsConstQueryName(lex.attr)) {
                    if (constcond) return ParseConstQuery(line);
                    auto save = lex;
                    auto mark = ast.Mark();
                    auto rolemark = RoleMark();
                    Tentatively t(*this);
                    try {
                        return ParseConstQuery(line);
                    } catch (const CompileError &) {
                        lex = save;
                        ast.DropSince(mark);
                        DropRoles(rolemark);
                    }
                }
                if (AtYield())
                    Error("a yield inside a larger expression is written in parentheses: "
                          "(yield ...)");
                auto name = ParseQualifiedName("expression");
                auto nameend = PrevEnd();
                if (lex.tok == T_LT) {
                    // Possibly f<T>(...), Name<T> { ... }, the variant
                    // literal Name<T>.Variant { ... }, or the variant
                    // constant Name<T>.Variant; backtrack if not.
                    vector<TypeExpr *> tyargs;
                    if (TryParseTyArgs(tyargs)) {
                        if (lex.tok == T_LPAREN) Role(R_LIST);
                        if (IsNext(T_LPAREN))
                            return ParseCallRest(Finish(New<Ident>(line, name, curns), nameend),
                                                 std::move(tyargs), line);
                        auto t = NewUnresolvedType(name, line);
                        t->named->args = std::move(tyargs);
                        if (lex.tok == T_DOT) {
                            auto dotline = CurLine();
                            lex.Next();
                            auto vname = ExpectIdent("variant literal");
                            if (lex.tok == T_LCURLY && !no_struct_lit)
                                return ParseStructLitBody(ast.VariantOf(t, vname, nullptr, line), line);
                            auto d = Finish(New<Dot>(dotline, Finish(New<Ident>(line, name, curns), nameend),
                                                     vname, curns));
                            d->enumtype = t;
                            return d;
                        }
                        return ParseStructLitBody(t, line);
                    }
                }
                if (lex.tok == T_LCURLY && !no_struct_lit) {
                    return ParseStructLitBody(NewUnresolvedType(name, line), line);
                }
                return Finish(New<Ident>(line, name, curns), nameend);
            }
            default:
                Error(cat("expression expected, found \'", TokStr(), "\'"));
        }
    }

    // Tentatively parse `<` type, ... `>` immediately followed by `(`, `{` or
    // `.ident`; restores the lexer and returns false when it is really a
    // comparison. No operand starts with `.`, so `a < b > .c` is none.
    // Backtracking also deletes the types parsed meanwhile, and any function
    // a block in an array size among them declared: resolution would take
    // them for written ones, and the `ns::limit` of `a < ns::limit` is no type.
    bool TryParseTyArgs(vector<TypeExpr *> &tyargs) {
        auto save = lex;
        auto mark = ast.Mark();
        auto rolemark = RoleMark();
        auto backtrack = [&]() {
            lex = save;
            tyargs.clear();
            ast.DropSince(mark);
            DropRoles(rolemark);
            return false;
        };
        Tentatively t(*this);
        Role(R_ANGLE_OPEN);
        lex.Next();  // The '<'.
        if (lex.tok != T_IDENT && lex.tok != T_COLONCOLON && lex.tok != T_CONST &&
            lex.tok != T_FN && lex.tok != T_STRUCT && lex.tok != T_LPAREN && lex.tok != T_INTLIT &&
            lex.tok != T_STRLIT &&
            lex.tok != T_TRUE && lex.tok != T_FALSE && lex.tok != T_MINUS &&
            !IsPrimTypeToken(lex.tok))
            return backtrack();
        try {
            for (;;) {
                tyargs.push_back(ParseGenericArg());
                if (!IsNext(T_COMMA)) break;
                if (lex.tok == T_GT || lex.tok == T_SHR) break;
            }
            if (lex.tok == T_SHR) {
                Role(R_ANGLE_CLOSE);
                lex.tok = T_GT;
            } else if (lex.tok == T_GT) {
                Role(R_ANGLE_CLOSE);
                lex.Next();
            } else {
                return backtrack();
            }
            if (lex.tok == T_LPAREN || (lex.tok == T_LCURLY && !no_struct_lit)) return true;
            if (lex.tok == T_DOT) {
                // Name<T>.Variant, with a payload or without.
                auto save2 = lex;
                lex.Next();
                auto ident = lex.tok == T_IDENT;
                lex = save2;  // Leave the '.' for the caller.
                if (ident) return true;
            }
        } catch (CompileError &) {}
        return backtrack();
    }

    Node *ParseArrayLit(Line line) {
        auto open = lex.attr.data();
        lex.Next();
        auto a = New<ArrayLit>(line);
        auto sub = Sub();
        YieldValue yv(*this, false);
        if (lex.tok == T_DOTDOT) {
            // [..cap]: an empty limited array with a construction-time
            // capacity (§5.3).
            lex.Next();
            a->capexpr = ParseExpr();
        } else if (lex.tok != T_RBRACKET) {
            auto first = ParseExpr();
            if (IsNext(T_SEMI)) {
                a->fillval = first;
                a->fillcount = ParseExpr();
            } else {
                RoleAt(open, R_LIST);
                a->elems.push_back(first);
                while (IsNext(T_COMMA) && lex.tok != T_RBRACKET)
                    a->elems.push_back(ParseExpr());
            }
        }
        Expect(T_RBRACKET, "array literal");
        return Finish(a);
    }

    ConstFor *ParseConstFor(bool initializers, bool arms = false) {
        auto cf = New<ConstFor>(CurLine());
        bool is_hash = lex.tok == T_HASH;
        Expect(is_hash ? T_HASH : T_CONST, is_hash ? "#for" : "const for");
        Expect(T_FOR, is_hash ? "#for" : "const for");
        if (lex.tok == T_LT) Role(R_ANGLE_OPEN);
        Expect(T_LT, "const for bindings");
        do {
            auto name = ExpectIdent("const for binding");
            if (find(cf->names.begin(), cf->names.end(), name) != cf->names.end())
                Error(cat("duplicate const for binding: ", name));
            cf->names.push_back(name);
            if (!IsNext(T_COMMA)) break;
        } while (lex.tok != T_GT);
        ExpectClosingAngle("const for bindings");
        Expect(T_IN, "const for");
        if (lex.tok == T_LBRACKET) Role(R_LIST);
        if (IsNext(T_LBRACKET)) {
            cf->source = ES_CONSTANTS;
            auto sub = Sub();
            while (lex.tok != T_RBRACKET) {
                cf->constants.push_back(ParseExpr());
                if (!IsNext(T_COMMA)) break;
            }
            Expect(T_RBRACKET, "const for constant list");
        } else if (lex.tok == T_IDENT && lex.PeekTok() == T_LT &&
                   (lex.attr == "fields" || lex.attr == "types" || lex.attr == "variants")) {
            auto query = ExpectIdent("const for source");
            cf->source = query == "fields" ? ES_FIELDS : query == "variants" ? ES_VARIANTS : ES_TYPES;
            if (lex.tok == T_LT) Role(R_ANGLE_OPEN);
            Expect(T_LT, "const for source");
            while (lex.tok != T_GT && lex.tok != T_SHR) {
                cf->types.push_back(ParseType());
                if (!IsNext(T_COMMA)) break;
            }
            ExpectClosingAngle("const for source");
            if (cf->source == ES_FIELDS && cf->types.size() != 1)
                Error("fields requires exactly one type");
            if (cf->source == ES_VARIANTS && cf->types.size() != 1)
                Error("variants requires exactly one type");
        } else {
            auto sub = Sub(true);
            auto lo = ParseExpr();
            bool incl = IsNext(T_DOTDOTEQ);
            if (!incl) Expect(T_DOTDOT, "const for source (expected fields<T>, variants<E>, types<...>, [...], or lo..hi / lo..=hi)");
            auto hi = ParseExpr();
            cf->source = ES_RANGE;
            cf->range_inclusive = incl;
            cf->constants.push_back(lo);
            cf->constants.push_back(hi);
        }
        if (cf->source == ES_FIELDS) {
            if (cf->names.size() != 2 && cf->names.size() != 3)
                Error("fields requires two or three bindings");
        } else {
            auto arity = cf->source == ES_VARIANTS ? 2u : 1u;
            if (cf->names.size() != arity)
                Error(cat("const for source requires exactly ", arity, " binding(s)"));
        }
        if (initializers) {
            bool defaults = false;
            ParseInitList(cf->inits, defaults, true);
        } else if (arms) {
            cf->armfragments = true;
            auto open = lex.attr.data();
            Expect(T_LCURLY, "const for arms");
            ParseArms(cf->arms);
            if (ArmsTakeComma(cf->arms)) RoleAt(open, R_LIST);
            Expect(T_RCURLY, "const for arms");
        } else {
            cf->body = ParseBlockExpr("const for body");
        }
        return Finish(cf);
    }

    // A query of a `const if` condition (spec §6.5): `has_default<A>`
    // of an accessor binding, `same<T1, T2>` of two types, or `holds_linear<T>`
    // of one. Not a call: the angle brackets hold what is known during
    // specialization.
    static bool IsConstQueryName(string_view s) {
        return s == "has_default" || s == "same" || s == "holds_linear" || s == "holds_note" ||
               s == "has_note" || s == "note_arg" ||
               s == "sizeof" || s == "alignof" || s == "offsetof" || s == "typename" ||
               s == "is_int" || s == "is_signed" || s == "is_float" || s == "is_bool" ||
               s == "is_struct" || s == "is_enum" || s == "is_slice" || s == "is_array" ||
               s == "field_count" || s == "variant_count" || s == "has_field" ||
               s == "is_root" || s == "is_soa" || s == "is_sealed" ||
               s == "effects";
    }

    Node *ParseConstQuery(Line line) {
        auto s = lex.attr;
        if (s == "effects") {
            lex.Next();
            auto q = New<ConstQuery>(line, Q_EFFECTS_MASK, string_view {});
            Role(R_ANGLE_OPEN);
            Expect(T_LT, "effects query");
            auto first = ExpectIdent("effects target");
            if (IsNext(T_COLONCOLON)) {
                q->explicit_ns = true;
                string ns_acc(ResolveTagNS(first));
                auto seg = ExpectIdent("effects target function");
                while (IsNext(T_COLONCOLON)) {
                    Append(ns_acc, "::", seg);
                    seg = ExpectIdent("effects target function");
                }
                q->fn_ns = ast.Intern(ns_acc);
                q->name = seg;
            } else {
                q->fn_ns = curns;
                q->name = first;
            }
            if (IsNext(T_LT)) {
                do {
                    q->types.push_back(ParseType());
                } while (IsNext(T_COMMA));
                ExpectClosingAngle("effects target generic arguments");
            }
            ExpectClosingAngle("effects query");
            Expect(T_LPAREN, "effects<F>() requires ()");
            Expect(T_RPAREN, "effects<F>() takes no arguments");
            if (IsNext(T_DOT)) {
                auto meth = ExpectIdent("effects<F>() method");
                if (meth == "has") {
                    Expect(T_LPAREN, "effects<F>().has(...)");
                    if (lex.tok == T_STRLIT) {
                        q->arg = string(lex.sval);
                        lex.Next();
                    } else {
                        q->arg = string(ExpectIdent("effect name"));
                    }
                    Expect(T_RPAREN, "effects<F>().has(...)");
                    q->query = Q_EFFECTS_HAS;
                } else if (meth == "subset_of") {
                    Expect(T_LPAREN, "effects<F>().subset_of(...)");
                    q->resolved = ParseExpr();
                    Expect(T_RPAREN, "effects<F>().subset_of(...)");
                    q->query = Q_EFFECTS_SUBSET;
                } else {
                    Error(cat("effects<F>() supports .has(<Effect>) or .subset_of(<Mask>), got .", meth));
                }
            }
            return Finish(q);
        }
        auto kind = s == "same" ? Q_SAME
                  : s == "holds_linear" ? Q_HOLDS_LINEAR
                  : s == "holds_note" ? Q_HOLDS_NOTE
                  : s == "has_default" ? Q_HAS_DEFAULT
                  : s == "has_note" ? Q_HAS_NOTE
                  : s == "note_arg" ? Q_NOTE_ARG
                  : s == "sizeof" ? Q_SIZEOF
                  : s == "alignof" ? Q_ALIGNOF
                  : s == "offsetof" ? Q_OFFSETOF
                  : s == "typename" ? Q_TYPENAME
                  : s == "is_int" ? Q_IS_INT
                  : s == "is_signed" ? Q_IS_SIGNED
                  : s == "is_float" ? Q_IS_FLOAT
                  : s == "is_bool" ? Q_IS_BOOL
                  : s == "is_struct" ? Q_IS_STRUCT
                  : s == "is_enum" ? Q_IS_ENUM
                  : s == "is_slice" ? Q_IS_SLICE
                  : s == "is_array" ? Q_IS_ARRAY
                  : s == "field_count" ? Q_FIELD_COUNT
                  : s == "variant_count" ? Q_VARIANT_COUNT
                  : s == "has_field" ? Q_HAS_FIELD
                  : s == "is_root" ? Q_IS_ROOT
                  : s == "is_soa" ? Q_IS_SOA : Q_IS_SEALED;
        lex.Next();
        auto q = New<ConstQuery>(line, kind, string_view {});
        Role(R_ANGLE_OPEN);
        Expect(T_LT, "const query");
        if (kind == Q_HAS_DEFAULT) {
            q->name = ExpectIdent("has_default");
        } else if (kind == Q_HAS_NOTE || kind == Q_NOTE_ARG || kind == Q_HOLDS_NOTE) {
            // `has_note<A, "skip">` / `holds_note<A, "secret">` (accessor) or `<MyStruct, "note">` (type).
            if (lex.tok == T_IDENT && lex.PeekTok() == T_COMMA) {
                q->name = lex.attr;
                q->types.push_back(ParseType());
            } else {
                q->types.push_back(ParseType());
            }
            Expect(T_COMMA, "has_note/note_arg/holds_note takes (target, \"note_name\")");
            if (lex.tok != T_STRLIT) Error("has_note/note_arg/holds_note note name must be a string literal");
            q->arg = lex.sval;
            lex.Next();
        } else if (kind == Q_HAS_FIELD) {
            q->types.push_back(ParseType());
            Expect(T_COMMA, "has_field takes <Type, \"field_name\">");
            if (lex.tok != T_STRLIT) Error("has_field field name must be a string literal");
            q->arg = lex.sval;
            lex.Next();
        } else if (kind == Q_OFFSETOF) {
            q->types.push_back(ParseType());
            Expect(T_COMMA, "offsetof takes <Type, field_or_accessor>");
            q->name = ExpectIdent("offsetof field");
        } else if (kind == Q_SAME) {
            q->types.push_back(ParseType());
            Expect(T_COMMA, "same, which takes two types");
            q->types.push_back(ParseType());
            if (lex.tok == T_COMMA) Error("same takes exactly two types");
        } else {
            q->types.push_back(ParseType());
            if (lex.tok == T_COMMA) Error(cat(s, " takes exactly one type"));
        }
        ExpectClosingAngle("const query");
        return Finish(q);
    }

    // `const assert` begins a compile-time assertion, unless `assert` is the
    // name of a constant the statement declares.
    bool AtConstAssert() {
        if (lex.tok != T_CONST || lex.PeekTok() != T_IDENT) return false;
        Lexer ahead = lex;
        ahead.Next();
        if (ahead.attr != "assert") return false;
        auto after = ahead.PeekTok();
        return after != T_ASSIGN && after != T_DOTASSIGN && after != T_COLON && after != T_COMMA;
    }

    // `const assert c, "message";` or `#assert c [, "message"];` (spec §6.5)
    Node *ParseConstAssert(bool hash_form = false, bool pre_consumed = false) {
        auto line = CurLine();
        if (!pre_consumed) Expect(hash_form ? T_HASH : T_CONST, hash_form ? "#assert" : "const assert");
        lex.Next();
        Node *cond;
        {
            CondScope cs(*this);
            cond = ParseExpr();
        }
        StrLit *msg = nullptr;
        if (IsNext(T_COMMA)) {
            if (lex.tok != T_STRLIT)
                Error(cat(hash_form ? "#assert" : "const assert",
                          " takes a string literal as its message, found '", TokStr(), "'"));
            msg = New<StrLit>(CurLine(), lex.sval, lex.smultiline);
            lex.Next();
            Finish(msg);
        } else if (hash_form) {
            msg = New<StrLit>(line, "#assert failed", false);
        } else {
            Expect(T_COMMA, "const assert, which takes a message after its condition");
        }
        ExpectSemi(hash_form ? "#assert" : "const assert");
        return Finish(New<ConstAssert>(line, cond, msg));
    }

    // `const if c { ... } else const if d { ... } else { ... }` or `#if c { ... } else if d { ... } else { ... }` (spec §6.5).
    ConstIf *ParseConstIf(bool initializers, bool arms = false) {
        auto ci = New<ConstIf>(CurLine());
        ci->armfragments = arms;
        bool hash_form = lex.tok == T_HASH;
        Expect(hash_form ? T_HASH : T_CONST, hash_form ? "#if" : "const if");
        auto conditional = true;
        for (;;) {
            ConstIfBranch br;
            if (conditional) {
                Expect(T_IF, hash_form ? "#if" : "const if");
                CondScope cs(*this);
                br.cond = ParseScrutinee();
            }
            if (initializers) {
                bool defaults = false;
                ParseInitList(br.inits, defaults, true);
            } else if (arms) {
                auto open = lex.attr.data();
                Expect(T_LCURLY, "const if arms");
                ParseArms(br.arms);
                if (ArmsTakeComma(br.arms)) RoleAt(open, R_LIST);
                Expect(T_RCURLY, "const if arms");
            } else {
                br.body = ParseBlockExpr("const if body");
            }
            ci->branches.push_back(br);
            if (!conditional || !IsNext(T_ELSE)) break;
            if (hash_form) {
                if (IsNext(T_HASH) || IsNext(T_CONST)) conditional = true;
                else conditional = (lex.tok == T_IF);
            } else {
                // Whether an `else if` is compile-time or runtime would be invisible
                // at the keyword: a chain repeats `const`.
                if (lex.tok == T_IF)
                    Error("else if after const if: write else const if for a compile-time "
                          "condition, or else { if ... } for a runtime one");
                conditional = IsNext(T_CONST);
            }
        }
        return Finish(ci);
    }

    void ParseInitList(vector<FieldInit> &inits, bool &defaultall, bool fragment = false,
                       Node **base = nullptr) {
        if (lex.tok == T_LCURLY) Role(R_LIST);
        Expect(T_LCURLY, "constructor initializers");
        auto sub = Sub();
        YieldValue yv(*this, false);
        while (lex.tok != T_RCURLY) {
            // A trailing `..` fills in every field not given (§4.2);
            // `..base` copies omitted fields from `base`.
            if (IsNext(T_DOTDOT)) {
                if (fragment) Error("trailing .. belongs to the whole constructor, not a const for fragment");
                if (lex.tok != T_RCURLY && lex.tok != T_COMMA) {
                    if (!base) Error("..base is only allowed in struct literals");
                    *base = ParseExpr();
                    IsNext(T_COMMA);
                } else {
                    defaultall = true;
                }
                break;
            }
            FieldInit fi;
            if ((lex.tok == T_CONST || lex.tok == T_HASH) && (lex.PeekTok() == T_FOR || lex.PeekTok() == T_IF)) {
                fi.val = lex.PeekTok() == T_FOR ? (Node *)ParseConstFor(true) : ParseConstIf(true);
                inits.push_back(fi);
                if (!IsNext(T_COMMA)) break;
                continue;
            }
            if (lex.tok == T_IDENT) {
                // Only an `ident :` pair is a named initializer.
                auto save2 = lex;
                auto name = lex.attr;
                lex.Next();
                if (IsNext(T_COLON)) fi.name = name; else lex = save2;
            }
            fi.val = ParseExpr();
            inits.push_back(fi);
            if (!IsNext(T_COMMA)) break;
        }
        Expect(T_RCURLY, "struct literal");
    }

    Node *ParseStructLitBody(TypeExpr *type, Line line) {
        vector<FieldInit> inits;
        bool defaultall = false;
        Node *base = nullptr;
        ParseInitList(inits, defaultall, false, &base);
        if (base) {
            auto su = New<StructUpdate>(line, type, base);
            su->inits = std::move(inits);
            su->ns = curns;
            Finish(su);
            // Struct-literal field punning (`Point { x, ..base }` -> `Point { x: x, ..base }`).
            for (auto &fi : su->inits) {
                if (fi.name.empty()) {
                    if (auto id = Is<Ident>(fi.val); id && !id->barevariant && id->name.find("::") == string_view::npos)
                        fi.name = id->name;
                }
            }
            auto named = 0;
            for (auto &fi : su->inits) {
                if (Is<ConstFor>(fi.val) || Is<ConstIf>(fi.val)) return su;
                named += !fi.name.empty();
            }
            if (named != (int)su->inits.size())
                Error("..base requires named field initializers");
            return su;
        }
        auto sl = New<StructLit>(line, type);
        sl->inits = std::move(inits);
        sl->defaultall = defaultall;
        Finish(sl);
        auto named = 0;
        for (auto &fi : sl->inits) {
            // Empty expansions may disappear; mixed-form checks follow flattening.
            if (Is<ConstFor>(fi.val) || Is<ConstIf>(fi.val)) return sl;
            named += !fi.name.empty();
        }
        // Field punning when mixed with named fields (`Point { x, y: 2 }`), under `.{ x, y }`
        // (when all elements are punnable idents — allowing target-typed positional `.{ a, 3 }`),
        // or under `..` when every initializer is a punnable unqualified identifier (`Point { x, .. }`).
        bool pun = named > 0;
        if (!pun && (defaultall || !type) && !sl->inits.empty()) {
            pun = true;
            for (auto &fi : sl->inits) {
                auto id = Is<Ident>(fi.val);
                if (!id || id->barevariant || id->name.find("::") != string_view::npos) { pun = false; break; }
            }
        }
        if (pun) {
            named = 0;
            for (auto &fi : sl->inits) {
                if (fi.name.empty()) {
                    if (auto id = Is<Ident>(fi.val); id && !id->barevariant && id->name.find("::") == string_view::npos)
                        fi.name = id->name;
                }
                named += !fi.name.empty();
            }
        }
        if (named && named != (int)sl->inits.size())
            Error("struct literal mixes named and positional initializers");
        return sl;
    }

    FunVal *ParseFunVal() {
        auto line = CurLine();
        if (lex.tok == T_LCURLY) Role(R_FUNVAL);
        Expect(T_LCURLY, "function value");
        auto b = New<Block>(line);
        auto fv = New<FunVal>(line, b);
        if (lex.tok == T_IDENT || lex.tok == T_COLONCOLON || lex.tok == T_VAR || lex.tok == T_LBRACKET ||
            lex.tok == T_BITAND || (lex.tok == T_DOT && lex.PeekTok() == T_LCURLY)) {
            // Tentative `params =>` prefix; else the body starts right away
            // with an implicit `it` parameter.
            auto save = lex;
            auto mark = ast.Mark();
            auto rolemark = RoleMark();
            vector<Param> params;
            auto ok = true;
            optional<Lexer> dup;
            try {
                Tentatively t(*this);
                for (;;) {
                    Param p;
                    p.isvar = IsNext(T_VAR);
                    p.line = CurLine();
                    if (LooksLikePatHeader(false, true)) {
                        if (lex.tok == T_BITAND) { Role(R_UNARY); lex.Next(); p.pat_byref = true; }
                        p.pat = ParseRPat(false, false);
                        p.name = ast.Intern(cat("__pm_fp", ++pm_syn_seq));
                        if (IsNext(T_COLON)) p.type = ParseType();
                    } else {
                        if (lex.tok != T_IDENT) { ok = false; break; }
                        p.name = lex.attr;
                        for (auto &prev : params)
                            if (prev.name == p.name && !dup) dup = lex;
                        lex.Next();
                        if (IsNext(T_COLON)) {
                            p.type = ParseType();
                            for (auto it = params.rbegin(); it != params.rend() && !it->type && !it->pat; ++it)
                                it->type = p.type;
                        }
                    }
                    params.push_back(p);
                    if (!IsNext(T_COMMA)) break;
                }
                if (!ok || !IsNext(T_FATARROW)) ok = false;
            } catch (CompileError &) { ok = false; }
            if (ok) {
                if (dup) {
                    dup->silent = lex.silent;
                    dup->Error(cat("duplicate parameter name: ", dup->attr));
                }
                fv->params = std::move(params);
                fv->explicit_params = true;
            } else {
                lex = save;
                ast.DropSince(mark);
                DropRoles(rolemark);
            }
        }
        ParseBlockBody(b);
        if (fv->explicit_params) {
            vector<Node *> hdrs;
            for (auto &pm : fv->params) {
                if (!pm.pat) continue;
                auto vd = New<VarDecl>(pm.line, pm.isvar);
                vd->pat = pm.pat;
                vd->byref = pm.pat_byref;
                vd->synthetic_header = true;
                vd->ns = curns;
                vd->inits.push_back(Finish(New<Ident>(pm.line, pm.name, curns)));
                hdrs.push_back(Finish(vd));
            }
            if (!hdrs.empty()) b->stmts.insert(b->stmts.begin(), hdrs.begin(), hdrs.end());
        }
        Finish(b);
        return Finish(fv);
    }

    // ------------------------------------------------------------------
    // Blocks and statements.

    Block *ParseBlockExpr(const char *context) {
        auto line = CurLine();
        Expect(T_LCURLY, context);
        auto b = New<Block>(line);
        ParseBlockBody(b);
        return Finish(b);
    }

    // The '{' has been consumed; consumes the closing '}'. A statement an
    // error is raised in is reported and lost, with any nested function it
    // declared, and the parse goes on at the next one or after the block's
    // `}` (Resync); the block records where it lost one (Block::brokenat)
    // and the function being parsed that its body did (SFunction::broken).
    void ParseBlockBody(Block *b) {
        auto ctx = Sub();
        YieldValue yv(*this, false);
        MatchArmScope ma(*this, false);
        for (;;) {
            stmt_level = false;
            stmt_ended = false;
            if (IsNext(T_RCURLY)) break;
            if (lex.tok == T_EOF && eoferror) return;
            auto nfunctions = ast.functions.size();
            auto startp = lex.attr.data();
            auto stmtdepth = lex.DepthBefore();
            pendingdot = nullptr;
            try {
                if (!ParseStatement(b)) return;
            } catch (CompileError &e) {
                if (tentative) throw;
                // An incomplete `.` was reported already, and the error
                // that followed it is a consequence: the `.` stands as the
                // statement instead, so that a completion finds it.
                if (pendingdot) {
                    b->stmts.push_back(pendingdot);
                } else {
                    Report(e);
                    for (auto i = nfunctions; i < ast.functions.size(); i++) delete ast.functions[i];
                    ast.functions.resize(nfunctions);
                }
                pendingdot = nullptr;
                if (b->brokenat < 0) b->brokenat = (int)b->stmts.size();
                if (curfn) curfn->broken = true;
                if (Resync(false, startp, stmtdepth)) return;
            }
        }
    }

    // One statement of b, or its tail; returns false once the block has
    // ended (its `}` consumed, by a guard's rest of the block included).
    bool ParseStatement(Block *b) {
        if (AtFnModifier())
            goto nestedfndecl;
        if (AtReduce()) {
            auto vd = ParseVarDecl(false);
            Expect(T_SEMI, "variable declaration");
            b->stmts.push_back(vd);
            return true;
        }
        switch (lex.tok) {
            case T_HASH:
                if (lex.PeekTok() == T_FOR) {
                    b->stmts.push_back(ParseConstFor(false));
                    return true;
                }
                if (lex.PeekTok() == T_IF) break;   // Expression/tail-capable `#if`.
                if (lex.PeekTok() == T_IDENT) {
                    Lexer ah = lex;
                    ah.Next();
                    if (ah.attr == "assert") {
                        b->stmts.push_back(ParseConstAssert(true));
                        return true;
                    }
                }
                if (!AtHashInsert() && !AtHashTag()) break;   // `#run f(x)...` is an expression.
                ParseInsertStatements(b);
                return true;
            case T_LET: case T_VAR: case T_CONST: case T_REUSABLE: {
                if (lex.tok == T_CONST && lex.PeekTok() == T_FOR) {
                    b->stmts.push_back(ParseConstFor(false));
                    return true;
                }
                if (lex.tok == T_CONST && lex.PeekTok() == T_IF) break;   // Expression/tail-capable `const if`.
                if (AtConstAssert()) {
                    b->stmts.push_back(ParseConstAssert());
                    return true;
                }
                auto vd = ParseVarDecl(false);
                ExpectSemi("variable declaration");
                b->stmts.push_back(vd);
                return true;
            }
            case T_SIMD:
                if (lex.PeekTok() == T_FOR) break;   // A `simd for` loop (§11.3).
                [[fallthrough]];
            case T_RECURSIVE: case T_FN: case T_THREADFN: case T_EXTERN: case T_EXPORT:
            nestedfndecl:
                b->stmts.push_back(ParseFnDecl(true));
                return true;
            case T_GUARD:
                ParseGuard(b);
                return false;
            case T_DEFER:
                b->stmts.push_back(ParseDefer());
                return true;
            default: break;
        }
        return ParseExprStatement(b, true);
    }

    // The statements that start with an expression: an assignment, an
    // increment, several targets taking a call's results, or the expression
    // itself for its effect; and the block's tail, where `tailok`, which ends
    // the block (returns false). Without it the statement must end in a `;`
    // or be a block-ended construct.
    bool ParseExprStatement(Block *b, bool tailok) {
        stmt_level = true;
        auto e = ParseExpr();
        stmt_level = false;
        auto line = CurLine();
        if (!stmt_ended) {
            switch (lex.tok) {
                case T_ASSIGN: case T_DOTASSIGN: case T_PLUSEQ: case T_MINUSEQ:
                case T_MULEQ: case T_DIVEQ: case T_MODEQ: case T_ANDEQ: case T_OREQ:
                case T_XOREQ: case T_SHLEQ: case T_SHREQ: {
                    auto op = lex.tok;
                    lex.Next();
                    auto rhs = ParseExpr();
                    ExpectSemi("assignment statement");
                    // Bare `_ = expr` discard lowers to `let _ = expr;` (Tier 2).
                    if (op == T_ASSIGN) {
                        if (auto id = Is<Ident>(e); id && id->name == "_") {
                            auto vd = New<VarDecl>(e->line, false);
                            vd->names.push_back(id->name);
                            vd->inits.push_back(rhs);
                            b->stmts.push_back(Finish(vd, rhs->end));
                            return true;
                        }
                    }
                    b->stmts.push_back(Finish(New<Assign>(line, op, e, rhs)));
                    return true;
                }
                case T_INC: case T_DEC: {
                    auto op = lex.tok;
                    lex.Next();
                    ExpectSemi("increment statement");
                    b->stmts.push_back(Finish(New<IncDec>(line, op, e)));
                    return true;
                }
                case T_COMMA:
                    b->stmts.push_back(ParseMultiAssign(e, line));
                    return true;
                default: break;
            }
        }
        if (lex.tok == T_SEMI) {  // A ';' is always accepted, even when optional.
            Role(R_EXPR_SEMI);
            lex.Next();
            b->stmts.push_back(e);
            return true;
        }
        if (tailok && IsNext(T_RCURLY)) {
            b->tail = e;  // Trailing expression: the block's value.
            return false;
        }
        // Block-ended constructs stand as statements without a semicolon.
        if (stmt_ended) {
            b->stmts.push_back(e);
            return true;
        }
        // Optional semicolon at newline (Go/Swift ASI rule, Tier 2).
        if (lex.NewlineBefore() || (!tailok && (lex.tok == T_RCURLY || lex.tok == T_EOF))) {
            if (lex.prevtokstart) RoleAt(lex.prevtokstart, R_ASI_END);
            b->stmts.push_back(e);
            return true;
        }
        if (auto id = Is<Ident>(e); id && id->name == "yield")
            Error(cat("yield suspends a coro fn, and this is not the body of one; here it is a "
                      "name, and \'", TokStr(), "\' cannot follow it"));
        Error(cat("\';\' expected after expression, found \'", TokStr(), "\'"));
    }

    // `defer { ... }` and `defer s;` (§6.6), the latter a body of the one
    // statement s, which is one of the expression statements: a declaration
    // would be out of scope as soon as it ran, and a guard guards the rest
    // of a block, which the body has none of.
    Node *ParseDefer() {
        auto line = CurLine();
        lex.Next();
        Block *body;
        if (lex.tok == T_LCURLY) {
            body = ParseBlockExpr("defer body");
            if (lex.tok == T_SEMI) { Role(R_STMT_SEMI); lex.Next(); }  // A redundant ';' after the block.
        } else {
            switch (lex.tok) {
                case T_LET: case T_VAR: case T_CONST: case T_REUSABLE: case T_GUARD: case T_DEFER:
                case T_FN: case T_RECURSIVE: case T_THREADFN: case T_EXTERN: case T_EXPORT:
                case T_SIMD:
                    Error(cat("defer takes a statement or a block, not `", TokStr(), "`"));
                default:
                    if (AtFnModifier())
                        Error(cat("defer takes a statement or a block, not `", TokStr(), "`"));
                    break;
            }
            body = New<Block>(line);
            stmt_ended = false;
            ParseExprStatement(body, false);
            Finish(body);
        }
        return Finish(New<Defer>(line, body));
    }

    // `a, b = f();` or `a, b = x, y;` assigns a call's results or comma-separated
    // expressions to places that exist (§7.1), as `{ let r1, r2 = ...; a = r1; b = r2; }`
    // does: all RHS expressions run first into temps, then each target is assigned in order
    // (so `a, b = b, a` swaps cleanly). The results' names cannot be written, so nothing else
    // sees them, and the dump writes the statement back as it was (Block::Dump). `first` is
    // the first target, followed by the comma.
    Node *ParseMultiAssign(Node *first, Line line) {
        vector<Node *> targets = { first };
        while (IsNext(T_COMMA)) targets.push_back(ParseExpr());
        switch (lex.tok) {
            case T_DOTASSIGN: case T_PLUSEQ: case T_MINUSEQ: case T_MULEQ: case T_DIVEQ:
            case T_MODEQ: case T_ANDEQ: case T_OREQ: case T_XOREQ: case T_SHLEQ: case T_SHREQ:
                Error(cat("several targets take values with `=` alone, not `",
                          TokStr(), "` (§7.1)"));
            default: break;
        }
        if (lex.tok != T_ASSIGN)
            Error("several values exist only in `return a, b;`, `a, b = x, y;`, and in a call's"
                  " results, so a block or branch cannot end in `a, b`: return from each branch"
                  " instead (§7.1)");
        lex.Next();
        vector<Node *> rhss = { ParseExpr() };
        while (IsNext(T_COMMA)) rhss.push_back(ParseExpr());
        ExpectSemi("assignment statement");
        auto b = Finish(New<Block>(line));
        auto vd = Finish(New<VarDecl>(line, false));
        vd->results = true;
        for (size_t i = 0; i < targets.size(); i++)
            vd->names.push_back(ast.Intern(cat("result#", i + 1)));
        vd->inits = std::move(rhss);
        b->stmts.push_back(vd);
        for (size_t i = 0; i < targets.size(); i++)
            b->stmts.push_back(Finish(New<Assign>(line, T_ASSIGN, targets[i],
                                                  Finish(New<Ident>(line, vd->names[i])))));
        return b;
    }

    // `guard c; rest` is `if c { rest }`, and `guard c else { s } rest` is
    // `if c { rest } else { s }` (§6.4), where rest is the rest of the block
    // the guard is in: nothing after the parser sees a guard. The if stands
    // where the guard did, as the block's value where rest ends in one and
    // as its last statement otherwise.
    void ParseGuard(Block *b) {
        auto line = CurLine();
        lex.Next();
        auto saved_gc = in_guard_cond;
        in_guard_cond = true;
        Node *cond = nullptr;
        try { cond = ParseScrutinee(); } catch (...) { in_guard_cond = saved_gc; throw; }
        in_guard_cond = saved_gc;
        Block *elseb = nullptr;
        if (IsNext(T_ELSE)) {
            elseb = ParseBlockExpr("guard else");
            IsNext(T_SEMI);  // A redundant ';' after the block.
        } else {
            ExpectSemi("guard");
        }
        auto rest = New<Block>(line);
        ParseBlockBody(rest);  // Through the '}' that ends b.
        Finish(rest);
        auto ife = Finish(New<IfExpr>(line, cond, rest, elseb));
        if (rest->tail) b->tail = ife; else b->stmts.push_back(ife);
    }

    // Shared lowering of destructuring headers, `requires`, `old(...)` snapshots, and tail/void `ensures`
    // (used by both full `ParseFn` and `ResidentDevSession`'s incremental `ParseFnBodyAt`).
    void ApplyFnContractChecks(SFunction *sf, Block *body) {
        if (!sf || !body) return;
        size_t n_req = 0;
        if (!sf->requires_.empty()) {
            vector<Node *> pre;
            PushChecks(pre, sf->requires_, sf->requires_src, "requires");
            n_req = pre.size();
            body->stmts.insert(body->stmts.begin(), pre.begin(), pre.end());
        }
        size_t nhdrs = 0;
        {
            vector<Node *> hdrs;
            for (auto &pm : sf->params) {
                if (!pm.pat) continue;
                auto vd = New<VarDecl>(pm.line, pm.isvar);
                vd->pat = pm.pat;
                vd->byref = pm.pat_byref;
                vd->synthetic_header = true;
                vd->ns = curns;
                vd->inits.push_back(Finish(New<Ident>(pm.line, pm.name, curns)));
                hdrs.push_back(Finish(vd));
            }
            nhdrs = hdrs.size();
            if (!hdrs.empty())
                body->stmts.insert(body->stmts.begin(), hdrs.begin(), hdrs.end());
        }
        size_t n_clause = 0;
        if (sf->clause) n_clause = RequireAtEntry(sf, body, nhdrs + n_req);
        if (!sf->olds.empty()) {
            vector<Node *> snaps;
            for (size_t k = 0; k < sf->olds.size(); k++) {
                auto d = New<VarDecl>(sf->olds[k]->line, false);
                d->names.push_back(ast.Intern(cat("__old", k)));
                d->inits.push_back(sf->olds[k]->Clone(ast));
                snaps.push_back(d);
            }
            body->stmts.insert(body->stmts.begin() + nhdrs + n_req + n_clause, snaps.begin(), snaps.end());
        }
        if (!sf->ensures_.empty()) {
            if (body->tail) body->tail = EnsureResult(body->tail);
            else if (sf->rets.empty()) PushEnsures(body->stmts);
        }
    }
};

// Creates a synthetic source entry and Parser configured for parsing snippets inside `sf`.
inline Parser MakeSnippetParser(Ast &ast, SFunction *sf, string tag, string code,
                                int origin_fileidx = -1) {
    auto saved = std::make_unique<string>(std::move(code));
    int fidx = (int)ast.sources.size();
    ast.sources.emplace_back(cat("<", tag, ":", sf->qname, ">"), std::move(saved));
    while (ast.filepkg.size() < ast.sources.size()) ast.filepkg.push_back(0);
    if (origin_fileidx >= 0) ast.snippet_origin[fidx] = origin_fileidx;
    Parser p(ast, ast.sources[fidx].first, *ast.sources[fidx].second, fidx);
    p.curfn = sf;
    p.curns = sf->ns;
    return p;
}

// Wraps every exit of `sf->body` (returns, match-arm returns, tail expression, and void
// fallthrough) with statements produced by `emit_stmts(out)`. Skips nested functions/lambdas.
template<typename EmitStmts, typename MakeTmpName>
inline bool WrapFnExits(Ast &ast, SFunction *sf, EmitStmts &&emit_stmts, MakeTmpName &&make_tmp,
                        bool skip_trailing_ret_fallthrough) {
    bool ok = true;
    auto wrap_val = [&](Node *val) -> Node * {
        vector<Node *> post;
        if (!emit_stmts(post)) { ok = false; return val; }
        auto wb = ast.New<Block>(val->line);
        auto nm = make_tmp();
        auto vd = ast.New<VarDecl>(val->line, false);
        vd->names.push_back(nm);
        vd->inits.push_back(val);
        wb->stmts.push_back(vd);
        for (auto ps : post) wb->stmts.push_back(ps);
        wb->tail = ast.New<Ident>(val->line, nm, sf->ns);
        return wb;
    };
    auto wrap_ret = [&](Return *r) {
        if (r->vals.size() == 1) r->vals[0] = wrap_val(r->vals[0]);
    };
    function<void(Node *)> walk = [&](Node *n) {
        if (!n || !ok || Is<FnDecl>(n) || Is<FunVal>(n)) return;
        if (auto blk = Is<Block>(n)) {
            for (size_t i = 0; i < blk->stmts.size(); i++) {
                if (auto r = Is<Return>(blk->stmts[i])) {
                    if (r->vals.empty()) {
                        vector<Node *> post;
                        if (!emit_stmts(post)) { ok = false; return; }
                        blk->stmts.insert(blk->stmts.begin() + i, post.begin(), post.end());
                        i += post.size();
                    } else {
                        wrap_ret(r);
                    }
                    continue;
                }
                walk(blk->stmts[i]);
            }
            if (auto r = Is<Return>(blk->tail)) {
                if (r->vals.empty()) {
                    vector<Node *> post;
                    if (!emit_stmts(post)) { ok = false; return; }
                    for (auto ps : post) blk->stmts.push_back(ps);
                } else {
                    wrap_ret(r);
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
                        if (!emit_stmts(post)) { ok = false; return; }
                        auto wb = ast.New<Block>(r->line);
                        for (auto ps : post) wb->stmts.push_back(ps);
                        wb->tail = r;
                        arm.body = wb;
                    } else {
                        wrap_ret(r);
                    }
                } else {
                    walk(arm.body);
                }
            }
            return;
        }
        if (auto r = Is<Return>(n)) {
            wrap_ret(r);
            return;
        }
        RunChildren(n, walk);
    };
    walk(sf->body);
    if (!ok) return false;
    if (sf->body->tail && !Is<Return>(sf->body->tail)) {
        sf->body->tail = wrap_val(sf->body->tail);
        if (!ok) return false;
    } else if (sf->rets.empty() && !Is<Return>(sf->body->tail)) {
        bool ends_with_ret = !sf->body->stmts.empty() && Is<Return>(sf->body->stmts.back());
        if (!skip_trailing_ret_fallthrough || !ends_with_ret) {
            vector<Node *> post;
            if (!emit_stmts(post)) return false;
            for (auto ps : post) sf->body->stmts.push_back(ps);
        }
    }
    return true;
}

GOOSE_IMPL bool InjectContractClause(Ast &ast, SFunction *sf, bool is_ensures, const string &expr,
                                     int origin_fileidx) {
    if (!sf || !sf->body || sf->isextern) return false;
    if (sf->trusted && origin_fileidx >= 0 && origin_fileidx != sf->line.fileidx) return false;
    auto p = MakeSnippetParser(ast, sf, "check-contract", expr, origin_fileidx);
    auto old_count = sf->olds.size();
    p.oldsink = is_ensures ? &sf->olds : nullptr;
    Node *clause = nullptr;
    try { clause = p.ParseExpr(); } catch (...) { return false; }
    p.oldsink = nullptr;
    if (!clause || p.lex.tok != T_EOF) return false;
    auto text = ast.Intern(expr);
    auto emit_check = [&](vector<Node *> &out, const char *kind) -> bool {
        vector<Node *> one = { clause };
        vector<string_view> onet = { text };
        p.PushChecks(out, one, onet, kind);
        return true;
    };
    if (!is_ensures) {
        sf->requires_.push_back(clause);
        sf->requires_src.push_back(text);
        vector<Node *> pre;
        emit_check(pre, "requires");
        sf->body->stmts.insert(sf->body->stmts.begin(), pre.begin(), pre.end());
        return true;
    }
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
    return WrapFnExits(
        ast, sf,
        [&](vector<Node *> &out) { return emit_check(out, "ensures"); },
        []() -> string_view { return "result"; },
        /*skip_trailing_ret_fallthrough=*/false);
}

// Unified Stage-3 `@verify::shadow("pure_ref"[, "fallback"[, sample_every]])` wrapper injector
// for BOTH `extern fn` and normal/trusted Goose `fn` (single- and multi-return, unnamed/`_`
// params, NaN-safe float equality, zero Z3 `ensures_` pollution). Rejects mutable ref/slice,
// linear, var, generic, void, and self-referential targets. When `fallback_name` is provided in
// `--release`, emits a lock-free sampled atomic circuit-breaker (safe under `par for` & `pure fn`)
// that returns `fallback_name` (never aborts) upon mismatch and latches for all future calls.
GOOSE_IMPL bool InjectShadowWrapper(Ast &ast, SFunction *sf, const string &ref_name,
                                    int origin_fileidx, const string &fallback_name,
                                    uint64_t sample_every) {
    if (!sf || sf->shadow_wrapped || sf->rets.empty() || !sf->generics.empty() || ref_name.empty())
        return false;
    if (sf->iscoro || sf->isthread || sf->isnested) return false;
    if (!sf->isextern && !sf->body) return false;
    // Reject linear return types (calling ref_name would duplicate/leak a linear value).
    for (auto rt : sf->rets) {
        if (!rt || rt->lq) return false;
    }
    // Validate qualified Goose identifiers `[A-Za-z_][A-Za-z0-9_]*(::...)*`.
    auto valid_qident = [](string_view s) -> bool {
        if (s.empty()) return false;
        size_t pos = 0;
        while (pos < s.size()) {
            auto sep = s.find("::", pos);
            auto seg = sep == string_view::npos ? s.substr(pos) : s.substr(pos, sep - pos);
            if (seg.empty()) return false;
            unsigned char c0 = (unsigned char)seg[0];
            if (!(isalpha(c0) || c0 == '_')) return false;
            for (size_t i = 1; i < seg.size(); i++) {
                unsigned char c = (unsigned char)seg[i];
                if (!(isalnum(c) || c == '_')) return false;
            }
            if (sep == string_view::npos) break;
            pos = sep + 2;
            if (pos >= s.size()) return false;
        }
        return true;
    };
    auto is_self_name = [&](string_view nm) -> bool {
        return nm == sf->qname || (!sf->ns.empty() && nm == sf->name);
    };
    if (!valid_qident(ref_name) || is_self_name(ref_name)) return false;
    if (!fallback_name.empty()) {
        if (!valid_qident(fallback_name) || is_self_name(fallback_name)) return false;
        if (sample_every < 1 || sample_every > 65536 || (sample_every & (sample_every - 1)) != 0)
            return false;
    }
    const bool release_cb = ast.target.release && !fallback_name.empty();
    if (release_cb && ast.shadow_cb_slots >= 256) return false;
    // Reject untyped, mutable, or linear parameters (cannot safely be passed twice to raw + pure_ref).
    for (auto &pm : sf->params) {
        if (pm.isvar || !pm.type) return false;
        if (pm.type->lq) return false;
        if ((pm.type->kind == TY_REF || pm.type->kind == TY_SLICE) && !pm.type->cq) return false;
    }

    auto raw_name = ast.Intern(cat("__gs_shadow_raw_", sf->name, "_", ast.functions.size()));
    auto sep0 = ref_name.find("::");
    string_view ref_head = sep0 == string::npos ? string_view(ref_name) : string_view(ref_name).substr(0, sep0);
    auto fb_sep0 = fallback_name.find("::");
    string_view fb_head = fallback_name.empty() ? string_view()
        : (fb_sep0 == string::npos ? string_view(fallback_name) : string_view(fallback_name).substr(0, fb_sep0));
    vector<string_view> wrapper_pnames;
    wrapper_pnames.reserve(sf->params.size());
    string arglist;
    for (size_t i = 0; i < sf->params.size(); i++) {
        string_view pn = sf->params[i].name;
        bool collides = pn.empty() || pn == "_" || pn == "abort" || pn == ref_name ||
                        pn == ref_head || (!fallback_name.empty() && (pn == fallback_name || pn == fb_head)) ||
                        pn == raw_name || pn.rfind("__gs_sh_", 0) == 0 ||
                        pn.rfind("__gs_sp", 0) == 0 || pn.rfind("__gs_shadow_", 0) == 0;
        if (collides) {
            if (!pn.empty() && pn != "_" && (!sf->requires_.empty() || !sf->ensures_.empty()))
                return false;
            pn = ast.Intern(cat("__gs_sp", i));
        }
        wrapper_pnames.push_back(pn);
        if (i) arglist += ", ";
        arglist += pn;
    }

    // Single-pass NaN-safe equality emitter: handles `f32`/`f64` (including resolved aliases)
    // and plain non-sealed structs with float fields so `NaN == NaN` never causes a false trip.
    function<pair<string, bool>(TypeExpr *, const string &, const string &, int)> emit_eq =
        [&](TypeExpr *t, const string &a, const string &b, int depth) -> pair<string, bool> {
            if (t && t->kind == TY_FLT)
                return { cat("(", a, " == ", b, " || (", a, " != ", a, " && ", b, " != ", b, "))"), true };
            if (t && t->kind == TY_STRUCT && t->struc && t->struc->st &&
                t->struc->args.empty() && depth < 4) {
                auto *st = t->struc->st;
                if (st->generics.empty() && !st->issealed && !st->coro && !st->broken && !st->fields.empty()) {
                    string s;
                    bool any_flt = false;
                    for (auto &f : st->fields) {
                        if (f.ispad || f.hidden || f.name.empty()) continue;
                        auto [feq, hf] = emit_eq(f.type, cat(a, ".", f.name), cat(b, ".", f.name), depth + 1);
                        if (hf) any_flt = true;
                        if (!s.empty()) s += " && ";
                        s += feq;
                    }
                    if (any_flt && !s.empty()) return { cat("(", s, ")"), true };
                }
            }
            return { cat("(", a, " == ", b, ")"), false };
        };

    string gvars, rvars, eqs;
    for (size_t i = 0; i < sf->rets.size(); i++) {
        if (i) { gvars += ", "; rvars += ", "; eqs += " && "; }
        string gn = cat("__gs_sh_g", i);
        string rn = cat("__gs_sh_r", i);
        gvars += gn;
        rvars += rn;
        eqs += emit_eq(sf->rets[i], gn, rn, 0).first;
    }

    auto canon_name = [&](const string &nm) -> string {
        if (!sf->ns.empty() && nm.find("::") == string::npos) return cat(sf->ns, "::", nm);
        return nm;
    };
    string body_src;
    if (release_cb) {
        if (!ast.NS("").functionmap.count(ast.Intern("__gs_shadow_probe"))) {
            string rt_src =
                "pure extern fn __gs_shadow_probe(slot: u64, mask: u64) -> u64 = \"gs_shadow_probe\";\n"
                "pure extern fn __gs_shadow_trip(slot: u64) = \"gs_shadow_trip\";\n";
            int spkg = 0;
            for (int i = 0; i < (int)ast.packages.size(); i++)
                if (ast.packages[i].stdlib) { spkg = i; break; }
            while (ast.filepkg.size() < ast.sources.size()) ast.filepkg.push_back(0);
            ast.sources.emplace_back("<shadow-rt>", make_unique<string>(std::move(rt_src)));
            ast.filepkg.push_back(spkg);
            int ridx = (int)ast.sources.size() - 1;
            Parser sub(ast, ast.sources[ridx].first, *ast.sources[ridx].second, ridx);
            sub.is_sub_parser = true;
            sub.ParseTop();
        }
        uint64_t slot = ast.shadow_cb_slots;
        uint64_t mask = sample_every - 1;
        string fb_ret = (canon_name(fallback_name) == canon_name(ref_name))
                            ? rvars : cat(fallback_name, "(", arglist, ")");
        body_src = cat("{\n"
                       "    let __gs_sh_m = ::__gs_shadow_probe(", slot, ", ", mask, ");\n"
                       "    if __gs_sh_m == 2 { return ", fallback_name, "(", arglist, "); }\n"
                       "    let ", gvars, " = ", raw_name, "(", arglist, ");\n"
                       "    if __gs_sh_m == 1 {\n"
                       "        let ", rvars, " = ", ref_name, "(", arglist, ");\n"
                       "        if !(", eqs, ") {\n"
                       "            ::__gs_shadow_trip(", slot, ");\n"
                       "            return ", fb_ret, ";\n"
                       "        }\n"
                       "    }\n"
                       "    return ", gvars, ";\n"
                       "}");
    } else {
        auto msg = cat("shadow mismatch: ", sf->qname, " != ", ref_name);
        body_src = cat("{\n"
                       "    let ", gvars, " = ", raw_name, "(", arglist, ");\n"
                       "    let ", rvars, " = ", ref_name, "(", arglist, ");\n"
                       "    if !(", eqs, ") { abort(\"", msg, "\"); }\n"
                       "    return ", gvars, ";\n"
                       "}");
    }
    // Parse wrapper body FIRST before mutating AST or registering `raw`.
    auto p = MakeSnippetParser(ast, sf, "shadow-wrap", body_src, origin_fileidx);
    Block *blk = nullptr;
    try { blk = p.ParseBlockExpr("shadow-wrap"); } catch (...) { return false; }
    if (!blk) return false;

    if (release_cb) ast.shadow_cb_slots++;
    sf->shadow_wrapped = true;

    auto raw = new SFunction();
    raw->name = raw_name;
    raw->ns = sf->ns;
    raw->qname = ast.QualifiedName(raw->ns, raw->name);
    raw->line = sf->line;
    raw->end = sf->end;
    raw->params = sf->params;
    for (auto &pm : raw->params) pm.defaultval = nullptr;
    raw->rets = sf->rets;
    raw->has_rets = sf->has_rets;
    raw->ispure = sf->ispure;
    raw->isrec = sf->isrec;
    raw->trusted = sf->trusted;
    raw->checkfree = sf->checkfree;
    raw->abortfree = sf->abortfree;
    raw->issimd = sf->issimd;
    raw->isextern = sf->isextern;
    if (sf->isextern) {
        raw->cname = sf->cname;
        raw->dylib = sf->dylib;
        raw->readsalltops = sf->readsalltops;
        raw->takesloc = sf->takesloc;
    }
    raw->body = sf->body;
    ast.functions.push_back(raw);
    ast.NS(raw->ns).functionmap[raw->name].push_back(raw);

    for (size_t i = 0; i < sf->params.size(); i++) sf->params[i].name = wrapper_pnames[i];
    if (sf->isextern) {
        sf->isextern = false;
        sf->cname.clear();
        sf->dylib.clear();
        sf->readsalltops = false;
        sf->takesloc = false;
    }
    sf->checkfree = false;
    if (!release_cb) sf->abortfree = false;
    sf->issimd = false;
    sf->body = blk;
    return true;
}

GOOSE_IMPL bool InstrumentFnBody(Ast &ast, SFunction *sf, const string &before_code,
                                 const string &after_code, int origin_fileidx) {
    if (!sf || !sf->body || sf->isextern) return false;
    if (sf->trusted && origin_fileidx >= 0 && origin_fileidx != sf->line.fileidx) return false;
    auto parse_stmts = [&](const string &code, vector<Node *> &out) -> bool {
        if (code.empty()) return true;
        auto p = MakeSnippetParser(ast, sf, "instrument", cat("{\n", code, "\n}"), origin_fileidx);
        Block *blk = nullptr;
        try { blk = p.ParseBlockExpr("instrument"); } catch (...) { return false; }
        if (!blk) return false;
        for (auto st : blk->stmts) out.push_back(st);
        if (blk->tail) out.push_back(blk->tail);
        return true;
    };
    if (!before_code.empty()) {
        vector<Node *> pre;
        if (!parse_stmts(before_code, pre)) return false;
        size_t at = 0;
        while (at < sf->body->stmts.size()) {
            auto s = sf->body->stmts[at];
            if (auto ie = Is<IfExpr>(s); ie && ie->contract == 1) { at++; continue; }
            if (auto vd = Is<VarDecl>(s); vd && vd->names.size() == 1 &&
                vd->names[0].rfind("__old", 0) == 0) {
                at++; continue;
            }
            break;
        }
        sf->body->stmts.insert(sf->body->stmts.begin() + at, pre.begin(), pre.end());
    }
    if (!after_code.empty()) {
        return WrapFnExits(
            ast, sf,
            [&](vector<Node *> &out) { return parse_stmts(after_code, out); },
            [&]() { return ast.Intern(cat("__gs_wrap_ret_", ast.wrap_uid++)); },
            /*skip_trailing_ret_fallthrough=*/true);
    }
    return true;
}

}  // namespace goose
