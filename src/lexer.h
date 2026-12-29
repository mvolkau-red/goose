// Goose compiler — lexer. A hand-written scanner: one big switch over the next
// character. Input is 0-terminated, so only the 0 case checks for end of input.
#pragma once

namespace goose {

// X-macro token tables: expanded for the enum and for the display-name function.
#define TOKENS_MISC \
    F(T_EOF,      "end of file") \
    F(T_IDENT,    "identifier") \
    F(T_INTLIT,   "integer literal") \
    F(T_FLTLIT,   "float literal") \
    F(T_STRLIT,   "string literal") \
    F(T_TAGSTR,   "tagged string")

#define TOKENS_PUNCT \
    F(T_LPAREN,   "(")   F(T_RPAREN,   ")") \
    F(T_LBRACKET, "[")   F(T_RBRACKET, "]") \
    F(T_LCURLY,   "{")   F(T_RCURLY,   "}") \
    F(T_COMMA,    ",")   F(T_SEMI,     ";")  F(T_COLON, ":")  F(T_QUESTION, "?") \
    F(T_COLONCOLON, "::") \
    F(T_DOT,      ".")   F(T_DOTDOT,   "..") F(T_DOTDOTEQ, "..=") F(T_DOTASSIGN, ".=") \
    F(T_DOTEQ,    ".==") F(T_DOTNEQ,   ".!=") \
    F(T_PLUS,     "+")   F(T_MINUS,    "-")  F(T_MUL,   "*")  F(T_DIV, "/")  F(T_MOD, "%") \
    F(T_PLUSEQ,   "+=")  F(T_MINUSEQ,  "-=") F(T_MULEQ, "*=") F(T_DIVEQ, "/=") F(T_MODEQ, "%=") \
    F(T_ANDEQ,    "&=")  F(T_OREQ,     "|=") F(T_XOREQ, "^=") \
    F(T_INC,      "++")  F(T_DEC,      "--") \
    F(T_ASSIGN,   "=")   F(T_EQ,       "==") F(T_NEQ,   "!=") \
    F(T_LT,       "<")   F(T_GT,       ">")  F(T_LTEQ,  "<=") F(T_GTEQ, ">=") \
    F(T_SHL,      "<<")  F(T_SHR,      ">>") F(T_SHLEQ, "<<=") F(T_SHREQ, ">>=") \
    F(T_NOT,      "!")   F(T_BITNOT,   "~") \
    F(T_BITAND,   "&")   F(T_BITOR,    "|")  F(T_XOR,   "^") \
    F(T_ANDAND,   "&&")  F(T_OROR,     "||")  F(T_QQ, "??") \
    F(T_ARROW,    "->")  F(T_FATARROW, "=>") F(T_HASH, "#") F(T_AT, "@")

#define TOKENS_KEYWORDS \
    F(T_IMPORT,   "import")    F(T_NAMESPACE, "namespace") \
    F(T_STRUCT,   "struct")    F(T_ENUM,     "enum") \
    F(T_TYPE,     "type")      F(T_FN,       "fn")      F(T_THREADFN, "thread_fn") \
    F(T_EXPORT,   "export")    F(T_SIMD,     "simd") \
    F(T_RECURSIVE, "recursive") F(T_LET,     "let")     F(T_VAR,    "var") \
    F(T_EXTERN,   "extern")    F(T_CONST,    "const") \
    F(T_PAD,      "pad")       F(T_REUSABLE, "reusable") \
    F(T_IF,       "if")        F(T_ELSE,     "else")    F(T_WHILE,  "while") \
    F(T_FOR,      "for")       F(T_IN,       "in")      F(T_LOOP,   "loop") \
    F(T_BLOCK,    "block")     F(T_GUARD,    "guard")   F(T_MATCH,  "match") \
    F(T_DEFER,    "defer") \
    F(T_RETURN,   "return")    F(T_BREAK,  "break") \
    F(T_CONTINUE, "continue")  F(T_AS,       "as") \
    F(T_TRUE,     "true")      F(T_FALSE,    "false")   F(T_NULLLIT, "null") \
    F(T_SELF,     "self") \
    F(T_TBOOL,    "bool")      F(T_TVARINT,  "varint") \
    F(T_TI8,      "i8")  F(T_TI16, "i16") F(T_TI32, "i32") F(T_TI64, "i64") \
    F(T_TU8,      "u8")  F(T_TU16, "u16") F(T_TU32, "u32") F(T_TU64, "u64") \
    F(T_TF32,     "f32") F(T_TF64, "f64")

enum TType {
    #define F(t, s) t,
    TOKENS_MISC TOKENS_PUNCT TOKENS_KEYWORDS
    #undef F
};

inline const char *TName(TType t) {
    static const char *names[] = {
        #define F(t, s) s,
        TOKENS_MISC TOKENS_PUNCT TOKENS_KEYWORDS
        #undef F
    };
    return names[t];
}

// 256-byte ASCII tables: locale-independent and branchless vs isalpha/isalnum.
inline constexpr bool kIdentStart[256] = {
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,
    0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,0,
};
inline constexpr bool kIdentCont[256] = {
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 1,1,1,1,1,1,1,1,1,1,0,0,0,0,0,0,
    0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,
    0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,0,
};
inline bool IsIdentStart(char c) { return kIdentStart[(uint8_t)c]; }
inline bool IsIdentCont(char c)  { return kIdentCont[(uint8_t)c]; }

// The UTF-8 sequence at p in 0-terminated text, where its bytes make one;
// empty for a byte that is no character on its own, which a message must not
// quote: a diagnostic is text, and the server sends it as JSON, which is
// UTF-8 throughout.
inline string_view Utf8CharAt(const char *p) { return Utf8CharAt(p, p + strnlen(p, 4)); }

// What a message calls the character at p: quoted, with its code point
// where it is not ASCII, or the byte's value where it is no character.
inline string QuotedCharAt(const char *p) {
    auto seq = Utf8CharAt(p);
    if (seq.empty()) return cat("byte ", (int)(uint8_t)*p);
    auto s = cat("'", seq, "'");
    if (seq.size() == 1) return cat(s, " (", (int)(uint8_t)*p, ")");
    uint32_t cp = (uint8_t)seq[0] & (0xFFu >> (seq.size() + 1));
    for (size_t i = 1; i < seq.size(); i++) cp = (cp << 6) | ((uint8_t)seq[i] & 0x3F);
    char buf[16];
    snprintf(buf, sizeof buf, " (U+%04X)", (unsigned)cp);
    return s + buf;
}

// Pre-tokenized immutable token entry for Stage 36A stdlib cache replay.
struct CachedToken {
    TType tok;
    uint32_t attr_off, attr_len;
    uint32_t doc_off, doc_len;
    uint32_t p_off, linestart_off, toklinestart_off;
    uint32_t prevend_off, prevendlinestart_off, prevtokstart_off;
    uint32_t stag_off, stag_len;
    int32_t line, tokline, prevendline, curlies;
    int32_t sval_idx;
    int64_t ival;
    double fval;
    uint8_t flags;   // bit 0: iuns, bit 1: smultiline
};

// Single-pass SWAR lexer with 256-byte ASCII tables + optional cached-token replay.
struct Lexer {
    const char *p = nullptr;         // Scan position in the 0-terminated source.
    const char *linestart = nullptr;
    int line = 1;
    string_view filename;
    const char *source = nullptr;    // The whole text, for the line an error echoes.
    // The terminating NUL. A NUL before it is a byte of the input.
    const char *end = nullptr;
    int fileidx = 0;                 // The file's index in Ast::sources, for diagnostics.

    // One past the previous token: where a construct that ended with it
    // ends (Parser::PrevEnd), plus its start pointer for ASI role tagging.
    const char *prevend = nullptr;
    const char *prevendlinestart = nullptr;
    const char *prevtokstart = nullptr;
    int prevendline = 1;

    // Current token.
    TType tok = T_EOF;
    string_view attr;                // Source text of ident/literal tokens.
    int64_t ival = 0;                // T_INTLIT value (also char literals).
    bool iuns = false;               // T_INTLIT above i64.max: a u64 constant.
    double fval = 0;                 // T_FLTLIT value.
    string sval;                     // T_STRLIT / T_TAGSTR decoded value.
    string_view stag;                // T_TAGSTR leading tag identifier.
    bool smultiline = false;         // T_STRLIT: a """ string spanning lines.
    int tokline = 1;
    const char *toklinestart = nullptr;
    // A token's scan is under way: an error raised now is the lexer's own,
    // with the scan position inside the token (SkipBrokenToken).
    bool scanning = false;
    // The documentation above the current token: the run of // comment
    // lines, each on a line of its own and directly below the one before,
    // that ends on the line before the token; from the first // to the end
    // of the last line. Empty for a token with none.
    string_view doc;
    // The `{` scanned so far less the `}`, the current token's included
    // (DepthBefore).
    int curlies = 0;
    bool silent = false;

    // Optional Stage 36A cached-token replay (immutable stdlib files).
    const vector<CachedToken> *ctoks = nullptr;
    const vector<string> *csvals = nullptr;
    size_t cidx = 0;

    void ApplyCached(size_t idx) {
        if (!ctoks || ctoks->empty()) return;
        if (idx >= ctoks->size()) idx = ctoks->size() - 1;
        cidx = idx;
        const auto &ct = (*ctoks)[idx];
        tok = ct.tok;
        attr = ct.attr_len ? string_view(source + ct.attr_off, ct.attr_len) : string_view(source + ct.attr_off, 0);
        doc = ct.doc_len ? string_view(source + ct.doc_off, ct.doc_len) : string_view();
        p = source + ct.p_off;
        linestart = source + ct.linestart_off;
        toklinestart = source + ct.toklinestart_off;
        prevend = source + ct.prevend_off;
        prevendlinestart = source + ct.prevendlinestart_off;
        prevtokstart = source + ct.prevtokstart_off;
        stag = ct.stag_len ? string_view(source + ct.stag_off, ct.stag_len) : string_view();
        line = ct.line;
        tokline = ct.tokline;
        prevendline = ct.prevendline;
        curlies = ct.curlies;
        ival = ct.ival;
        fval = ct.fval;
        iuns = (ct.flags & 1) != 0;
        smultiline = (ct.flags & 2) != 0;
        if (ct.sval_idx >= 0 && csvals && (size_t)ct.sval_idx < csvals->size())
            sval = (*csvals)[(size_t)ct.sval_idx];
        else
            sval.clear();
        scanning = false;
    }

    Lexer() = default;
    Lexer(string_view, string &&, int = -1) = delete;
    Lexer(string_view _filename, const string &text, int _fileidx = -1,
          const vector<CachedToken> *_ctoks = nullptr,
          const vector<string> *_csvals = nullptr)
        : Lexer(_filename, text.c_str(), _fileidx, text.c_str() + text.size(), _ctoks, _csvals) {}
    Lexer(string_view _filename, const char *_source, int _fileidx = 0,
          const char *_end = nullptr,
          const vector<CachedToken> *_ctoks = nullptr,
          const vector<string> *_csvals = nullptr)
        : p(_source), linestart(_source), filename(_filename), source(_source),
          end(_end ? _end : (_source ? _source + strlen(_source) : nullptr)), fileidx(_fileidx),
          prevend(_source), prevendlinestart(_source), prevtokstart(_source),
          ctoks(_ctoks), csvals(_csvals) {
        if (ctoks && !ctoks->empty()) {
            ApplyCached(0);
            return;
        }
        // Skip a POSIX shebang (`#!/usr/bin/env -S goose run`) on line 1, without
        // colliding with a standalone `#!note` attribute on line 1.
        if (p[0] == '#' && p[1] == '!') {
            const char *q = p + 2;
            while (*q == ' ' || *q == '\t') q++;
            if (*q == '/') {
                while (*p && *p != '\n') p++;
            }
        }
        Next();
    }

    // Whether a newline separated the previous token from the current token (Go/Swift ASI).
    bool NewlineBefore() const { return tokline > prevendline; }

    [[noreturn]] void Error(const string &msg) { ErrorAt(msg, tokline, toklinestart); }

    // How many braces are open before the current token, which is where a
    // recovering parse is (Parser::SkipBody).
    int DepthBefore() const { return curlies - (tok == T_LCURLY) + (tok == T_RCURLY); }

    // Length-switched keyword lookup: zero hash probes or heap state.
    static constexpr TType LookupKeyword(string_view s) {
        switch (s.size()) {
            case 2:
                if (s == "fn") return T_FN;
                if (s == "if") return T_IF;
                if (s == "in") return T_IN;
                if (s == "as") return T_AS;
                if (s == "i8") return T_TI8;
                if (s == "u8") return T_TU8;
                return T_IDENT;
            case 3:
                switch (s[0]) {
                    case 'l': if (s == "let") return T_LET; break;
                    case 'v': if (s == "var") return T_VAR; break;
                    case 'f':
                        if (s == "for") return T_FOR;
                        if (s == "f32") return T_TF32;
                        if (s == "f64") return T_TF64;
                        break;
                    case 'i':
                        if (s == "i16") return T_TI16;
                        if (s == "i32") return T_TI32;
                        if (s == "i64") return T_TI64;
                        break;
                    case 'u':
                        if (s == "u16") return T_TU16;
                        if (s == "u32") return T_TU32;
                        if (s == "u64") return T_TU64;
                        break;
                    case 'p': if (s == "pad") return T_PAD; break;
                }
                return T_IDENT;
            case 4:
                switch (s[0]) {
                    case 'e':
                        if (s == "else") return T_ELSE;
                        if (s == "enum") return T_ENUM;
                        break;
                    case 't':
                        if (s == "true") return T_TRUE;
                        if (s == "type") return T_TYPE;
                        break;
                    case 'n': if (s == "null") return T_NULLLIT; break;
                    case 's':
                        if (s == "self") return T_SELF;
                        if (s == "simd") return T_SIMD;
                        break;
                    case 'b': if (s == "bool") return T_TBOOL; break;
                    case 'l': if (s == "loop") return T_LOOP; break;
                }
                return T_IDENT;
            case 5:
                switch (s[0]) {
                    case 'c': if (s == "const") return T_CONST; break;
                    case 'f': if (s == "false") return T_FALSE; break;
                    case 'w': if (s == "while") return T_WHILE; break;
                    case 'm': if (s == "match") return T_MATCH; break;
                    case 'b':
                        if (s == "break") return T_BREAK;
                        if (s == "block") return T_BLOCK;
                        break;
                    case 'g': if (s == "guard") return T_GUARD; break;
                    case 'd': if (s == "defer") return T_DEFER; break;
                }
                return T_IDENT;
            case 6:
                switch (s[0]) {
                    case 'r': if (s == "return") return T_RETURN; break;
                    case 's': if (s == "struct") return T_STRUCT; break;
                    case 'i': if (s == "import") return T_IMPORT; break;
                    case 'e':
                        if (s == "extern") return T_EXTERN;
                        if (s == "export") return T_EXPORT;
                        break;
                    case 'v': if (s == "varint") return T_TVARINT; break;
                }
                return T_IDENT;
            case 8:
                if (s == "continue") return T_CONTINUE;
                if (s == "reusable") return T_REUSABLE;
                return T_IDENT;
            case 9:
                if (s == "namespace") return T_NAMESPACE;
                if (s == "thread_fn") return T_THREADFN;
                if (s == "recursive") return T_RECURSIVE;
                return T_IDENT;
            default:
                return T_IDENT;
        }
    }

    static constexpr bool VerifyKeywordTable() {
        #define F(name, str) if (LookupKeyword(str) != name) return false;
        TOKENS_KEYWORDS
        #undef F
        return true;
    }

    // Lightweight private constructor for PeekTok(): skips copying sval.
    struct PeekTag {};
    Lexer(const Lexer &o, PeekTag)
        : p(o.p), linestart(o.linestart), line(o.line), filename(o.filename), source(o.source),
          end(o.end), fileidx(o.fileidx), prevend(o.prevend), prevendlinestart(o.prevendlinestart),
          prevtokstart(o.prevtokstart), prevendline(o.prevendline), tok(o.tok),
          tokline(o.tokline), toklinestart(o.toklinestart), curlies(o.curlies),
          ctoks(o.ctoks), csvals(o.csvals), cidx(o.cidx) {}

    TType PeekTok() const {
        if (ctoks && !ctoks->empty()) {
            size_t ni = cidx + 1 < ctoks->size() ? cidx + 1 : ctoks->size() - 1;
            return (*ctoks)[ni].tok;
        }
        Lexer copy(*this, PeekTag {});
        copy.silent = true;
        try {
            copy.Next();
        } catch (CompileError &) {
            return T_EOF;
        }
        return copy.tok;
    }

    pair<TType, string_view> PeekTokAttr() const {
        if (ctoks && !ctoks->empty()) {
            size_t ni = cidx + 1 < ctoks->size() ? cidx + 1 : ctoks->size() - 1;
            const auto &ct = (*ctoks)[ni];
            return { ct.tok, string_view(source + ct.attr_off, ct.attr_len) };
        }
        Lexer copy(*this, PeekTag {});
        try {
            copy.Next();
        } catch (CompileError &) {
            return { T_EOF, {} };
        }
        return { copy.tok, copy.attr };
    }

    // An error on a line of the source, which its text echoes, with a caret
    // under the given position, else under the token's start where the line
    // is the token's. The caret's column is the error's; it extends over the
    // token where the caret is at one that lies on one line, else one byte.
    [[noreturn]] void ErrorAt(const string &msg, int errline, const char *errlinestart,
                              const char *caret = nullptr) {
        if (silent) throw CompileError {};
        auto d = Diagnose(msg, errline, errlinestart, caret);
        throw CompileError { d.text, { d } };
    }

    bool AtEnd(const char *q) const { return q >= end; }

    // The diagnostic ErrorAt would throw, for one the parser reports and
    // goes on past.
    Diagnostic Diagnose(const string &msg, int errline, const char *errlinestart,
                        const char *caret = nullptr) {
        Diagnostic d;
        d.where = { fileidx, errline, 0, 0, 0 };
        d.message = msg;
        if (errlinestart) {
            auto lineend = errlinestart;
            while (!AtEnd(lineend) && *lineend != '\n' && *lineend != '\r') lineend++;
            auto caretpos = caret ? caret : errlinestart == toklinestart ? attr.data() : nullptr;
            if (caretpos && caretpos >= errlinestart && caretpos <= lineend) {
                d.where.col = (int)(caretpos - errlinestart) + 1;
                auto len = caretpos == attr.data() && attr.find('\n') == string_view::npos
                               ? attr.size() : (size_t)0;
                d.where.endline = errline;
                d.where.endcol = d.where.col + (int)max<size_t>(len, 1);
            }
        }
        auto src = errlinestart
                       ? string_view(source, (size_t)(end - source))
                       : string_view();
        d.text = RenderDiagnostic(d, filename, src);
        return d;
    }

    // Where the parser recovers from an error the scan of a token raised
    // (`scanning`: an escape, a character or a string the lexer rejected),
    // the rest of that token is no token either: the scan goes on after
    // the line, or for a """ string or /* comment after its closing delimiter
    // where it has one.
    void SkipBrokenToken() {
        ctoks = nullptr;
        csvals = nullptr;
        if (!scanning) return;
        auto start = attr.data();
        auto qstart = start;
        if (IsIdentStart(*qstart)) while (IsIdentCont(*qstart)) qstart++;
        if (qstart[0] == '"' && qstart[1] == '"' && qstart[2] == '"') {
            const char *close = nullptr;
            if (end) {
                auto rest = string_view(qstart + 3, (size_t)(end - (qstart + 3)));
                auto pos = rest.find("\"\"\"");
                if (pos != string_view::npos) close = qstart + 3 + pos;
            } else {
                close = strstr(qstart + 3, "\"\"\"");
            }
            if (close) {
                // `line` counts the line breaks before linestart, which
                // LexRawString moves past p through the lines it checked
                // before the one it raised the error on.
                for (auto q = linestart; q < close; q++) {
                    if (*q == '\r' && q[1] != '\n') BareCarriageReturn(q);
                    if (*q == '\n') { line++; linestart = q + 1; }
                }
                p = close + 3;
                Next();
                return;
            }
        }
        if (start[0] == '/' && start[1] == '*') {
            auto q = start + 2;
            for (auto nesting = 1; nesting && !AtEnd(q);) {
                switch (*q++) {
                    case '\r': if (*q != '\n') BareCarriageReturn(q - 1); break;
                    case '*': if (*q == '/') { q++; nesting--; } break;
                    case '/': if (*q == '*') { q++; nesting++; } break;
                }
            }
            for (auto s = linestart; s < q; s++)
                if (*s == '\n') { line++; linestart = s + 1; }
            p = q;
            Next();
            return;
        }
        while (!AtEnd(p) && *p != '\n' && *p != '\r') p++;
        Next();
    }

    [[noreturn]] void BareCarriageReturn(const char *at) {
        // Past a lone CR, the lexer and the editor disagree on line numbers.
        // Mark EOF immediately so parser recovery does not read a stale token.
        p = end;
        tok = T_EOF;
        scanning = false;
        ErrorAt("a carriage return without a line feed after it: line endings are LF "
                "or CRLF", line, linestart, at);
    }

    [[noreturn]] void EmbeddedNul(const char *at) {
        p = at + 1;
        ErrorAt("NUL character in source", line, linestart, at);
    }

    void Next() {
        if (ctoks && !ctoks->empty()) {
            ApplyCached(cidx + 1);
            return;
        }
        prevend = p;
        prevendline = line;
        prevendlinestart = linestart;
        prevtokstart = attr.data() ? attr.data() : p;
        // Keep sval empty outside string tokens so parser lookahead copies
        // never duplicate a previous string literal's buffer.
        sval.clear();
        // The run of // comment lines on lines of their own, each directly
        // below the one before, that the scan has passed: the token's
        // documentation where it ends on the line above the token.
        const char *docstart = nullptr, *docend = nullptr;
        int docline = 0;
        again:
        for (;;) {
            auto c = *p;
            if (c == ' ') {
                p++;
                if (end) {
                    while (end - p >= 8) {
                        uint64_t w;
                        memcpy(&w, p, 8);
                        if (w != 0x2020202020202020ULL) break;
                        p += 8;
                    }
                }
            }
            else if (c == '\t') { p++; }
            else if (c == '\r') {
                if (p[1] != '\n') BareCarriageReturn(p);
                p++;
            }
            else if (c == '\n') { p++; line++; linestart = p; }
            else break;
        }
        auto start = p;
        tokline = line;
        toklinestart = linestart;
        doc = docstart && docline + 1 == line ? string_view(docstart, (size_t)(docend - docstart))
                                              : string_view();
        // An error raised while the token is still being scanned puts its
        // caret at the token's start.
        attr = string_view(start, 0);
        scanning = true;
        auto Set = [&](TType t) {
            tok = t;
            attr = string_view(start, (size_t)(p - start));
            scanning = false;
        };
        auto c = *p++;
        switch (c) {
            case 0:
                // The scan stays past the NUL, where recovery goes on from
                // (SkipBrokenToken).
                if (p <= end) Error("NUL character in source");
                p--;
                Set(T_EOF);
                return;

            case '(': Set(T_LPAREN);   return;
            case ')': Set(T_RPAREN);   return;
            case '[': Set(T_LBRACKET); return;
            case ']': Set(T_RBRACKET); return;
            case '{': curlies++; Set(T_LCURLY); return;
            case '}': curlies--; Set(T_RCURLY); return;
            case ',': Set(T_COMMA);    return;
            case ';': Set(T_SEMI);     return;
            case ':':
                if (*p == ':') { p++; Set(T_COLONCOLON); } else Set(T_COLON);
                return;
            case '?':
                if (*p == '?') { p++; Set(T_QQ); } else Set(T_QUESTION);
                return;
            case '#': Set(T_HASH);     return;
            case '@': Set(T_AT);       return;
            case '~': Set(T_BITNOT);   return;

            case '.':
                if (*p == '.') {
                    p++;
                    if (*p == '=') { p++; Set(T_DOTDOTEQ); } else Set(T_DOTDOT);
                }
                else if (*p == '=' && p[1] == '=') { p += 2; Set(T_DOTEQ); }
                else if (*p == '!' && p[1] == '=') { p += 2; Set(T_DOTNEQ); }
                else if (*p == '=') { p++; Set(T_DOTASSIGN); }
                else Set(T_DOT);
                return;
            case '+':
                if (*p == '+') { p++; Set(T_INC); }
                else if (*p == '=') { p++; Set(T_PLUSEQ); }
                else Set(T_PLUS);
                return;
            case '-':
                if (*p == '-') { p++; Set(T_DEC); }
                else if (*p == '=') { p++; Set(T_MINUSEQ); }
                else if (*p == '>') { p++; Set(T_ARROW); }
                else Set(T_MINUS);
                return;
            case '*':
                if (*p == '=') { p++; Set(T_MULEQ); } else Set(T_MUL);
                return;
            case '%':
                if (*p == '=') { p++; Set(T_MODEQ); } else Set(T_MOD);
                return;
            case '=':
                if (*p == '=') { p++; Set(T_EQ); }
                else if (*p == '>') { p++; Set(T_FATARROW); }
                else Set(T_ASSIGN);
                return;
            case '!':
                if (*p == '=') { p++; Set(T_NEQ); } else Set(T_NOT);
                return;
            case '<':
                if (*p == '=') { p++; Set(T_LTEQ); }
                else if (*p == '<' && p[1] == '=') { p += 2; Set(T_SHLEQ); }
                else if (*p == '<') { p++; Set(T_SHL); }
                else Set(T_LT);
                return;
            case '>':
                if (*p == '=') { p++; Set(T_GTEQ); }
                else if (*p == '>' && p[1] == '=') { p += 2; Set(T_SHREQ); }
                else if (*p == '>') { p++; Set(T_SHR); }
                else Set(T_GT);
                return;
            case '&':
                if (*p == '&') { p++; Set(T_ANDAND); }
                else if (*p == '=') { p++; Set(T_ANDEQ); }
                else Set(T_BITAND);
                return;
            case '|':
                if (*p == '|') { p++; Set(T_OROR); }
                else if (*p == '=') { p++; Set(T_OREQ); }
                else Set(T_BITOR);
                return;
            case '^':
                if (*p == '=') { p++; Set(T_XOREQ); } else Set(T_XOR);
                return;

            case '/':
                if (*p == '/') {
                    // A comment with nothing but indentation before it on
                    // its line joins the run directly above it, or starts
                    // one; one after code on its line is no documentation.
                    auto own = true;
                    for (auto q = linestart; q < start; q++) own = own && (*q == ' ' || *q == '\t');
                    if (own && (!docstart || docline + 1 != line)) docstart = start;
                    // A CR is left to the scan above, which takes CRLF.
                    if (end) {
                        while (end - p >= 8) {
                            uint64_t w;
                            memcpy(&w, p, 8);
                            uint64_t z0 = (w - 0x0101010101010101ULL) & ~w & 0x8080808080808080ULL;
                            uint64_t x1 = w ^ 0x0A0A0A0A0A0A0A0AULL;
                            uint64_t z1 = (x1 - 0x0101010101010101ULL) & ~x1 & 0x8080808080808080ULL;
                            uint64_t x2 = w ^ 0x0D0D0D0D0D0D0D0DULL;
                            uint64_t z2 = (x2 - 0x0101010101010101ULL) & ~x2 & 0x8080808080808080ULL;
                            if (z0 | z1 | z2) break;
                            p += 8;
                        }
                    }
                    while (!AtEnd(p) && *p != '\n' && *p != '\r') {
                        if (!*p) EmbeddedNul(p);
                        p++;
                    }
                    if (own) {
                        docend = p;
                        docline = line;
                    }
                    goto again;
                }
                if (*p == '*') {
                    // Block comments nest, so commenting out code containing them works.
                    p++;
                    for (auto nesting = 1; nesting;) {
                        switch (*p++) {
                            case 0:
                                if (!AtEnd(p - 1)) EmbeddedNul(p - 1);
                                p--;
                                Error("unterminated /* comment");
                            case '\r': if (*p != '\n') BareCarriageReturn(p - 1); break;
                            case '\n': line++; linestart = p; break;
                            case '*': if (*p == '/') { p++; nesting--; } break;
                            case '/': if (*p == '*') { p++; nesting++; } break;
                        }
                    }
                    goto again;
                }
                if (*p == '=') { p++; Set(T_DIVEQ); } else Set(T_DIV);
                return;

            case '\'': {
                ival = LexEscapedChar('\'');
                iuns = false;
                if (*p != '\'') Error("expected closing \' of character literal");
                p++;
                Set(T_INTLIT);
                return;
            }
            case '"': {
                if (p[0] == '"' && p[1] == '"') {
                    p += 2;
                    LexRawString();
                    Set(T_STRLIT);
                    return;
                }
                sval.clear();
                smultiline = false;
                while (*p != '"') sval += (char)LexEscapedChar('"');
                p++;
                Set(T_STRLIT);
                return;
            }

            default: {
                if (isdigit((uint8_t)c)) {
                    auto ScanDigitsBuf = [&](string &numbuf, bool ishex) {
                        auto isdig = [ishex](uint8_t ch) { return ishex ? (bool)isxdigit(ch) : (bool)isdigit(ch); };
                        while (isdig((uint8_t)*p) || *p == '_') {
                            if (*p == '_') {
                                if (!isdig((uint8_t)p[-1]) || !isdig((uint8_t)p[1]))
                                    Error("invalid numeric separator");
                            } else {
                                numbuf += *p;
                            }
                            p++;
                        }
                    };
                    auto StripSeparators = [&]() {
                        string buf;
                        buf.reserve((size_t)(p - start));
                        for (auto q = start; q < p; q++) if (*q != '_') buf += *q;
                        return buf;
                    };
                    if (c == '0' && (*p == 'x' || *p == 'X')) {
                        p++;
                        auto numstart = p;
                        uint64_t uv = 0;
                        bool ovf = false;
                        while (isxdigit((uint8_t)*p) || *p == '_') {
                            if (*p == '_') {
                                if (!isxdigit((uint8_t)p[-1]) || !isxdigit((uint8_t)p[1]))
                                    Error("invalid numeric separator");
                            } else {
                                uint8_t ch = (uint8_t)*p;
                                uint64_t d = ch <= '9' ? (uint64_t)(ch - '0')
                                                       : (uint64_t)((ch | 0x20) - 'a' + 10);
                                if (uv >> 60) ovf = true;
                                else uv = (uv << 4) | d;
                            }
                            p++;
                        }
                        if (p == numstart) Error("hex digits expected after 0x");
                        // C99-style hex floats: 0x1.8p3 (binary exponent required).
                        if ((*p == '.' && isxdigit((uint8_t)p[1])) || *p == 'p' || *p == 'P') {
                            string numbuf = StripSeparators();
                            if (*p == '.' && isxdigit((uint8_t)p[1])) {
                                numbuf += '.';
                                p++;
                                ScanDigitsBuf(numbuf, true);
                            }
                            if (*p == 'p' || *p == 'P') {
                                numbuf += 'p';
                                p++;
                                if (*p == '+' || *p == '-') { numbuf += *p; p++; }
                                if (!isdigit((uint8_t)*p)) Error("exponent digits expected in hex float");
                                ScanDigitsBuf(numbuf, false);
                            } else {
                                Error("hex float requires a p exponent");
                            }
                            fval = strtod(numbuf.c_str(), nullptr);
                            Set(T_FLTLIT);
                            return;
                        }
                        if (ovf) Error("hex literal too large for 64 bits");
                        ival = (int64_t)uv;
                        iuns = ival < 0;
                        Set(T_INTLIT);
                        return;
                    }
                    uint64_t uv = (uint64_t)(c - '0');
                    bool ovf = false;
                    while (isdigit((uint8_t)*p) || *p == '_') {
                        if (*p == '_') {
                            if (!isdigit((uint8_t)p[-1]) || !isdigit((uint8_t)p[1]))
                                Error("invalid numeric separator");
                        } else {
                            uint64_t d = (uint64_t)(*p - '0');
                            if (uv > (UINT64_MAX - d) / 10) ovf = true;
                            else uv = uv * 10 + d;
                        }
                        p++;
                    }
                    // A '.' only makes this a float if a digit follows; "1..2" must
                    // lex as int, "..", int.
                    auto hasdot = *p == '.' && isdigit((uint8_t)p[1]);
                    auto hasexp = (*p == 'e' || *p == 'E') &&
                                  (isdigit((uint8_t)p[1]) ||
                                   ((p[1] == '+' || p[1] == '-') && isdigit((uint8_t)p[2])));
                    if (hasdot || hasexp) {
                        string numbuf = StripSeparators();
                        if (hasdot) {
                            numbuf += '.';
                            p++;
                            ScanDigitsBuf(numbuf, false);
                        }
                        if ((*p == 'e' || *p == 'E') &&
                            (isdigit((uint8_t)p[1]) ||
                             ((p[1] == '+' || p[1] == '-') && isdigit((uint8_t)p[2])))) {
                            numbuf += 'e';
                            p++;
                            if (*p == '+' || *p == '-') { numbuf += *p; p++; }
                            ScanDigitsBuf(numbuf, false);
                        }
                        fval = strtod(numbuf.c_str(), nullptr);
                        Set(T_FLTLIT);
                    } else {
                        // Decimal literals cover the full u64 range; a value
                        // above i64.max is a u64 constant (§2).
                        if (ovf) Error(cat("integer literal too large for 64 bits: ", StripSeparators()));
                        ival = (int64_t)uv;
                        iuns = ival < 0;
                        Set(T_INTLIT);
                    }
                    return;
                }
                if (IsIdentStart(c)) {
                    while (IsIdentCont(*p)) p++;
                    auto ident = string_view(start, (size_t)(p - start));
                    auto kw = LookupKeyword(ident);
                    if (kw != T_IDENT) {
                        Set(kw);
                        return;
                    }
                    if (p[0] == '"' && p[1] == '"' && p[2] == '"') {
                        stag = ident;
                        p += 3;
                        LexRawString();
                        Set(T_TAGSTR);
                    } else if (p[0] == '"') {
                        stag = ident;
                        p++;
                        sval.clear();
                        smultiline = false;
                        while (*p != '"') sval += (char)LexEscapedChar('"');
                        p++;
                        Set(T_TAGSTR);
                    } else {
                        Set(T_IDENT);
                    }
                    return;
                }
                Error(cat("illegal character: ", QuotedCharAt(start)));
            }
        }
    }

    // The rest of a """ string (§2), p just past the opening """. Raw: no
    // escapes, and the next """ closes it. On one line, its text is what lies
    // between. Otherwise the opening """ ends its line and the closing one
    // starts its own after nothing but indentation, the margin: the text is
    // the lines in between, joined by \n, each without the margin, which all
    // but a line of only whitespace must start with.
    void LexRawString() {
        sval.clear();
        auto q = p;
        while (*q == ' ' || *q == '\t') q++;
        if (*q == '\r') {
            if (q[1] != '\n') BareCarriageReturn(q);
            q++;
        }
        smultiline = *q == '\n';
        if (!smultiline) {
            for (; !(p[0] == '"' && p[1] == '"' && p[2] == '"'); p++) {
                if (!*p) {
                    if (!AtEnd(p)) EmbeddedNul(p);
                    Error("unterminated \"\"\" string");
                }
                if (*p == '\r' && p[1] != '\n') BareCarriageReturn(p);
                if (*p == '\n' || *p == '\r')
                    Error("a multi-line string's text starts on the line after its opening \"\"\"");
                sval += *p;
            }
            p += 3;
            return;
        }
        auto first = q + 1;
        auto close = first;
        auto scanline = line + 1;
        auto scanlinestart = first;
        for (; !(close[0] == '"' && close[1] == '"' && close[2] == '"'); close++) {
            if (!*close) {
                // At EOF recovery resumes after the opening line. Keep
                // its cursor and line number together.
                if (AtEnd(close)) Error("unterminated \"\"\" string");
                line = scanline;
                linestart = scanlinestart;
                EmbeddedNul(close);
            }
            if (*close == '\r' && close[1] != '\n') {
                line = scanline;
                linestart = scanlinestart;
                BareCarriageReturn(close);
            }
            if (*close == '\n') {
                scanline++;
                scanlinestart = close + 1;
            }
        }
        auto closestart = scanlinestart;
        auto margin = string_view(closestart, (size_t)(close - closestart));
        if (margin.find_first_not_of(" \t") != string_view::npos)
            ErrorAt("only indentation may come before the closing \"\"\" of a multi-line string",
                    scanline, closestart, close);
        line++;
        for (auto l = first; l < closestart; line++) {
            linestart = l;
            auto e = l;
            while (*e != '\n') e++;
            auto text = string_view(l, (size_t)(e - l));
            // Line breaks are \n whatever the file uses.
            if (!text.empty() && text.back() == '\r') text.remove_suffix(1);
            if (l != first) sval += '\n';
            if (text.substr(0, margin.size()) == margin) {
                sval += text.substr(margin.size());
            } else if (text.find_first_not_of(" \t") != string_view::npos) {
                auto bad = l;
                while ((size_t)(bad - l) < margin.size() && *bad == margin[bad - l]) bad++;
                ErrorAt("a line of a multi-line string must start with the indentation of its "
                        "closing \"\"\"", line, l, bad);
            }
            l = e + 1;
        }
        linestart = closestart;
        p = close + 3;
    }

    // Reads one (possibly escaped) character of a char/string literal body.
    int LexEscapedChar(char quote) {
        auto c = *p++;
        if (c == '\\') {
            auto e = *p++;
            switch (e) {
                case 'n':  return '\n';
                case 't':  return '\t';
                case 'r':  return '\r';
                case '0':  return 0;
                case '\\': return '\\';
                case '"':  return '"';
                case '\'': return '\'';
                case 'x': {
                    if (!isxdigit((uint8_t)p[0]) || !isxdigit((uint8_t)p[1]))
                        Error("\\x escape requires two hex digits");
                    auto hex = [](char h) { return h <= '9' ? h - '0' : (h | 0x20) - 'a' + 10; };
                    auto v = hex(*p) * 16 + hex(p[1]);
                    p += 2;
                    return v;
                }
                default: {
                    if (!e && !AtEnd(p - 1)) EmbeddedNul(p - 1);
                    if (e == '\r' && *p != '\n') BareCarriageReturn(p - 1);
                    p -= 2;
                    auto seq = Utf8CharAt(p + 1);
                    Error(cat("unknown escape sequence: \\", seq.empty() ? QuotedCharAt(p + 1) : string(seq)));
                }
            }
        }
        if (!c && !AtEnd(p - 1)) EmbeddedNul(p - 1);
        if (c == '\r' && *p != '\n') BareCarriageReturn(p - 1);
        if (!c || c == '\n' || c == '\r') {
            p--;
            Error(cat("unterminated ", quote == '"' ? "string" : "character", " literal"));
        }
        return (uint8_t)c;
    }
};

static_assert(Lexer::VerifyKeywordTable(), "LookupKeyword out of sync with TOKENS_KEYWORDS");

inline constexpr TType LookupKeyword(string_view s) { return Lexer::LookupKeyword(s); }

}  // namespace goose
