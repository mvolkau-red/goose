// External scanner for the Goose grammar: block comments, which nest. An
// unterminated one runs to the end of the file, as it reads while being typed.
// Also `from` right after `return`: the keyword of `return from f` where a
// name follows it, else a variable's name, as the compiler's parser decides
// (AtReturnFrom).

#include "tree_sitter/parser.h"

#include <wctype.h>

enum TokenType {
    BLOCK_COMMENT,
    RETURN_FROM,
    FROM_NAME,
    AUTO_SEMI,
    EXPR_SEMI,
};

void* tree_sitter_goose_external_scanner_create(void) { return NULL; }

void tree_sitter_goose_external_scanner_destroy(void* payload) { (void)payload; }

unsigned tree_sitter_goose_external_scanner_serialize(void* payload, char* buffer) {
    (void)payload;
    (void)buffer;
    return 0;
}

void tree_sitter_goose_external_scanner_deserialize(void* payload, const char* buffer, unsigned length) {
    (void)payload;
    (void)buffer;
    (void)length;
}

static bool is_ident_start(int32_t c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static bool is_ident_char(int32_t c) { return is_ident_start(c) || (c >= '0' && c <= '9'); }

// Whether a name follows: an identifier or `::`. `as` is a keyword, which
// `return from as i64` casts a variable `from` with.
static bool name_follows(TSLexer* lexer) {
    while (iswspace(lexer->lookahead))
        lexer->advance(lexer, false);
    if (lexer->lookahead == ':') {
        lexer->advance(lexer, false);
        return lexer->lookahead == ':';
    }
    if (!is_ident_start(lexer->lookahead))
        return false;
    unsigned len = 0;
    bool as = true;
    for (; is_ident_char(lexer->lookahead); len++) {
        as = as && len < 2 && lexer->lookahead == "as"[len];
        lexer->advance(lexer, false);
    }
    return !(as && len == 2);
}

static bool scan_from(TSLexer* lexer, const bool* valid_symbols) {
    for (const char* p = "from"; *p; p++) {
        if (lexer->lookahead != *p)
            return false;
        lexer->advance(lexer, false);
    }
    if (is_ident_char(lexer->lookahead))
        return false;
    lexer->mark_end(lexer);
    lexer->result_symbol = name_follows(lexer) ? RETURN_FROM : FROM_NAME;
    return valid_symbols[lexer->result_symbol];
}

static bool scan_block_comment_body(TSLexer* lexer) {
    unsigned depth = 1;
    while (depth > 0 && !lexer->eof(lexer)) {
        if (lexer->lookahead == '*') {
            lexer->advance(lexer, false);
            if (lexer->lookahead == '/') {
                lexer->advance(lexer, false);
                --depth;
            }
        } else if (lexer->lookahead == '/') {
            lexer->advance(lexer, false);
            if (lexer->lookahead == '*') {
                lexer->advance(lexer, false);
                ++depth;
            }
        } else {
            lexer->advance(lexer, false);
        }
    }

    lexer->mark_end(lexer);
    lexer->result_symbol = BLOCK_COMMENT;
    return true;
}

static bool scan_block_comment(TSLexer* lexer) {
    if (lexer->lookahead != '/')
        return false;
    lexer->advance(lexer, false);
    if (lexer->lookahead != '*')
        return false;
    lexer->advance(lexer, false);
    return scan_block_comment_body(lexer);
}

static bool is_continuation_after_nl(TSLexer* lexer) {
    for (;;) {
        while (iswspace(lexer->lookahead) || lexer->lookahead == 0xFEFF)
            lexer->advance(lexer, false);
        if (lexer->lookahead == '/') {
            lexer->advance(lexer, false);
            if (lexer->lookahead == '/') {
                while (!lexer->eof(lexer) && lexer->lookahead != '\n')
                    lexer->advance(lexer, false);
                continue;
            }
            if (lexer->lookahead == '*') {
                lexer->advance(lexer, false);
                unsigned depth = 1;
                while (depth > 0 && !lexer->eof(lexer)) {
                    if (lexer->lookahead == '*') {
                        lexer->advance(lexer, false);
                        if (lexer->lookahead == '/') { lexer->advance(lexer, false); --depth; }
                    } else if (lexer->lookahead == '/') {
                        lexer->advance(lexer, false);
                        if (lexer->lookahead == '*') { lexer->advance(lexer, false); ++depth; }
                    } else {
                        lexer->advance(lexer, false);
                    }
                }
                continue;
            }
            return true; // Division `/` continues previous expression.
        }
        break;
    }
    int32_t c = lexer->lookahead;
    if (c == '.' || c == '+' || c == '-' || c == '*' || c == '%' || c == '|' || c == '^' || c == '<' || c == '>' || c == '&')
        return true;
    if (c == '=' || c == '!' || c == '?') {
        lexer->advance(lexer, false);
        int32_t n = lexer->lookahead;
        if (c == '=' && n == '=') return true;
        if (c == '!' && n == '=') return true;
        if (c == '?' && n == '?') return true;
    }
    if (c == 'a') {
        lexer->advance(lexer, false);
        if (lexer->lookahead == 's') {
            lexer->advance(lexer, false);
            if (!is_ident_char(lexer->lookahead)) return true;
        }
    }
    return false;
}

bool tree_sitter_goose_external_scanner_scan(void* payload, TSLexer* lexer, const bool* valid_symbols) {
    (void)payload;
    bool in_recovery = valid_symbols[BLOCK_COMMENT] && valid_symbols[RETURN_FROM] &&
                       valid_symbols[FROM_NAME] && valid_symbols[AUTO_SEMI];
    if (!in_recovery && (valid_symbols[AUTO_SEMI] || valid_symbols[EXPR_SEMI])) {
        while (lexer->lookahead == ' ' || lexer->lookahead == '\t' || lexer->lookahead == 0xFEFF)
            lexer->advance(lexer, true);
        lexer->mark_end(lexer);
        if (lexer->lookahead == ';') return false;
        bool saw_nl = false;
        if (lexer->lookahead == '\n' || lexer->lookahead == '\r') {
            saw_nl = true;
        } else if (lexer->lookahead == '/') {
            lexer->advance(lexer, false);
            if (lexer->lookahead == '/') {
                while (!lexer->eof(lexer) && lexer->lookahead != '\n') lexer->advance(lexer, false);
                saw_nl = true;
            } else if (lexer->lookahead == '*' && valid_symbols[BLOCK_COMMENT]) {
                lexer->advance(lexer, false);
                return scan_block_comment_body(lexer);
            } else {
                return false;
            }
        } else if (lexer->lookahead == '}' && valid_symbols[AUTO_SEMI]) {
            lexer->result_symbol = AUTO_SEMI;
            return true;
        } else if (lexer->eof(lexer)) {
            lexer->result_symbol = valid_symbols[AUTO_SEMI] ? AUTO_SEMI : EXPR_SEMI;
            return true;
        } else if (lexer->lookahead == 'f' && valid_symbols[RETURN_FROM]) {
            return scan_from(lexer, valid_symbols);
        } else {
            return false;
        }
        if (saw_nl) {
            if (is_continuation_after_nl(lexer)) return false;
            if (lexer->lookahead == '}') {
                if (valid_symbols[AUTO_SEMI]) {
                    lexer->result_symbol = AUTO_SEMI;
                    return true;
                }
                return false;
            }
            lexer->result_symbol = valid_symbols[AUTO_SEMI] ? AUTO_SEMI : EXPR_SEMI;
            return true;
        }
        return false;
    }

    // RETURN_FROM is valid right after `return` only; elsewhere `from` is
    // left to the grammar's own tokens.
    if (!valid_symbols[BLOCK_COMMENT] && !valid_symbols[RETURN_FROM])
        return false;

    while (iswspace(lexer->lookahead) || lexer->lookahead == 0xFEFF)
        lexer->advance(lexer, true);

    if (lexer->lookahead == 'f')
        return valid_symbols[RETURN_FROM] && scan_from(lexer, valid_symbols);
    return valid_symbols[BLOCK_COMMENT] && scan_block_comment(lexer);
}
