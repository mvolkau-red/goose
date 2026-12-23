// Stage 36B: Self-Repairing Agent Diagnostics (`G0001`-`G0028`), `proven` vs `compiles`
// fix classification, `goose fix --apply-proven`, and offline `goose explain <CODE>`.
#pragma once

namespace goose {

struct ExplainEntry {
    const char *code;
    const char *title;
    const char *fix_class;   // "proven", "compiles", or "none"
    const char *cause;
    const char *bad_snippet;
    const char *good_snippet;
    const char *doc_ref;
};

inline span<const ExplainEntry> DiagnosticCatalog() {
    static const ExplainEntry kCatalog[] = {
        { "G0001", "Missing semicolon", "proven",
          "Statements on the same line must be separated by ';'.",
          "let x = 1 let y = 2;", "let x = 1; let y = 2;", "docs/agents.md" },
        { "G0002", "Unused variable or binding", "proven",
          "A local binding or parameter is never read; prefix with '_' to acknowledge.",
          "let tmp = compute();", "let _tmp = compute();", "docs/agents.md" },
        { "G0003", "Unused import", "proven",
          "An imported module has no referenced symbols in this file.",
          "import unused_mod;", "// remove unused import", "docs/agents.md" },
        { "G0004", "Redundant `&` on reference parameter", "proven",
          "Fixed-size reference parameters (`T&`) bind by reference automatically without `&` (§4.1).",
          "bump(&x);", "bump(x);", "docs/goose_spec.md §4.1" },
        { "G0005", "Unreachable match wildcard `_`", "proven",
          "Previous arms already cover every value in the scrutinee's finite domain.",
          "match b { true => 1, false => 0, _ => 0 }", "match b { true => 1, false => 0 }", "docs/goose_spec.md §7.3" },
        { "G0006", "Linear obligation not consumed", "compiles",
          "A `linear` handle must be passed to its consuming function on every exit path (Axiom A1).",
          "let s = binary::open_u32_scope(out); // missing seal",
          "let s = binary::open_u32_scope(out); binary::seal_u32_scope(out, s);", "docs/agents.md" },
        { "G0007", "Linear value used after move", "compiles",
          "A `linear` value can only be consumed once.",
          "close(h); close(h);", "close(h);", "docs/goose_spec.md §9.3" },
        { "G0008", "Write to immutable binding or `const` view", "compiles",
          "Bindings declared with `let` and `const` slices/refs cannot be mutated; use `var` or a mutable ref.",
          "let n = 0; n += 1;", "var n = 0; n += 1;", "docs/agents.md" },
        { "G0009", "Narrowing or lossy numeric conversion", "compiles",
          "Implicit conversions never lose range or sign; use checked `as T` or unchecked `as! T`.",
          "let b: u8 = x;", "let b: u8 = x as u8; // or x as! u8", "docs/goose_spec.md §6.2" },
        { "G0010", "Purity violation in `pure fn` or contract clause", "compiles",
          "A `pure fn` or `requires`/`ensures` clause cannot mutate globals/refs or perform I/O.",
          "pure fn f() { print(1); }", "fn f() { print(1); }", "docs/gfork_verification_and_formal.md" },
        { "G0011", "Sigil discipline (`#` vs `@`)", "compiles",
          "Use `#` for comptime/codegen directives and `@` exclusively for verification/formal specs.",
          "@hot fn f() {}", "#hot fn f() {}", "docs/gfork_comptime.md §1" },
        { "G0012", "Sealed struct field or invariant violation", "compiles",
          "`sealed` fields and invariants may only be mutated by functions in the declaring module/file.",
          "obj.sealed_field = 0;", "use the module's constructor/mutator function", "docs/gfork_verification_and_formal.md" },
        { "G0013", "`checkfree` bounds check could not be elided", "compiles",
          "BCE could not prove an index or slice access is in bounds inside a `checkfree fn`.",
          "checkfree fn f(a: const i64[:], i: i64) -> i64 { return a[i]; }",
          "checkfree fn f(a: const i64[:], i: i64) -> i64 { if i >= 0 && i < a.len { return a[i]; } return 0; }",
          "docs/gfork_mechanical_sympathy.md" },
        { "G0014", "Contract (`requires`/`ensures`/`invariant`) not proved", "compiles",
          "Z3 found a counterexample or could not discharge a contract clause.",
          "fn inc(x: i64) -> i64 ensures result > x { return x; }",
          "fn inc(x: i64) -> i64 requires x < 9223372036854775807 ensures result > x { return x + 1; }",
          "docs/gfork_verification_and_formal.md" },
        { "G0015", "GPU kernel is not `abortfree` or race-free", "compiles",
          "`#gpu::kernel` functions must have zero unproven bounds/div traps and zero data races.",
          "#gpu::kernel fn k(a: f32[:], i: u32) { a[i] = 1.0; }",
          "#gpu::kernel fn k(a: f32[:], i: u32) { if (i as i64) < a.len { a[i] = 1.0; } }",
          "docs/gfork_gpu.md" },
        { "G0016", "Unknown identifier or function", "compiles",
          "The referenced variable, function, or module symbol is not in scope.",
          "let x = missing_fn();", "import the declaring module or fix the symbol spelling", "docs/agents.md" },
        { "G0017", "Unknown type name", "compiles",
          "The referenced struct, enum, or alias type is not declared or imported.",
          "var x: MissingType;", "import the module defining the type", "docs/agents.md" },
        { "G0018", "Type mismatch", "compiles",
          "An expression's type does not match the expected parameter, variable, or return type.",
          "let x: i64 = \"hi\";", "let x: const u8[:] = \"hi\";", "docs/agents.md" },
        { "G0019", "Reference or slice escapes its owning scope", "compiles",
          "A reference or slice cannot outlive the local stack/region that owns its storage (§9.2).",
          "fn bad() -> const u8[:] { var a: u8[>..] = []; return a[..]; }",
          "fn ok(out: u8[>..]&) { out.append(\"...\"); }", "docs/goose_spec.md §9.2" },
        { "G0020", "Non-exhaustive `match`", "compiles",
          "`match` must cover every variant or integer value in the scrutinee's domain.",
          "match e { E.A => 1 }", "match e { E.A => 1, E.B => 2 }", "docs/goose_spec.md §7.3" },
        { "G0021", "Effect constraint (`effects<F>()`) violated", "compiles",
          "A `#requires` or `#assert` effect constraint detected a forbidden transitive effect.",
          "#assert !effects<handler>().has(Blocking);",
          "remove the blocking call from the handler's transitive call graph", "docs/gfork_comptime.md" },
        { "G0022", "`--audit-policy` rule violation", "compiles",
          "A reachable `extern`, `trusted`, or transitive effect is denied by the active policy file.",
          "deny-effect Blocking handlers/", "remove the forbidden call or update the policy file", "docs/gfork_cli_flags.md" },
        { "G0023", "Comptime purity or strictness violation", "compiles",
          "`--comptime-pure` or `--comptime-strict` blocked an impure/undeclared comptime access.",
          "const T = #run time_ns(); // under --comptime-pure",
          "use a `pure fn` or declare file reads via `#import_file`", "docs/gfork_comptime.md" },
        { "G0024", "Missing return value or return count mismatch", "compiles",
          "Every path in a value-returning function must return the declared number of values.",
          "fn f(b: bool) -> i64 { if b { return 1; } }",
          "fn f(b: bool) -> i64 { if b { return 1; } return 0; }", "docs/agents.md" },
        { "G0025", "Parallel loop (`par for`) race or aliasing error", "compiles",
          "`par for` iterations may not mutate shared state without disjoint indexing or `reduce var`.",
          "var total = 0; par for i in 0..n { total += a[i]; }",
          "reduce var total = 0; par for i in 0..n { total += a[i]; }", "docs/gfork_mechanical_sympathy.md" },
        { "G0026", "Redundant `as` cast", "proven",
          "The expression already implicitly converts to the target type without `as`.",
          "let y: u64 = (x as u64); // x is u32", "let y: u64 = x;", "docs/goose_spec.md §6.2" },
        { "G0027", "Secret taint or `--release` `todo()` hole", "compiles",
          "`#secret` values cannot flow to formatting/I/O/branches, and `todo()` holes are forbidden in release builds.",
          "print(secret_key);", "use constant-time comparison or fill the `todo()` hole before release",
          "docs/gfork_verification_and_formal.md" },
    };
    return { kCatalog, sizeof(kCatalog) / sizeof(kCatalog[0]) };
}

inline size_t DiagLineColToOffset(string_view src, int line, int col) {
    if (line <= 0) return 0;
    size_t pos = 0;
    int cur = 1;
    while (pos < src.size() && cur < line) {
        if (src[pos] == '\n') cur++;
        pos++;
    }
    if (col > 1) {
        size_t adv = (size_t)(col - 1);
        while (adv > 0 && pos < src.size() && src[pos] != '\n' && src[pos] != '\r') { pos++; adv--; }
    }
    return pos;
}

inline void Ast::Classify(Diagnostic &d) const {
    if (!d.code.empty()) return;
    const string &m = d.message;
    auto has = [&](const char *sub) { return m.find(sub) != string::npos; };
    auto src_for = [&](int fi) -> string_view {
        if (fi >= 0 && fi < (int)sources.size() && sources[fi].second) return *sources[fi].second;
        return {};
    };

    if (has("expected ';'")) {
        d.code = "G0001";
        auto sv = src_for(d.where.fileidx);
        if (!sv.empty() && d.where.line > 0 && d.where.col > 0) {
            size_t off = DiagLineColToOffset(sv, d.where.line, d.where.col);
            size_t lstart = DiagLineColToOffset(sv, d.where.line, 1);
            // Goose uses newline ASI, so only auto-insert ';' when the previous token is on the
            // same line, outside any '//' comment, and ends with a statement-ending token char.
            size_t prev = off;
            while (prev > lstart && (sv[prev - 1] == ' ' || sv[prev - 1] == '\t')) prev--;
            bool in_line_comment = false;
            for (size_t i = lstart; i + 1 < prev; i++) {
                if (sv[i] == '/' && sv[i + 1] == '/') { in_line_comment = true; break; }
            }
            if (!in_line_comment && prev > lstart) {
                unsigned char ch = (unsigned char)sv[prev - 1];
                bool stmt_end = isalnum(ch) || ch == '_' || ch == ')' || ch == ']' || ch == '"' || ch == '\'' || ch == '}';
                if (stmt_end) {
                    int ins_col = (int)(prev - lstart) + 1;
                    DiagLoc loc { d.where.fileidx, d.where.line, ins_col, d.where.line, ins_col };
                    d.fixes.push_back({ "proven", "insert missing ';'", loc, ";" });
                }
            }
        }
    } else if (d.warning && (has("unused variable") || has("unused parameter") || has("never read") || has("never used"))) {
        d.code = "G0002";
        auto sv = src_for(d.where.fileidx);
        if (!sv.empty() && d.where.line > 0 && d.where.col > 0) {
            size_t off = DiagLineColToOffset(sv, d.where.line, d.where.col);
            if (off < sv.size() && isalpha((unsigned char)sv[off])) {
                size_t end = off;
                while (end < sv.size() && (isalnum((unsigned char)sv[end]) || sv[end] == '_')) end++;
                string_view tok = sv.substr(off, end - off);
                bool is_kw = tok == "let" || tok == "var" || tok == "const" || tok == "fn" ||
                             tok == "for" || tok == "if" || tok == "while" || tok == "return" ||
                             tok == "match" || tok == "struct" || tok == "enum" || tok == "import";
                if (!is_kw) {
                    DiagLoc loc { d.where.fileidx, d.where.line, d.where.col, d.where.line, d.where.col };
                    d.fixes.push_back({ "proven", "prefix unused binding with '_'", loc, "_" });
                }
            }
        }
    } else if (d.warning && has("unused import")) {
        d.code = "G0003";
        auto sv = src_for(d.where.fileidx);
        if (!sv.empty() && d.where.line > 0) {
            size_t lstart = DiagLineColToOffset(sv, d.where.line, 1);
            size_t lend = sv.find('\n', lstart);
            string_view line_sv = sv.substr(lstart, (lend == string_view::npos ? sv.size() : lend) - lstart);
            size_t a = 0, b = line_sv.size();
            while (a < b && (line_sv[a] == ' ' || line_sv[a] == '\t')) a++;
            while (b > a && (line_sv[b - 1] == ' ' || line_sv[b - 1] == '\t' || line_sv[b - 1] == '\r')) b--;
            string_view tr = line_sv.substr(a, b - a);
            auto semi = tr.find(';');
            bool only_ws_or_comment_after = true;
            if (semi != string_view::npos) {
                size_t p = semi + 1;
                while (p < tr.size() && (tr[p] == ' ' || tr[p] == '\t')) p++;
                if (p < tr.size() && !(p + 1 < tr.size() && tr[p] == '/' && tr[p + 1] == '/'))
                    only_ws_or_comment_after = false;
            }
            if (tr.rfind("import ", 0) == 0 && semi != string_view::npos &&
                tr.substr(0, semi).find(',') == string_view::npos && only_ws_or_comment_after) {
                int eln = d.where.line;
                int ecol = (int)((lend == string_view::npos ? sv.size() : lend) - lstart) + 1;
                if (lend != string_view::npos) { eln = d.where.line + 1; ecol = 1; }
                DiagLoc loc { d.where.fileidx, d.where.line, 1, eln, ecol };
                d.fixes.push_back({ "proven", "remove unused import", loc, "" });
            }
        }
    } else if (d.warning && has("redundant &")) {
        d.code = "G0004";
        auto sv = src_for(d.where.fileidx);
        if (!sv.empty() && d.where.line > 0 && d.where.col > 0) {
            size_t off = DiagLineColToOffset(sv, d.where.line, d.where.col);
            int target_col = d.where.col;
            if (off < sv.size() && sv[off] == '&' && (off + 1 >= sv.size() || sv[off + 1] != '&')) {
                DiagLoc loc { d.where.fileidx, d.where.line, target_col, d.where.line, target_col + 1 };
                d.fixes.push_back({ "proven", "remove redundant '&'", loc, "" });
            } else if (off + 4 <= sv.size() && sv.substr(off, 4) == "for ") {
                size_t lend = sv.find('\n', off);
                if (lend == string_view::npos) lend = sv.size();
                auto in_pos = sv.find(" in ", off);
                size_t lim = (in_pos != string_view::npos && in_pos < lend) ? in_pos : lend;
                for (size_t p = off + 4; p < lim; p++) {
                    if (sv[p] == '&' && (p + 1 >= lim || sv[p + 1] != '&')) {
                        int c = d.where.col + (int)(p - off);
                        DiagLoc loc { d.where.fileidx, d.where.line, c, d.where.line, c + 1 };
                        d.fixes.push_back({ "proven", "remove redundant '&'", loc, "" });
                        break;
                    }
                }
            }
        }
    } else if (d.warning && has("unreachable") && has("match")) {
        d.code = "G0005";
    } else if (has("is still held at") || (has("linear") && (has("not consumed") || has("unconsumed") || has("must be consumed") || has("still live")))) {
        d.code = "G0006";
        d.fixes.push_back({ "compiles", "pass linear value to its consuming destructor on all exit paths", d.where, "" });
    } else if (has("linear") && (has("already") || has("moved") || has("consumed"))) {
        d.code = "G0007";
    } else if (has("cannot assign") || has("not writable") || has("read-only") || has("immutable") || has("declared let")) {
        d.code = "G0008";
        d.fixes.push_back({ "compiles", "declare binding as `var` or accept a mutable `T&` parameter", d.where, "" });
    } else if (has("narrowing") || has("use `as`") || has("does not fit") || has("cannot convert")) {
        d.code = "G0009";
        d.fixes.push_back({ "compiles", "add an explicit `as T` (checked) or `as! T` (unchecked) cast", d.where, "" });
    } else if (has("is not pure") || has("contract clause")) {
        d.code = "G0010";
        d.fixes.push_back({ "compiles", "remove `pure` qualifier or move impure I/O outside pure function", d.where, "" });
    } else if (has("sigil") || (has("must use '#'") || has("must use '@'"))) {
        d.code = "G0011";
    } else if (has("sealed")) {
        d.code = "G0012";
    } else if (has("checkfree")) {
        d.code = "G0013";
        d.fixes.push_back({ "compiles", "add explicit bounds guard (`if i >= 0 && i < a.len`) or `requires`", d.where, "" });
    } else if (has("requires clause") || has("ensures clause") || has("requires failed") ||
               has("ensures failed") || has("invariant") || has("contract")) {
        d.code = "G0014";
    } else if (has("abortfree") || has("gpu::kernel")) {
        d.code = "G0015";
    } else if (has("unknown identifier") || has("unknown function") || has("undeclared")) {
        d.code = "G0016";
    } else if (has("unknown type")) {
        d.code = "G0017";
    } else if (has("type mismatch") || has("cannot pass") || has("expected type") || has("expected a value of type ")) {
        d.code = "G0018";
    } else if (has("escapes") || has("outlives") || has("dangling")) {
        d.code = "G0019";
    } else if (has("non-exhaustive") || has("not exhaustive") ||
               has("match does not cover variant ") || has("match requires a _ arm")) {
        d.code = "G0020";
    } else if (has("effect constraint") || has("effects<")) {
        d.code = "G0021";
    } else if (has("--audit-policy")) {
        d.code = "G0022";
    } else if (has("--comptime-pure") || has("--comptime-strict")) {
        d.code = "G0023";
    } else if (has("must return") || has("return value")) {
        d.code = "G0024";
    } else if (has("par for")) {
        d.code = "G0025";
    } else if (d.warning && (has("redundant `as ") || has("redundant `as! "))) {
        d.code = "G0026";
        auto sv = src_for(d.where.fileidx);
        if (!sv.empty() && d.where.line > 0 && d.where.col > 0 &&
            d.where.endline == d.where.line && d.where.endcol > d.where.col) {
            size_t off = DiagLineColToOffset(sv, d.where.line, d.where.col);
            size_t lend = sv.find('\n', off);
            if (lend == string_view::npos) lend = sv.size();
            auto seg = sv.substr(off, lend - off);
            if (seg.rfind("as ", 0) == 0 || seg.rfind("as! ", 0) == 0) {
                int sc = d.where.col;
                if (off > 0 && sv[off - 1] == ' ') sc--;
                DiagLoc loc { d.where.fileidx, d.where.line, sc, d.where.endline, d.where.endcol };
                d.fixes.push_back({ "proven", "remove redundant `as` cast", loc, "" });
            }
        }
    } else if (has("#secret") || has("secret value") || has("todo()")) {
        d.code = "G0027";
    }
}

inline void DiagJsonQuote(string &out, string_view s) {
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof buf, "\\u%04x", (unsigned)c);
                    out += buf;
                } else {
                    out.push_back((char)c);
                }
        }
    }
    out.push_back('"');
}

inline int RunExplain(const vector<string> &args, string_view fmt, FILE *out) {
    string code;
    string fmt_s(fmt);
    if (fmt_s != "text" && fmt_s != "json") fmt_s = "text";
    bool list_all = false;
    for (size_t i = 0; i < args.size(); i++) {
        auto &a = args[i];
        if (a == "--list" || a == "-l") list_all = true;
        else if (a == "--json") fmt_s = "json";
        else if (a.rfind("--format=", 0) == 0) {
            fmt_s = a.substr(9);
            if (fmt_s != "text" && fmt_s != "json") {
                fprintf(stderr, "goose explain: --format takes text or json, not '%s'\n", fmt_s.c_str());
                return 1;
            }
        } else if (a == "--format") {
            if (i + 1 >= args.size()) {
                fprintf(stderr, "goose explain: --format requires text or json\n");
                return 1;
            }
            fmt_s = args[++i];
            if (fmt_s != "text" && fmt_s != "json") {
                fprintf(stderr, "goose explain: --format takes text or json, not '%s'\n", fmt_s.c_str());
                return 1;
            }
        } else if (!a.empty() && a[0] == '-') {
            fprintf(stderr, "goose explain: unknown option '%s'\n", a.c_str());
            return 1;
        } else if (code.empty()) {
            code = a;
        } else {
            fprintf(stderr, "goose explain: unexpected extra argument '%s'\n", a.c_str());
            return 1;
        }
    }
    auto cat_list = DiagnosticCatalog();
    if (list_all || code.empty()) {
        if (fmt_s == "json") {
            string js = "[";
            for (size_t i = 0; i < cat_list.size(); i++) {
                auto &e = cat_list[i];
                Append(js, i ? ",{" : "{", "\"code\":"); DiagJsonQuote(js, e.code);
                Append(js, ",\"title\":"); DiagJsonQuote(js, e.title);
                Append(js, ",\"fix_class\":"); DiagJsonQuote(js, e.fix_class);
                Append(js, ",\"doc\":"); DiagJsonQuote(js, e.doc_ref);
                js += '}';
            }
            js += "]\n";
            fputs(js.c_str(), out);
        } else {
            for (auto &e : cat_list)
                fprintf(out, "%s  [%-8s]  %s (%s)\n", e.code, e.fix_class, e.title, e.doc_ref);
        }
        return 0;
    }
    string upper = code;
    for (auto &ch : upper) if (ch >= 'a' && ch <= 'z') ch = (char)(ch - 'a' + 'A');
    if (upper.size() >= 2 && upper.size() < 5 && upper[0] == 'G') {
        bool all_d = true;
        for (size_t j = 1; j < upper.size(); j++) if (!isdigit((unsigned char)upper[j])) all_d = false;
        if (all_d) {
            char buf[16];
            snprintf(buf, sizeof buf, "G%04d", atoi(upper.c_str() + 1));
            upper = buf;
        }
    }
    auto print_indented = [&](const char *label, const char *snip) {
        fprintf(out, "%s:\n", label);
        const char *p = snip;
        while (*p) {
            const char *nl = strchr(p, '\n');
            if (!nl) { fprintf(out, "  %s\n", p); break; }
            fprintf(out, "  %.*s\n", (int)(nl - p), p);
            p = nl + 1;
        }
        fputc('\n', out);
    };
    for (auto &e : cat_list) {
        if (upper == e.code) {
            if (fmt_s == "json") {
                string js = "{";
                Append(js, "\"code\":"); DiagJsonQuote(js, e.code);
                Append(js, ",\"title\":"); DiagJsonQuote(js, e.title);
                Append(js, ",\"fix_class\":"); DiagJsonQuote(js, e.fix_class);
                Append(js, ",\"cause\":"); DiagJsonQuote(js, e.cause);
                Append(js, ",\"bad\":"); DiagJsonQuote(js, e.bad_snippet);
                Append(js, ",\"good\":"); DiagJsonQuote(js, e.good_snippet);
                Append(js, ",\"doc\":"); DiagJsonQuote(js, e.doc_ref);
                js += "}\n";
                fputs(js.c_str(), out);
            } else {
                fprintf(out, "%s: %s [fix class: %s]\n\n", e.code, e.title, e.fix_class);
                print_indented("Cause", e.cause);
                print_indented("Before", e.bad_snippet);
                print_indented("After", e.good_snippet);
                fprintf(out, "Reference: %s\n", e.doc_ref);
            }
            return 0;
        }
    }
    fprintf(stderr, "goose explain: unknown diagnostic code '%s' (run `goose explain --list`)\n", code.c_str());
    return 1;
}

}  // namespace goose
