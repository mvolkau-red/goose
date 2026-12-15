// Goose compiler — compile-time execution (docs/design/contracts_smt_comptime.md 2):
// what `#insert #run f(args);` does. The expression becomes the main of a program of its
// own, parsed with the including file's imports, compiled to C and run on TinyCC inside
// this process; the text it emitted (stdlib/comptime.goose) is what the parser splices
// in (Parser::ParseRunDirective). Its result is kept under GOOSE_HOME/comptime, keyed by
// everything the program is made of, so that an unchanged one is not run again.
#pragma once

struct ComptimeTraceEntry {
    string label;
    double ms = 0.0;
    int64_t rss_mb = 0;
    const char *mode = "jit";   // "jit", "native", "cached"
    int rc = 0;
};

struct ComptimeStats {
    int runs = 0, hits = 0, pure = 0;   // pure: runs and hits whose generator is a pure fn (purity.h)
    double ms = 0;
    vector<ComptimeTraceEntry> trace_entries;
};

inline void RecordComptimeTrace(ComptimeStats *st, bool trace, const string &label, double ms,
                                const char *mode, int rc = 0, int64_t rss_mb_override = -1) {
    if (!trace || !st) return;
    int64_t rss_mb = rss_mb_override >= 0 ? rss_mb_override
                                          : (int64_t)(ProcessCurrentRssBytes() / (1024ULL * 1024ULL));
    st->trace_entries.push_back({ label, ms, rss_mb, mode, rc });
}

inline string SanitizeComptimeLabel(const string &raw) {
    string out;
    out.reserve(std::min<size_t>(raw.size(), 96));
    bool prev_ws = false;
    for (char c : raw) {
        if (c == '\r' || c == '\n' || c == '\t' || c == ' ') {
            if (!out.empty() && !prev_ws) out += ' ';
            prev_ws = true;
        } else {
            out += c;
            prev_ws = false;
        }
        if (out.size() >= 93) {
            out += "...";
            break;
        }
    }
    while (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

inline void PrintComptimeTraceSummary(const ComptimeStats &st) {
    if (st.trace_entries.empty()) return;
    auto sorted = st.trace_entries;
    std::stable_sort(sorted.begin(), sorted.end(),
                     [](const ComptimeTraceEntry &a, const ComptimeTraceEntry &b) { return a.ms > b.ms; });
    double total_ms = 0.0;
    int64_t peak_rss = (int64_t)(ProcessPeakRssBytes() / (1024ULL * 1024ULL));
    for (auto &e : sorted) {
        total_ms += e.ms;
        if (e.rss_mb > peak_rss) peak_rss = e.rss_mb;
    }
    fprintf(stderr, "[comptime] summary (%d block(s), total %.1f ms, peak RSS %lld MiB):\n",
            (int)sorted.size(), total_ms, (long long)peak_rss);
    size_t top = std::min<size_t>(sorted.size(), 10);
    for (size_t i = 0; i < top; i++) {
        auto &e = sorted[i];
        auto lbl = SanitizeComptimeLabel(e.label);
        if (e.rc != 0)
            fprintf(stderr, "  %2zu. %8.1f ms | %4lld MiB | %-6s | %s (rc=%d)\n",
                    i + 1, e.ms, (long long)e.rss_mb, e.mode, lbl.c_str(), e.rc);
        else
            fprintf(stderr, "  %2zu. %8.1f ms | %4lld MiB | %-6s | %s\n",
                    i + 1, e.ms, (long long)e.rss_mb, e.mode, lbl.c_str());
    }
    fflush(stderr);
}

struct ComptimeEnv {
    vector<string> stdlibdirs;
    string exe;
    string dumpdir;              // --dump-comptime: where each run's text is written, else beside the file.
    ComptimeStats *stats = nullptr;
    Ast *outer = nullptr;        // The program being parsed: where errors, warnings and nested runs go.
    double limit = 0;            // CPU seconds a run may use; 0 for unlimited (CLI default).
    int64_t steps = 0;           // --comptime-steps: deterministic tick limit (0 = wall-clock only).
    bool cacheonly = false;      // The editor's: use a result that is kept, run nothing.
    bool strict = false;         // --comptime-strict: a read of a file no #import_file declares is an error.
    // --comptime-pure: a generator may call only pure functions and the compiler's hooks
    // (comptime.emit, decls, fail). It reads no file and the clock, so the cache key is complete.
    bool pureonly = false;
    int64_t mem_mb = -1;         // --comptime-mem: RSS cap in MiB (-1 = auto 80% host RAM, 0 = unlimited).
    int64_t stack_depth = 4096;  // --comptime-stack-depth: call-depth infinite-recursion cap (0 = unlimited).
    bool trace = false;          // --comptime-trace: print start/progress/done lines to stderr.
    bool native_opt = false;     // --comptime-opt: run #check #run as cached native --release binary.
};

enum DeclTable { DT_POOL, DT_STRUCT, DT_FIELD, DT_ENUM, DT_VARIANT, DT_ALIAS, DT_GLOBAL, DT_FN,
                 DT_PARAM, DT_RET, DT_CLAUSE, DT_NOTE,
                 DT_CALL_EDGE, DT_EFFECT, DT_FN_LOC, DT_BODY_NODE,
                 DT_LAYOUT, DT_FIELD_LAYOUT, DT_NOTE_VAL, DT_NOTE_FIELD, DT_COUNT };

struct ComptimeDecl {
    string text, tab[DT_COUNT];
    void I(DeclTable t, int64_t v) { for (auto i = 0; i < 8; i++) tab[t] += (char)((uint64_t)v >> (8 * i)); }
    void S(DeclTable t, string_view s) { I(t, (int64_t)tab[DT_POOL].size()); I(t, (int64_t)s.size()); tab[DT_POOL] += s; }
};

// What the run being made reports through GooseJitHooks. One run at a time, as the
// runtime's own state is (jit_runtime.c).
struct ComptimeRun {
    string out, failure;
    bool batch_mode = false;
    vector<string> slots;        // Per-item emit payloads when `batch_mode` is true.
    vector<string> reads;        // Absolute paths of the files the program opened.
    set<string> declared;        // Those its #import_files name.
    vector<string> allowed_dirs; // Normalized absolute prefixes from #import_dir.
    bool strict = false;         // Refuse (os.read_file fails) a read of any other, and say which.
    vector<string> refused;
    string decls;                // comptime.decls's table, made when first asked for.
    ComptimeDecl tables;         // And the same as flat structs (comptime.decl_fns, ...).
    const ComptimeDecl *shared_tables = nullptr; // Precomputed snapshot (avoids deep copy in #check #run).
    bool usedecls = false;
    bool expired = false;
    bool mem_exceeded = false;
    bool failedat = false;       // comptime.fail: the error is at a place of the generator's input.
    string failmsg, failfile;
    int64_t failline = 0;
    double limit = 0;
    int64_t mem_limit_mb = 0;    // 0 = unlimited
    bool trace = false;
    ComptimeStats *stats = nullptr;
    string label;                // Human-readable directive label for stderr heartbeats.
    clock_t start = 0;
    chrono::steady_clock::time_point wall_start;
    chrono::steady_clock::time_point last_heartbeat;
    chrono::steady_clock::time_point last_rss_check;
    int64_t progress_updates = 0;
    string progress_label;
    int64_t progress_done = 0, progress_total = 0;
    bool warned_stall = false;
    bool printed_heartbeat = false;
    const Ast *outer = nullptr;
    const Purity *purity = nullptr;
    mutex mu;
    static inline ComptimeRun *current = nullptr;
};

inline int64_t ResolveComptimeMemLimitMB(int64_t requested_mb) {
    if (requested_mb == 0) return 0;
    if (requested_mb > 0) return requested_mb;
    uint64_t host = (uint64_t)HostTotalRamBytes();
    if (host == 0) return 0;
    return (int64_t)((host / (1024ULL * 1024ULL)) * 4ULL / 5ULL);
}

inline void ParseCheckBudgetNotes(const vector<Note> &notes, bool &want_native,
                                  double &req_limit, int64_t &req_mem_mb,
                                  const function<void(Line, const string &)> &on_err) {
    auto trim = [](string_view s) {
        while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n'))
            s.remove_prefix(1);
        while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n'))
            s.remove_suffix(1);
        return s;
    };
    auto lower = [](string_view s) {
        string r;
        r.reserve(s.size());
        for (char c : s) r.push_back((char)tolower((unsigned char)c));
        return r;
    };
    for (auto &n : notes) {
        if (n.name == "comptime") {
            auto a = trim(n.args);
            if (a == "native") want_native = true;
            else if (a == "jit") want_native = false;
            else on_err(n.line, cat("unknown #comptime mode `", a, "` (expected `native` or `jit`)"));
        } else if (n.name == "budget") {
            string_view rest = n.args;
            bool any = false;
            while (!rest.empty()) {
                auto comma = rest.find(',');
                auto part = trim(comma == string_view::npos ? rest : rest.substr(0, comma));
                rest = comma == string_view::npos ? string_view() : rest.substr(comma + 1);
                if (part.empty()) continue;
                any = true;
                if (part == "unlimited") {
                    req_limit = 0;
                    req_mem_mb = 0;
                    continue;
                }
                auto eq = part.find('=');
                if (eq == string_view::npos) {
                    on_err(n.line, cat("invalid #budget clause `", part, "` (expected `unlimited`, `time = ...`, or `mem = ...`)"));
                    continue;
                }
                auto k = trim(part.substr(0, eq));
                auto v = trim(part.substr(eq + 1));
                if (k == "time") {
                    if (v == "unlimited") { req_limit = 0; continue; }
                    double scale = 1.0;
                    auto vl = lower(v);
                    if (vl.size() >= 2 && vl.substr(vl.size() - 2) == "ms") { scale = 0.001; v.remove_suffix(2); }
                    else if (!vl.empty() && vl.back() == 's') { scale = 1.0; v.remove_suffix(1); }
                    else if (!vl.empty() && vl.back() == 'm') { scale = 60.0; v.remove_suffix(1); }
                    v = trim(v);
                    string vs(v);
                    char *end = nullptr;
                    errno = 0;
                    double num = strtod(vs.c_str(), &end);
                    double scaled = num * scale;
                    if (vs.empty() || !end || *end || errno == ERANGE ||
                        !std::isfinite(num) || num < 0 || !std::isfinite(scaled))
                        on_err(n.line, cat("invalid #budget time value `", part, "`"));
                    else
                        req_limit = scaled;
                } else if (k == "mem") {
                    if (v == "unlimited") { req_mem_mb = 0; continue; }
                    int64_t mult = 1;
                    auto vl = lower(v);
                    if (vl.size() >= 3 && vl.substr(vl.size() - 3) == "gib") { mult = 1024; v.remove_suffix(3); }
                    else if (vl.size() >= 2 && vl.substr(vl.size() - 2) == "gb") { mult = 1024; v.remove_suffix(2); }
                    else if (vl.size() >= 3 && vl.substr(vl.size() - 3) == "mib") { v.remove_suffix(3); }
                    else if (vl.size() >= 2 && vl.substr(vl.size() - 2) == "mb") { v.remove_suffix(2); }
                    v = trim(v);
                    string vs(v);
                    char *end = nullptr;
                    errno = 0;
                    long long num = strtoll(vs.c_str(), &end, 10);
                    if (vs.empty() || !end || *end || errno == ERANGE || num < 0 || num > INT64_MAX / mult)
                        on_err(n.line, cat("invalid #budget mem value `", part, "`"));
                    else
                        req_mem_mb = (int64_t)num * mult;
                } else {
                    on_err(n.line, cat("unknown #budget key `", k, "` (expected `time` or `mem`)"));
                }
            }
            if (!any) on_err(n.line, "#budget requires `unlimited`, `time = ...`, or `mem = ...`");
        } else {
            on_err(n.line, cat("unsupported attribute `#", n.name, "` on `#check #run` (expected `#comptime(...)` or `#budget(...)`)"));
        }
    }
}

inline bool WriteComptimeTablesFile(const string &path, const ComptimeDecl &tbl) {
    string buf;
    auto put64 = [&](uint64_t v) {
        for (int i = 0; i < 8; i++) buf.push_back((char)((v >> (8 * i)) & 0xFF));
    };
    put64((uint64_t)tbl.text.size());
    buf.append(tbl.text);
    put64((uint64_t)DT_COUNT);
    for (int i = 0; i < DT_COUNT; i++) {
        put64((uint64_t)tbl.tab[i].size());
        buf.append(tbl.tab[i]);
    }
    return WriteFileAtomic(path, buf);
}

// The declarations parsed so far, as comptime.decls gives them (docs/goose_spec.md 11.4), built
// from the Ast as it is before resolution, so types are as written: `text` is a flat table of
// tab-separated rows, and `tab` the same facts as the flat structs of stdlib/comptime.goose
// (DeclStr, DeclField, ...), each table the element region of its array, little-endian:
// strings are (offset, length) pairs into table 0, the pool, and every field is 8 bytes. A
// program reads them as a whole: the hash of the text is part of its cache entry.
// When `purity` is non-null (Stage 2 `#check #run`, post-TypeCheck & post-Purity), also populates
// the Stage 1 flat SoA tables: DT_CALL_EDGE, DT_EFFECT, DT_FN_LOC, and DT_BODY_NODE.
inline void ComptimeDeclTables(const Ast &ast, ComptimeDecl &out, const Purity *purity = nullptr) {
    auto &s = out.text;
    auto row = [&](std::initializer_list<string_view> cols) {
        auto first = true;
        for (auto c : cols) {
            if (!first) s += '\t';
            first = false;
            s += c;
        }
        s += '\n';
    };
    auto type = [](const TypeExpr *t) {
        string x;
        if (t) t->Dump(x);
        return x;
    };
    auto emitnotes = [&](string_view owner, const vector<Note> &ns) {
        for (auto &n : ns) {
            row({ "note", owner, n.name, n.args });
            out.S(DT_NOTE, owner); out.S(DT_NOTE, n.name); out.S(DT_NOTE, n.args);
        }
    };
    auto fields = [&](string_view owner, const vector<Field> &fs) {
        for (auto &f : fs)
            if (!f.ispad) {
                auto ty = type(f.type);
                row({ "field", owner, f.name, ty });
                out.S(DT_FIELD, owner); out.S(DT_FIELD, f.name); out.S(DT_FIELD, ty);
                if (!f.notes.empty()) emitnotes(cat(owner, ".", f.name), f.notes);
            }
    };
    int64_t nfns = 0;
    unordered_map<const SFunction *, int64_t> fn_index;
    vector<const SFunction *> fn_list;
    for (auto d : ast.topdecls) {
        if (auto fd = Is<FnDecl>(d)) {
            auto sf = fd->sf;
            fn_index[sf] = nfns;
            fn_list.push_back(sf);
            string params, rets, flags;
            int64_t bits = 0;
            for (auto &p : sf->params) {
                if (!params.empty()) params += ", ";
                auto ty = type(p.type);
                Append(params, p.isvar ? "var " : "", p.name, p.type ? ": " : "", ty);
                out.I(DT_PARAM, nfns); out.S(DT_PARAM, p.name); out.S(DT_PARAM, ty); out.I(DT_PARAM, p.isvar);
            }
            for (auto r : sf->rets) {
                Append(rets, rets.empty() ? "" : ", ", type(r));
                out.I(DT_RET, nfns); out.S(DT_RET, type(r));
            }
            auto bit = 1;
            for (auto [on, name] : { pair { sf->isextern, "extern" }, { sf->checkfree, "checkfree" },
                                     { sf->isinline, "inline" }, { sf->isrec, "recursive" },
                                     { sf->issimd, "simd" }, { sf->isthread, "thread" },
                                     { !sf->generics.empty(), "generic" }, { sf->ispure, "pure" } }) {
                if (on) { Append(flags, flags.empty() ? "" : " ", name); bits |= bit; }
                bit <<= 1;
            }
            row({ "fn", sf->qname, params, rets, flags });
            out.S(DT_FN, sf->qname); out.I(DT_FN, bits);
            for (auto c : sf->requires_src) {
                row({ "requires", sf->qname, c });
                out.I(DT_CLAUSE, nfns); out.I(DT_CLAUSE, 0); out.S(DT_CLAUSE, c);
            }
            for (auto c : sf->ensures_src) {
                row({ "ensures", sf->qname, c });
                out.I(DT_CLAUSE, nfns); out.I(DT_CLAUSE, 1); out.S(DT_CLAUSE, c);
            }
            if (!sf->notes.empty()) emitnotes(sf->qname, sf->notes);
            nfns++;
        } else if (auto sd = Is<StructDecl>(d)) {
            row({ "struct", sd->st->qname });
            out.S(DT_STRUCT, sd->st->qname);
            if (!sd->st->notes.empty()) emitnotes(sd->st->qname, sd->st->notes);
            fields(sd->st->qname, sd->st->fields);
        } else if (auto ed = Is<EnumDecl>(d)) {
            row({ "enum", ed->en->qname });
            out.S(DT_ENUM, ed->en->qname);
            if (!ed->en->notes.empty()) emitnotes(ed->en->qname, ed->en->notes);
            for (auto &v : ed->en->variants) {
                row({ "variant", ed->en->qname, v.name });
                out.S(DT_VARIANT, ed->en->qname); out.S(DT_VARIANT, v.name);
                fields(cat(ed->en->qname, ".", v.name), v.fields);
            }
        } else if (auto ad = Is<AliasDecl>(d)) {
            auto target = type(ad->al->type);
            row({ "type", ad->al->qname, target });
            out.S(DT_ALIAS, ad->al->qname); out.S(DT_ALIAS, target);
            if (!ad->al->notes.empty()) emitnotes(ad->al->qname, ad->al->notes);
        } else if (auto vd = Is<VarDecl>(d)) {
            for (auto n : vd->names) {
                auto kind = vd->isconst ? "const" : vd->isvar ? "var" : "let";
                auto name = vd->ns.empty() ? string(n) : cat(vd->ns, "::", n), ty = type(vd->type);
                row({ "global", kind, name, ty });
                out.I(DT_GLOBAL, vd->isconst ? 2 : vd->isvar ? 1 : 0); out.S(DT_GLOBAL, name); out.S(DT_GLOBAL, ty);
                if (!vd->notes.empty()) emitnotes(name, vd->notes);
            }
        }
    }
    auto esc_row = [](string_view v) {
        string r;
        r.reserve(v.size());
        for (char c : v) {
            if (c == '\\') r += "\\\\";
            else if (c == '\n') r += "\\n";
            else if (c == '\r') r += "\\r";
            else if (c == '\t') r += "\\t";
            else r += c;
        }
        return r;
    };
    if (!ast.standalone_notes.empty()) emitnotes("", ast.standalone_notes);
    for (auto &nv : ast.eval_notes) {
        auto es = esc_row(nv.sval);
        row({ "noteval", nv.owner, nv.name, nv.type_name, to_string(nv.kind), to_string(nv.ival),
              es, to_string(nv.field_off), to_string(nv.field_len) });
        out.S(DT_NOTE_VAL, nv.owner);
        out.S(DT_NOTE_VAL, nv.name);
        out.S(DT_NOTE_VAL, nv.type_name);
        out.I(DT_NOTE_VAL, nv.kind);
        out.I(DT_NOTE_VAL, nv.ival);
        out.S(DT_NOTE_VAL, nv.sval);
        out.I(DT_NOTE_VAL, nv.field_off);
        out.I(DT_NOTE_VAL, nv.field_len);
    }
    for (auto &nf : ast.eval_note_fields) {
        auto es = esc_row(nf.sval);
        row({ "notefield", to_string(nf.note_idx), nf.name, to_string(nf.kind), to_string(nf.ival), es });
        out.I(DT_NOTE_FIELD, nf.note_idx);
        out.S(DT_NOTE_FIELD, nf.name);
        out.I(DT_NOTE_FIELD, nf.kind);
        out.I(DT_NOTE_FIELD, nf.ival);
        out.S(DT_NOTE_FIELD, nf.sval);
    }
    if (!purity) return;
    // Stage 1 lazy post-Purity flat SoA reflection tables.
    auto file_of = [&](const Line &ln) -> string_view {
        if (ln.fileidx >= 0 && ln.fileidx < (int)ast.sources.size())
            return ast.sources[ln.fileidx].first;
        return "<unknown>";
    };
    for (int64_t fi = 0; fi < (int64_t)fn_list.size(); fi++) {
        auto sf = fn_list[fi];
        auto ffile = file_of(sf->line);
        int64_t loc_flags = (sf->trusted ? 1 : 0) |
                            (ast.StdlibFile(sf->line.fileidx) ? 2 : 0) |
                            (sf->isexport ? 4 : 0) |
                            (sf->isextern ? 8 : 0);
        out.I(DT_FN_LOC, fi); out.S(DT_FN_LOC, ffile);
        out.I(DT_FN_LOC, sf->line.line); out.I(DT_FN_LOC, loc_flags);

        // Effects: 0=pure, 1=impure, 2=extern, 3=trusted, 4=thread
        if (sf->isextern) {
            out.I(DT_EFFECT, fi); out.I(DT_EFFECT, 2); out.S(DT_EFFECT, sf->cname);
            out.S(DT_EFFECT, ffile); out.I(DT_EFFECT, sf->line.line);
        } else if (sf->trusted) {
            out.I(DT_EFFECT, fi); out.I(DT_EFFECT, 3); out.S(DT_EFFECT, "trusted");
            out.S(DT_EFFECT, ffile); out.I(DT_EFFECT, sf->line.line);
        } else if (sf->isthread) {
            out.I(DT_EFFECT, fi); out.I(DT_EFFECT, 4); out.S(DT_EFFECT, "thread_fn");
            out.S(DT_EFFECT, ffile); out.I(DT_EFFECT, sf->line.line);
        } else if (!sf->specs.empty()) {
            auto sp = sf->specs[0];
            if (purity->IsPure(sp)) {
                out.I(DT_EFFECT, fi); out.I(DT_EFFECT, 0); out.S(DT_EFFECT, "pure");
                out.S(DT_EFFECT, ffile); out.I(DT_EFFECT, sf->line.line);
            } else {
                auto it = purity->impure.find(sp);
                string_view why = it != purity->impure.end() ? string_view(it->second.what) : "impure";
                Line at = it != purity->impure.end() && it->second.at.line > 0 ? it->second.at : sf->line;
                out.I(DT_EFFECT, fi); out.I(DT_EFFECT, 1); out.S(DT_EFFECT, why);
                out.S(DT_EFFECT, file_of(at)); out.I(DT_EFFECT, at.line);
            }
        }

        // Call edges + body nodes across specialized body (or parsed body if unspecialized).
        Node *root = (!sf->specs.empty() && sf->specs[0]->body) ? sf->specs[0]->body : sf->body;
        if (!root) continue;
        set<const Node *> stmt_calls;
        function<void(Node *)> walk = [&](Node *n) {
            if (!n) return;
            if (auto b = Is<Block>(n)) {
                for (auto st : b->stmts) {
                    if (auto c = Is<Call>(st)) stmt_calls.insert(c);
                }
            }
            if (auto c = Is<Call>(n)) {
                int64_t callee_idx = -1;
                string target_owned;
                string_view target = "";
                bool has_ret = false;
                if (c->builtin >= 0) {
                    auto &bd = BuiltinByKind(c->builtin);
                    target = bd.name;
                    if (c->builtin == B_MPUT) {
                        has_ret = true;
                        auto pt = c->args.size() >= 2 ? type(c->args[1]->exprtype) : string();
                        target_owned = cat("mput:", pt, stmt_calls.count(c) ? "!discard" : "");
                        target = target_owned;
                    } else if (c->builtin == B_QPUT) {
                        has_ret = true;
                        auto pt = !c->args.empty() ? type(c->args[0]->exprtype) : string();
                        target_owned = cat("qput:", pt, stmt_calls.count(c) ? "!discard" : "");
                        target = target_owned;
                    } else if (c->builtin == B_MGET || c->builtin == B_MPOLL) {
                        auto rt = !c->tyargs.empty() ? type(c->tyargs[0])
                                : !c->rettypes.empty() ? type(c->rettypes[0])
                                : type(c->exprtype);
                        target_owned = cat(bd.name, ":", rt);
                        target = target_owned;
                    } else if (c->builtin == B_THREAD_SPAWN || c->builtin == B_THREAD_SPAWN_CONTAINED) {
                        string_view wname = "";
                        if (!c->args.empty()) {
                            if (auto id = Is<Ident>(c->args[0]); id && id->fnref) wname = id->fnref->qname;
                            else if (auto id = Is<Ident>(c->args[0])) wname = id->name;
                        }
                        target_owned = cat("thread_spawn:", wname);
                        target = target_owned;
                    }
                } else if (c->spec && c->spec->sf) {
                    auto it = fn_index.find(c->spec->sf);
                    if (it != fn_index.end()) callee_idx = it->second;
                    target = c->spec->sf->qname;
                    has_ret = !c->spec->sf->rets.empty();
                } else if (auto id = Is<Ident>(c->callee)) {
                    target = id->name;
                }
                int64_t discarded = (stmt_calls.count(c) && has_ret) ? 1 : 0;
                out.I(DT_CALL_EDGE, fi); out.I(DT_CALL_EDGE, callee_idx);
                out.S(DT_CALL_EDGE, file_of(c->line)); out.I(DT_CALL_EDGE, c->line.line);
                out.I(DT_CALL_EDGE, discarded);
                out.I(DT_BODY_NODE, fi); out.I(DT_BODY_NODE, 1);
                out.S(DT_BODY_NODE, target); out.I(DT_BODY_NODE, c->line.line);
            } else if (Is<While>(n) || Is<ForLoop>(n)) {
                out.I(DT_BODY_NODE, fi); out.I(DT_BODY_NODE, 2);
                out.S(DT_BODY_NODE, "loop"); out.I(DT_BODY_NODE, n->line.line);
            } else if (Is<Return>(n)) {
                out.I(DT_BODY_NODE, fi); out.I(DT_BODY_NODE, 3);
                out.S(DT_BODY_NODE, "return"); out.I(DT_BODY_NODE, n->line.line);
            } else if (Is<IfExpr>(n)) {
                out.I(DT_BODY_NODE, fi); out.I(DT_BODY_NODE, 4);
                out.S(DT_BODY_NODE, "if"); out.I(DT_BODY_NODE, n->line.line);
            } else if (Is<MatchExpr>(n)) {
                out.I(DT_BODY_NODE, fi); out.I(DT_BODY_NODE, 5);
                out.S(DT_BODY_NODE, "match"); out.I(DT_BODY_NODE, n->line.line);
            }
            RunChildren(n, walk);
        };
        walk(root);
    }
    // Stage 1 resolved struct & field layout tables (`decl_layouts`, `decl_field_layouts`).
    int ptr_bytes = ast.target.ptr_bits / 8;
    for (auto st : ast.structs) {
        if (st->unknown || st->stateof || st->isanon) continue;
        for (auto inst : st->insts) {
            if (!inst->validated || inst->failed) continue;
            string qname(st->qname);
            if (!inst->args.empty()) {
                qname += "<";
                for (size_t ai = 0; ai < inst->args.size(); ai++) {
                    if (ai) qname += ", ";
                    inst->args[ai]->Dump(qname);
                }
                qname += ">";
            }
            int64_t total = 0;
            auto offs = FieldByteOffsets(st->fields, inst->ftypes, total, ptr_bytes);
            int64_t st_sz = total;
            int64_t st_align = 1;
            for (size_t i = 0; i < st->fields.size() && i < inst->ftypes.size(); i++) {
                if (st->fields[i].ispad) continue;
                auto fa = TypeAlignOf(inst->ftypes[i], ptr_bytes);
                if (fa > st_align) st_align = fa;
                if (st->fields[i].hidden) continue;
                auto fsz = TypeByteSize(inst->ftypes[i], ptr_bytes);
                out.S(DT_FIELD_LAYOUT, qname);
                out.S(DT_FIELD_LAYOUT, st->fields[i].name);
                out.I(DT_FIELD_LAYOUT, offs[i]);
                out.I(DT_FIELD_LAYOUT, fsz);
                out.I(DT_FIELD_LAYOUT, fa);
            }
            out.S(DT_LAYOUT, qname);
            out.I(DT_LAYOUT, st_sz);
            out.I(DT_LAYOUT, st_align);
            out.I(DT_LAYOUT, (st->issoa ? 1 : 0) | (st->coro ? 2 : 0));
        }
    }
}

inline uint64_t ComptimeHash(uint64_t h, string_view s) {
    for (auto c : s) h = (h ^ (uint8_t)c) * 1099511628211ull;
    return h;
}

inline string ComptimeHashHex(string_view text) {
    return Hex64(ComptimeHash(14695981039346656037ull, text));
}

// A file's content hash as a cache entry records it, 16 characters; dashes for a file that is not there.
inline string ComptimeFileHash(const string &path) {
    string text;
    return LoadFile(path, text) ? ComptimeHashHex(text) : "----------------";
}

struct ComptimeInputs {
    string declared;
    set<string> declaredpaths;
    vector<string> alloweddirs;
    vector<pair<string, string>> filehashes;
};

// Normalizes `#import_dir` and `#import_file` declarations for `#run` and `#check #run`.
inline ComptimeInputs ResolveComptimeInputs(const Ast::ComptimeRequest &rq, const string &vpath,
                                            bool require_files) {
    ComptimeInputs out;
    auto absolute = [](const string &p) {
        std::error_code ec;
        return filesystem::absolute(filesystem::path(p), ec).lexically_normal().generic_string();
    };
    for (auto &dpath : rq.dirs) {
        auto resolved = absolute(EmbeddedShaderPath(vpath, dpath));
        if (!resolved.empty() && resolved.back() != '/') resolved += '/';
        out.alloweddirs.push_back(std::move(resolved));
    }
    for (auto &[fname, fpath] : rq.files) {
        auto resolved = EmbeddedShaderPath(vpath, fpath);
        string bytes;
        if (LoadFile(resolved, bytes)) {
            out.filehashes.emplace_back(resolved, ComptimeHashHex(bytes));
        } else if (require_files) {
            throw CompileError { cat("#import_file: cannot open ", resolved) };
        }
        out.declaredpaths.insert(absolute(resolved));
        string lit;
        for (auto c : fpath) { if (c == '"' || c == '\\') lit += '\\'; lit += c; }
        Append(out.declared, "let ", fname, " = embed_file(\"", lit, "\");\n");
    }
    return out;
}

enum JitReadPolicy { JIT_READ_NONE, JIT_READ_TRACK, JIT_READ_STRICT_ONLY };

inline void EmitComptimeHeartbeat(const ComptimeRun &r, double elapsed, int64_t rss_mb, bool with_rss) {
    const char *lbl = r.progress_label.empty() ? r.label.c_str() : r.progress_label.c_str();
    if (!r.progress_label.empty() && r.progress_total > 0) {
        if (with_rss)
            fprintf(stderr, "[comptime] ... %.1fs | %s: %lld/%lld | RAM %lld MiB (Ctrl-C to cancel)\n",
                    elapsed, lbl, (long long)r.progress_done, (long long)r.progress_total, (long long)rss_mb);
        else
            fprintf(stderr, "[comptime] ... %.1fs | %s: %lld/%lld\n",
                    elapsed, lbl, (long long)r.progress_done, (long long)r.progress_total);
    } else if (!r.progress_label.empty() || !with_rss) {
        if (with_rss)
            fprintf(stderr, "[comptime] ... %.1fs | %s: %lld | RAM %lld MiB (Ctrl-C to cancel)\n",
                    elapsed, lbl, (long long)r.progress_done, (long long)rss_mb);
        else
            fprintf(stderr, "[comptime] ... %.1fs | %s: %lld\n",
                    elapsed, lbl, (long long)r.progress_done);
    } else {
        fprintf(stderr, "[comptime] ... %.1fs | %s | RAM %lld MiB (Ctrl-C to cancel)\n",
                elapsed, lbl, (long long)rss_mb);
    }
    fflush(stderr);
}

// Compiles a typechecked comptime AST `sub` with TinyCC and runs it under `run` + RAII hooks.
inline int RunComptimeJit(Ast &sub, ComptimeRun &run, const string &vpath, const string &exe,
                          const string &dir, int64_t steps, JitReadPolicy read_policy,
                          function<void(const string &)> on_pre_error = nullptr) {
    RunOptimizer(sub, 0);
    auto stackcfg = StackConfigOf({});
    CodeGen cg(sub, RuntimeFileText("runtime_ext.h"), false, false, false, stackcfg.maxstacks, false);
    if (on_pre_error) {
        if (!NativePackagesUsed(sub, cg.usedexterns).empty())
            on_pre_error("a #run program cannot use a package with a native part yet");
        if (cg.usesthreads && !cg.fromids.empty())
            on_pre_error("a #run program cannot combine threads with long-distance `return ... from` on TinyCC");
    }
    auto program = AssembleC(cg, vpath, {}, {}, true, true);
    auto jit = CompileJit(program, JitLibPath(DirOf(exe)), {}, false);

    run.start = clock();
    run.wall_start = chrono::steady_clock::now();
    run.last_heartbeat = run.wall_start;
    run.last_rss_check = run.wall_start;
    if (run.label.empty()) run.label = vpath;
    if (run.trace) {
        fprintf(stderr, "[comptime] start: %s\n", run.label.c_str());
        fflush(stderr);
    }
    GooseJitHooks hooks = {};
    hooks.emit = [](const uint8_t *s, int64_t n) {
        auto &r = *ComptimeRun::current;
        lock_guard<mutex> lk(r.mu);
        const char *p = (s && n > 0) ? (const char *)s : "";
        size_t len = (s && n > 0) ? (size_t)n : 0;
        if (r.batch_mode) r.slots.emplace_back(p, len);
        else r.out.append(p, len);
    };
    if (read_policy == JIT_READ_TRACK) {
        hooks.readfile = [](const uint8_t *s, int64_t n) {
            std::error_code ec;
            string raw = (s && n > 0) ? string((const char *)s, (size_t)n) : string();
            auto path = filesystem::absolute(filesystem::path(raw), ec)
                            .lexically_normal().generic_string();
            auto &r = *ComptimeRun::current;
            lock_guard<mutex> lk(r.mu);
            r.reads.push_back(path);
            if (!r.strict || r.declared.count(path)) return 1;
            for (auto &d : r.allowed_dirs)
                if (path.size() >= d.size() && path.compare(0, d.size(), d) == 0) return 1;
            r.refused.push_back(path);
            return 0;
        };
    } else if (read_policy == JIT_READ_STRICT_ONLY) {
        hooks.readfile = [](const uint8_t *, int64_t) { return ComptimeRun::current->strict ? 0 : 1; };
    }
    hooks.decls = [](int64_t *n) -> const char * {
        auto &r = *ComptimeRun::current;
        lock_guard<mutex> lk(r.mu);
        if (!r.usedecls && !r.shared_tables) { ComptimeDeclTables(*r.outer, r.tables, r.purity); r.decls = r.tables.text; }
        r.usedecls = true;
        const auto &txt = r.shared_tables ? r.shared_tables->text : r.decls;
        *n = (int64_t)txt.size();
        return txt.data();
    };
    hooks.table = [](int64_t which, int64_t *n) -> const char * {
        auto &r = *ComptimeRun::current;
        lock_guard<mutex> lk(r.mu);
        if (!r.usedecls && !r.shared_tables) { ComptimeDeclTables(*r.outer, r.tables, r.purity); r.decls = r.tables.text; }
        r.usedecls = true;
        if (which < 0 || which >= DT_COUNT) return nullptr;
        const auto &tbl = r.shared_tables ? *r.shared_tables : r.tables;
        *n = (int64_t)tbl.tab[which].size();
        return tbl.tab[which].data();
    };
    hooks.failat = [](const void *msg, int64_t n, const void *file, int64_t fn, int64_t line) {
        auto &r = *ComptimeRun::current;
        lock_guard<mutex> lk(r.mu);
        r.failedat = true;
        r.failmsg.assign((msg && n > 0) ? (const char *)msg : "", (msg && n > 0) ? (size_t)n : 0);
        r.failfile.assign((file && fn > 0) ? (const char *)file : "", (file && fn > 0) ? (size_t)fn : 0);
        r.failline = line;
    };
    hooks.fail = [](const void *msg, int64_t n, const char *file, int line) {
        auto &r = *ComptimeRun::current;
        lock_guard<mutex> lk(r.mu);
        r.failure.assign((msg && n > 0) ? (const char *)msg : "", (msg && n > 0) ? (size_t)n : 0);
        if (file) Append(r.failure, " (", file, ":", line, ")");
    };
    hooks.progress = [](const uint8_t *label, int64_t len, int64_t done, int64_t total) {
        auto &r = *ComptimeRun::current;
        lock_guard<mutex> lk(r.mu);
        r.progress_updates++;
        r.progress_label.assign((label && len > 0) ? (const char *)label : "",
                                (label && len > 0) ? (size_t)len : 0);
        r.progress_done = done;
        r.progress_total = total;
        auto now = chrono::steady_clock::now();
        double elapsed = chrono::duration<double>(now - r.wall_start).count();
        double since = chrono::duration<double>(now - r.last_heartbeat).count();
        if (r.trace || (elapsed >= 1.5 && since >= 0.5)) {
            r.last_heartbeat = now;
            r.printed_heartbeat = true;
            EmitComptimeHeartbeat(r, elapsed, 0, false);
        }
    };
    if (steps > 0) {
        hooks.expired = []() {
            auto &r = *ComptimeRun::current;
            lock_guard<mutex> lk(r.mu);
            r.expired = true;
            return 1;
        };
    } else {
        hooks.expired = []() {
            auto &r = *ComptimeRun::current;
            lock_guard<mutex> lk(r.mu);
            if (r.limit > 0 && (double)(clock() - r.start) / CLOCKS_PER_SEC > r.limit) {
                r.expired = true;
                return 1;
            }
            auto now = chrono::steady_clock::now();
            double elapsed = chrono::duration<double>(now - r.wall_start).count();
            int64_t rss_mb = -1;
            if (r.mem_limit_mb > 0 && chrono::duration<double>(now - r.last_rss_check).count() >= 1.0) {
                r.last_rss_check = now;
                rss_mb = (int64_t)(ProcessCurrentRssBytes() / (1024ULL * 1024ULL));
                if (rss_mb > r.mem_limit_mb) {
                    r.mem_exceeded = true;
                    r.expired = true;
                    return 1;
                }
            }
            if (elapsed >= 1.5 && chrono::duration<double>(now - r.last_heartbeat).count() >= 1.5) {
                r.last_heartbeat = now;
                r.printed_heartbeat = true;
                if (rss_mb < 0) rss_mb = (int64_t)(ProcessCurrentRssBytes() / (1024ULL * 1024ULL));
                EmitComptimeHeartbeat(r, elapsed, rss_mb, true);
            }
            if (r.limit == 0 && elapsed >= 30.0 && r.progress_updates == 0 && !r.warned_stall) {
                r.warned_stall = true;
                fprintf(stderr, "warning: comptime directive `%s` has run %.0fs with no progress — pass --comptime-limit N to bound or call comptime::progress()\n",
                        r.label.c_str(), elapsed);
                fflush(stderr);
            }
            return 0;
        };
    }

    struct Guard {
        filesystem::path prev;
        bool chdir_ok = false;
        ~Guard() {
            std::error_code ec;
            if (chdir_ok) filesystem::current_path(prev, ec);
            goose_jit_hooks(nullptr);
            ComptimeRun::current = nullptr;
        }
    } guard;
    std::error_code ec;
    if (!dir.empty()) {
        guard.prev = filesystem::current_path(ec);
        if (!ec && filesystem::is_directory(dir, ec)) {
            filesystem::current_path(filesystem::path(dir), ec);
            guard.chdir_ok = !ec;
        }
    }
    ComptimeRun::current = &run;
    goose_jit_hooks(&hooks);
    fflush(stdout);
    int rc = RunJit(jit, vpath, {});
    double ms = chrono::duration<double, milli>(chrono::steady_clock::now() - run.wall_start).count();
    RecordComptimeTrace(run.stats, run.trace, run.label, ms, "jit", rc);
    if (run.trace || run.printed_heartbeat) {
        fprintf(stderr, "[comptime] done: %s in %.1f ms (rc=%d)\n", run.label.c_str(), ms, rc);
        fflush(stderr);
    }
    return rc;
}

// The text the #run `rq` emits, called by the parser with the file's name for it in
// `name`, which a dump may change. Throws a CompileError with what went wrong.
inline string RunComptime(Ast::ComptimeRequest &rq, string &name, const ComptimeEnv &env) {
    auto t0 = chrono::steady_clock::now();
    auto dir = DirOf(rq.origin);
    auto vpath = cat(dir, PathStem(rq.file), "#run", rq.nth, ".goose");
    auto inp = ResolveComptimeInputs(rq, vpath, true);
    auto in_allowed_dir = [&](const string &p) -> bool {
        for (auto &d : inp.alloweddirs)
            if (p.size() >= d.size() && p.compare(0, d.size(), d) == 0) return true;
        return false;
    };
    // A value's program hands its bytes over (B_CT_BAKE) where the text's emits its text.
    auto vtext = cat(rq.imports, "\n", inp.declared, "fn main() {\n    ", rq.value ? "__ct_bake(" : "", rq.call,
                     rq.value ? ")" : "", ";\n}\n");
    Ast sub;
    sub.cttick = true;
    sub.ctsteps = env.steps;
    sub.ctstackdepth = env.stack_depth;
    sub.target = env.outer->target;
    if (!env.cacheonly) sub.sink = env.outer->sink;
    sub.comptime = env.outer->comptime;
    auto fail = [&](const string &what) {
        throw CompileError { cat(what, "\n  the program for `", rq.call, "`: ", vpath) };
    };
    ParseProgram(sub, vpath, env.stdlibdirs, DirOf(env.exe),
                 [&](const string &p) -> const string * { return p == vpath ? &vtext : nullptr; });
    if (!sub.errors.empty()) fail("the program this #run runs has errors");

    // The key: everything the program is made of, where it runs, target config, and the compiler.
    auto h = ComptimeHash(14695981039346656037ull, cat(CompilerVersion(), RuntimeVersion(),
                                                       AbsolutePath(dir.empty() ? "." : dir), '\0',
                                                       sub.target.os, '\0', sub.target.arch, '\0',
                                                       sub.target.ptr_bits, '\0', sub.target.debug ? "1" : "0",
                                                       '\0', sub.target.release ? "1" : "0"));
    if (env.steps > 0) h = ComptimeHash(h, cat("steps:", env.steps));
    for (auto &[file, text] : sub.sources) h = ComptimeHash(h, *text);
    for (auto &[file, hash] : inp.filehashes) h = ComptimeHash(h, cat(file, hash));
    auto key = Hex64(h);
    auto entry = cat(GooseHome(), "/comptime/", key, ".txt");

    string text;
    auto cached = false, cachedpure = false;
    vector<string> reads;   // The files the program opened, from the entry or the run.
    // An entry: its dependencies, one `hash path` line each, the text's `@size`, `---`, the text.
    // An entry whose text is not `@size` bytes long is a torn one, a miss.
    size_t size = 0;
    auto sized = false;
    if (string saved; LoadFile(entry, saved)) {
        auto pos = saved.find('\n');
        auto ok = pos != string::npos && saved.compare(0, pos, "goose-comptime 2") == 0;
        for (++pos; ok;) {
            auto eol = saved.find('\n', pos);
            if (eol == string::npos) { ok = false; break; }
            auto line = saved.substr(pos, eol - pos);
            pos = eol + 1;
            if (line == "---") break;
            // `@decls <hash>`: the program read the declarations table.
            if (line.compare(0, 7, "@decls ") == 0) {
                ComptimeDecl dt;
                ComptimeDeclTables(*env.outer, dt);
                ok = line.substr(7) == ComptimeHashHex(cat(dt.text, '\0', dt.tab[DT_NOTE]));
            } else if (line == "@pure")
                cachedpure = true;
            else if (line.compare(0, 7, "@value ") == 0)
                rq.type = line.substr(7);   // A value's type, as the program that made it spells it.
            else if (line.compare(0, 6, "@size ") == 0)
                sized = true, size = strtoull(line.c_str() + 6, nullptr, 10);
            else {
                ok = line.size() > 17 && ComptimeFileHash(line.substr(17)) == line.substr(0, 16);
                if (ok) reads.push_back(line.substr(17));
            }
        }
        // Under --comptime-pure an entry that is not of a pure run is run again, to be refused.
        if (ok && sized && saved.size() - pos == size && (cachedpure || !env.pureonly)) {
            text = saved.substr(pos);
            cached = true;
        }
    }
    auto pureprog = cachedpure;
    string impurewhy;
    if (!cached && env.cacheonly) return "";   // Not run yet: no declarations from it, no error.
    if (!cached) {
        ResolveTypeNames(sub);
        if (sub.errors.empty()) TypeCheckProgram(sub, false, false, true);
        if (!sub.errors.empty()) fail("the program this #run runs has errors");
        // Pure when everything main calls is: the generator can read no file, so the files
        // in the entry are none and the key is complete.
        Purity pu(sub);
        pu.comptimeok = true;
        pu.Run();
        if (!sub.errors.empty()) fail("the program this #run runs has errors");
        pureprog = true;
        for (auto sp : sub.fnspecs) {
            if (!sp->body || sp->sf->qname != "main") continue;
            function<void(Node *)> walk = [&](Node *n) {
                if (!n) return;
                if (auto c = Is<Call>(n); c && c->builtin < 0 && c->spec && !pu.IsPure(c->spec) && pureprog) {
                    pureprog = false;
                    impurewhy = cat(c->spec->sf->name, " ", pu.Describe(c->spec));
                }
                RunChildren(n, walk);
            };
            walk(sp->body);
        }
        if (env.pureonly && !pureprog)
            fail(cat("--comptime-pure: the #run's generator is not pure: ", impurewhy,
                     "\n  declare it `pure fn`, or leave the flag off"));
        if (rq.value) {
            if (!sub.baketype) fail("the #run gave no value");
            rq.type.clear();
            sub.baketype->Dump(rq.type);
        }
        ComptimeRun run;
        run.outer = env.outer;
        run.limit = env.limit;
        run.mem_limit_mb = ResolveComptimeMemLimitMB(env.mem_mb);
        run.trace = env.trace; run.stats = env.stats;
        run.label = rq.call;
        run.declared = inp.declaredpaths;
        run.allowed_dirs = inp.alloweddirs;
        run.strict = env.strict;
        auto code = RunComptimeJit(sub, run, vpath, env.exe, dir, env.steps, JIT_READ_TRACK, fail);
        if (!run.refused.empty())
            fail(cat("the #run reads ", run.refused[0], ", which no #import_file declares (--comptime-strict)"));
        if (run.failedat) {
            // The place the generator names is the error's, the directive a line under it.
            Diagnostic d;
            d.message = run.failmsg;
            d.text = cat(run.failfile, ":", run.failline, ": error: ", run.failmsg,
                         "\n  in the #insert #run at ", rq.file, ":", rq.line.line, " (", rq.call, ")");
            throw CompileError { d.text, { d } };
        }
        if (run.mem_exceeded)
            fail(cat("the #run's program exceeded its memory cap of ", run.mem_limit_mb,
                     " MiB (--comptime-mem)"));
        if (run.expired) {
            if (env.steps > 0)
                fail(cat("the #run's program exceeded its deterministic step budget of ", env.steps,
                         " steps (--comptime-steps)"));
            fail(cat("the #run's program was ended at its limit of ", env.limit,
                     " s of CPU time (--comptime-limit)"));
        }
        if (code) {
            if (run.failure.empty()) fail(cat("the #run's program ended with exit code ", code));
            fail(cat("the #run's program aborted: ", run.failure));
        }
        if (pureprog && !run.reads.empty())
            fail(cat("a pure generator opened ", run.reads[0], ": an extern declared pure reads files"));
        text = std::move(run.out);
        string saved = "goose-comptime 2\n";
        std::sort(run.reads.begin(), run.reads.end());
        run.reads.erase(std::unique(run.reads.begin(), run.reads.end()), run.reads.end());
        reads = run.reads;
        for (auto &path : run.reads) Append(saved, ComptimeFileHash(path), " ", path, "\n");
        if (run.usedecls) Append(saved, "@decls ", ComptimeHashHex(cat(run.decls, '\0', run.tables.tab[DT_NOTE])), "\n");
        if (pureprog) Append(saved, "@pure\n");
        if (rq.value) Append(saved, "@value ", rq.type, "\n");
        Append(saved, "@size ", text.size(), "\n---\n", text);
        WriteFileAtomic(entry, saved);   // A cache that cannot be written is only slower.
    }
    // A hit says the same as the run did: the files read are in the entry. Reads of the
    // declared files are fine; the others are an error under --comptime-strict, and else
    // a warning, since a result that depends on files nothing declares is not covered by
    // the declarations.
    for (auto &path : reads) {
        if (inp.declaredpaths.count(path) || in_allowed_dir(path)) continue;
        auto what = cat("the #run reads ", path, ", which no #import_file declares");
        if (env.strict) throw CompileError { cat(what, " (--comptime-strict)") };
        if (!env.cacheonly) env.outer->Warn(LocOf(rq.line), cat(what, "; --comptime-strict makes it an error"));
    }
    if (!rq.value && !rq.internal) {
        // The text as compiled is a file beside the including file (or in --dump-comptime's
        // directory), under the name diagnostics, run-time aborts and a debugger's #line give.
        auto here = DirOf(rq.file);
        auto nested = here.size() > 19 && here.compare(here.size() - 19, 19, "comptime-generated/") == 0;
        auto ddir = !env.dumpdir.empty() ? env.dumpdir : nested ? here.substr(0, here.size() - 1) : cat(here, "comptime-generated");
        auto path = cat(ddir, "/", PathStem(rq.file), ".run", rq.nth, ".goose");
        auto call = rq.call;
        for (auto &c : call) if (c == '\n' || c == '\r') c = ' ';
        auto content = cat("// Written by the compiler: the text of the #insert #run at ", rq.file, ":",
                           rq.line.line, "\n//     #run ", call, "\n// cache key ", key, ", ",
                           CompilerVersion(), ". Rewritten at every compile; edit the generator, not this.\n",
                           text);
        string old;
        if (env.cacheonly || (LoadFile(path, old) && old == content) || WriteFileAtomic(path, content))
            name = path;
        text = std::move(content);
    }
    if (env.stats) {
        (cached ? env.stats->hits : env.stats->runs)++;
        env.stats->pure += pureprog;
        env.stats->ms += chrono::duration<double, milli>(chrono::steady_clock::now() - t0).count();
        if (cached) RecordComptimeTrace(env.stats, env.trace, rq.call, 0.0, "cached");
    }
    return text;
}

// The language server's directives: a result the compiler kept is spliced in, so the
// names it declares are known to the editor; one that was never run, or whose files
// changed, declares nothing. The editor runs no program.
// Batched single-JIT execution for `#run` value expressions (and automatic pure-const baking)
// sharing the same file/import context: 1 parse + 1 typecheck + 1 TinyCC compile instead of K.
inline void RunComptimeBatch(vector<Ast::BatchBakeItem> &items, const ComptimeEnv &env) {
    if (items.empty()) return;
    vector<ComptimeInputs> resolved(items.size());
    vector<string> cache_entries(items.size());
    map<string, vector<size_t>> all_groups;
    for (size_t i = 0; i < items.size(); i++) {
        auto &it = items[i];
        auto dir = DirOf(it.rq.origin);
        auto vpath = cat(dir, PathStem(it.rq.file), "#run", it.rq.nth, ".goose");
        resolved[i] = ResolveComptimeInputs(it.rq, vpath, !it.rq.auto_pure);
        string dirs_key;
        for (auto &ad : resolved[i].alloweddirs) Append(dirs_key, ad, '\x1e');
        auto gkey = cat(dir, "\x1f", it.rq.imports, "\x1f", resolved[i].declared, "\x1f",
                        dirs_key, "\x1f", it.rq.auto_pure ? "1" : "0");
        all_groups[gkey].push_back(i);
    }

    for (auto &[gkey, all_grp] : all_groups) {
        bool is_auto = items[all_grp[0]].rq.auto_pure;
        auto &first = items[all_grp[0]];
        auto dir = DirOf(first.rq.origin);
        auto probe_path = cat(dir, PathStem(first.rq.file), "#probe", first.rq.nth, ".goose");
        auto probe_text = cat(first.rq.imports, "\n", resolved[all_grp[0]].declared, "fn main() {}\n");
        Ast probe;
        probe.target = env.outer->target;
        probe.sink = [](const Diagnostic &) {};
        ParseProgram(probe, probe_path, env.stdlibdirs, DirOf(env.exe),
                     [&](const string &p) -> const string * { return p == probe_path ? &probe_text : nullptr; });
        if (!probe.errors.empty()) {
            if (is_auto) continue;
            for (auto idx : all_grp) {
                string nm;
                items[idx].bytes = RunComptime(items[idx].rq, nm, env);
                items[idx].ok = true;
            }
            continue;
        }
        auto &tgt = env.outer->target;
        auto base_h = ComptimeHash(14695981039346656037ull, cat(CompilerVersion(), RuntimeVersion(),
                                                                AbsolutePath(dir.empty() ? "." : dir), '\0',
                                                                tgt.os, '\0', tgt.arch, '\0',
                                                                tgt.ptr_bits, '\0', tgt.debug ? "1" : "0",
                                                                '\0', tgt.release ? "1" : "0"));
        if (env.steps > 0) base_h = ComptimeHash(base_h, cat("steps:", env.steps));

        vector<size_t> grp;
        for (auto idx : all_grp) {
            auto &it = items[idx];
            auto vtext_i = cat(it.rq.imports, "\n", resolved[idx].declared,
                               "fn main() {\n    __ct_bake(", it.rq.call, ");\n}\n");
            auto h = ComptimeHash(base_h, vtext_i);
            for (size_t si = 1; si < probe.sources.size(); si++)
                h = ComptimeHash(h, *probe.sources[si].second);
            for (auto &[file, hash] : resolved[idx].filehashes) h = ComptimeHash(h, cat(file, hash));
            cache_entries[idx] = cat(GooseHome(), "/comptime/", Hex64(h), ".txt");
            if (string saved; LoadFile(cache_entries[idx], saved)) {
                auto pos = saved.find('\n');
                bool ok = pos != string::npos && saved.compare(0, pos, "goose-comptime 2") == 0;
                bool sized = false, cachedpure = false;
                size_t sz = 0;
                string ty;
                for (++pos; ok;) {
                    auto eol = saved.find('\n', pos);
                    if (eol == string::npos) { ok = false; break; }
                    auto line = saved.substr(pos, eol - pos);
                    pos = eol + 1;
                    if (line == "---") break;
                    if (line.compare(0, 7, "@decls ") == 0) {
                        ComptimeDecl dt;
                        ComptimeDeclTables(*env.outer, dt);
                        ok = line.substr(7) == ComptimeHashHex(cat(dt.text, '\0', dt.tab[DT_NOTE]));
                    } else if (line == "@pure") cachedpure = true;
                    else if (line.compare(0, 7, "@value ") == 0) ty = line.substr(7);
                    else if (line.compare(0, 6, "@size ") == 0) sized = true, sz = strtoull(line.c_str() + 6, nullptr, 10);
                    else ok = line.size() > 17 && ComptimeFileHash(line.substr(17)) == line.substr(0, 16);
                }
                if (ok && sized && !ty.empty() && saved.size() - pos == sz &&
                    (cachedpure || (!env.pureonly && !it.rq.auto_pure))) {
                    it.rq.type = ty;
                    it.bytes = saved.substr(pos);
                    it.ok = true;
                    if (env.stats) {
                        env.stats->hits++;
                        if (cachedpure) env.stats->pure++;
                        RecordComptimeTrace(env.stats, env.trace, it.rq.call, 0.0, "cached");
                    }
                    continue;
                }
            }
            if (!env.cacheonly) grp.push_back(idx);
        }
        if (grp.empty()) continue;
        if (grp.size() == 1 && !is_auto) {
            auto idx = grp[0];
            string nm;
            items[idx].bytes = RunComptime(items[idx].rq, nm, env);
            items[idx].ok = true;
            continue;
        }
        auto t0 = chrono::steady_clock::now();
        auto &g0 = items[grp[0]];
        auto vpath = cat(dir, PathStem(g0.rq.file), "#batch", g0.rq.nth, ".goose");
        string vtext = cat(g0.rq.imports, "\n", resolved[grp[0]].declared, "fn main() {\n");
        for (auto idx : grp) Append(vtext, "    __ct_bake(", items[idx].rq.call, ");\n");
        vtext += "}\n";
        Ast sub;
        sub.cttick = true;
        sub.ctsteps = env.steps;
        sub.ctstackdepth = env.stack_depth;
        sub.target = env.outer->target;
        if (is_auto || grp.size() > 1) sub.sink = [](const Diagnostic &) {};
        else if (!env.cacheonly) sub.sink = env.outer->sink;
        sub.comptime = env.outer->comptime;
        ParseProgram(sub, vpath, env.stdlibdirs, DirOf(env.exe),
                     [&](const string &p) -> const string * { return p == vpath ? &vtext : nullptr; });
        if (sub.errors.empty()) ResolveTypeNames(sub);
        if (sub.errors.empty()) TypeCheckProgram(sub, false, false, true);
        Purity pu(sub);
        bool pureprog = false;
        if (sub.errors.empty()) {
            pu.comptimeok = true;
            pu.Run();
            pureprog = sub.errors.empty();
            for (auto sp : sub.fnspecs) {
                if (!sp->body || sp->sf->qname != "main") continue;
                function<void(Node *)> walk = [&](Node *n) {
                    if (!n) return;
                    if (auto c = Is<Call>(n); c && c->builtin < 0 && c->spec && !pu.IsPure(c->spec))
                        pureprog = false;
                    RunChildren(n, walk);
                };
                walk(sp->body);
            }
        }
        auto retry_each = [&]() {
            if (is_auto) {
                if (grp.size() > 1) {
                    for (auto idx : grp) {
                        vector<Ast::BatchBakeItem> one;
                        one.push_back(items[idx]);
                        RunComptimeBatch(one, env);
                        items[idx] = std::move(one[0]);
                    }
                }
                return;
            }
            for (auto idx : grp) {
                string nm;
                items[idx].bytes = RunComptime(items[idx].rq, nm, env);
                items[idx].ok = true;
            }
        };
        if (!sub.errors.empty() || sub.baketypes.size() != grp.size() ||
            ((env.pureonly || is_auto) && !pureprog)) {
            retry_each();
            continue;
        }
        ComptimeRun run;
        run.batch_mode = true;
        run.outer = env.outer;
        run.limit = env.limit;
        run.mem_limit_mb = ResolveComptimeMemLimitMB(env.mem_mb);
        run.trace = env.trace; run.stats = env.stats;
        run.label = vpath;
        run.declared = resolved[grp[0]].declaredpaths;
        run.allowed_dirs = resolved[grp[0]].alloweddirs;
        run.strict = env.strict;
        auto code = RunComptimeJit(sub, run, vpath, env.exe, dir, env.steps, JIT_READ_TRACK);
        if (code != 0 || run.expired || run.failedat || !run.refused.empty() ||
            run.slots.size() != grp.size() || (pureprog && !run.reads.empty())) {
            retry_each();
            continue;
        }
        std::sort(run.reads.begin(), run.reads.end());
        run.reads.erase(std::unique(run.reads.begin(), run.reads.end()), run.reads.end());
        for (size_t k = 0; k < grp.size(); k++) {
            auto idx = grp[k];
            auto &it = items[idx];
            it.rq.type.clear();
            sub.baketypes[k]->Dump(it.rq.type);
            it.bytes = std::move(run.slots[k]);
            it.ok = true;
            string saved = "goose-comptime 2\n";
            for (auto &path : run.reads) Append(saved, ComptimeFileHash(path), " ", path, "\n");
            if (run.usedecls)
                Append(saved, "@decls ", ComptimeHashHex(cat(run.decls, '\0', run.tables.tab[DT_NOTE])), "\n");
            if (pureprog) Append(saved, "@pure\n");
            Append(saved, "@value ", it.rq.type, "\n@size ", it.bytes.size(), "\n---\n", it.bytes);
            if (!cache_entries[idx].empty()) WriteFileAtomic(cache_entries[idx], saved);
        }
        if (env.stats) {
            env.stats->runs++;
            if (pureprog) env.stats->pure += (int)grp.size();
            env.stats->ms += chrono::duration<double, milli>(chrono::steady_clock::now() - t0).count();
        }
    }
}

// Evaluates all typed/structural/standalone Stage-0 `@expr` & `@!expr` notes in one cached
// TinyCC batch run, populating `ast.eval_notes` and `ast.eval_note_fields` before `#platform entry`.
inline void EvaluateComptimeNotes(Ast &ast, const ComptimeEnv &env) {
    struct Cand {
        string owner;
        string name;
        string expr;
        Line line;
    };
    vector<Cand> cands;
    auto has_top_eq = [](string_view a) -> bool {
        int depth = 0;
        bool in_str = false;
        for (size_t i = 0; i < a.size(); i++) {
            char c = a[i];
            if (in_str) { if (c == '\\' && i + 1 < a.size()) i++; else if (c == '"') in_str = false; continue; }
            if (c == '"') { in_str = true; continue; }
            if (c == '(' || c == '{' || c == '[') depth++;
            else if (c == ')' || c == '}' || c == ']') depth--;
            else if (depth == 0 && c == '=' &&
                     (i == 0 || (a[i - 1] != '=' && a[i - 1] != '!' && a[i - 1] != '<' && a[i - 1] != '>')) &&
                     (i + 1 >= a.size() || a[i + 1] != '=')) return true;
        }
        return false;
    };
    auto is_declared_head = [&](string_view nm, string_view ns, const string &args) -> bool {
        if (nm.empty()) return false;
        if (args.empty()) {
            if (auto g = ast.LookupGlobal(nm, ns); g && g->isconst && !ast.StdlibFile(g->line.fileidx)) return true;
            return false;
        }
        if (has_top_eq(args)) return false;
        for (auto sf : ast.LookupFunctions(nm, ns))
            if (sf->ispure && !ast.StdlibFile(sf->line.fileidx)) return true;
        if (auto st = ast.LookupStruct(nm, ns); st && st->istuple && !ast.StdlibFile(st->line.fileidx)) return true;
        return false;
    };
    auto is_structural_or_computed_arg = [](string_view a) -> bool {
        auto p = a.find_first_not_of(" \t\r\n");
        if (p == string_view::npos) return false;
        auto t = a.substr(p);
        // Reject comma-separated multi-arg legacy notes like `@static_route("a", "b", close = true)`.
        int depth = 0;
        bool in_str = false;
        for (size_t i = 0; i < t.size(); i++) {
            char c = t[i];
            if (in_str) { if (c == '\\' && i + 1 < t.size()) i++; else if (c == '"') in_str = false; continue; }
            if (c == '"') { in_str = true; continue; }
            if (c == '(' || c == '{' || c == '[') depth++;
            else if (c == ')' || c == '}' || c == ']') depth--;
            else if (depth == 0 && (c == ',' || c == '=')) return false;
        }
        if (t.size() >= 2 && t[0] == '.' && t[1] == '{') return true;
        if (t[0] == '#') return true;
        // Arithmetic / qualified const expression (e.g. `@limit(64 * 1024)`).
        for (size_t i = 0; i < t.size(); i++) {
            char c = t[i];
            if (c == '"') break;
            if (c == '+' || c == '*' || c == '/' || (c == ':' && i + 1 < t.size() && t[i + 1] == ':')) return true;
        }
        return false;
    };
    auto collect_one = [&](string_view owner, const Note &n) {
        if (n.standalone) {
            if (!n.expr_src.empty()) cands.push_back({ "", string(n.name), n.expr_src, n.line });
            return;
        }
        if (!n.expr_src.empty()) {
            string expr = n.expr_src;
            // Allow bare qualified pure-fn notes with all-default params (e.g. `@spec::model`,
            // `@spec::invariant`, `@spec::action`, `#gpu::kernel`) without requiring empty `()`.
            if (n.args.empty() && expr.find('{') == string::npos && expr.find('(') == string::npos &&
                expr.find('"') == string::npos && !ast.LookupGlobal(n.name, n.ns)) {
                for (auto sf : ast.LookupFunctions(n.name, n.ns)) {
                    if (!sf->ispure) continue;
                    bool all_def = true;
                    for (auto &p : sf->params) if (!p.defaultval) { all_def = false; break; }
                    if (all_def) { expr += "()"; break; }
                }
            }
            cands.push_back({ string(owner), string(n.name), std::move(expr), n.line });
            return;
        }
        if (!ast.StdlibFile(n.line.fileidx) && is_declared_head(n.name, n.ns, n.args)) {
            string expr = n.args.empty() ? string(n.name) : cat(n.name, "(", n.args, ")");
            cands.push_back({ string(owner), string(n.name), std::move(expr), n.line });
            return;
        }
        if (!n.args.empty() && !ast.StdlibFile(n.line.fileidx) && is_structural_or_computed_arg(n.args)) {
            cands.push_back({ string(owner), string(n.name), n.args, n.line });
        }
    };
    for (auto &n : ast.standalone_notes) collect_one("", n);
    auto collect_fields = [&](string_view owner, const vector<Field> &fs) {
        for (auto &f : fs)
            if (!f.ispad && !f.notes.empty()) {
                auto fn = cat(owner, ".", f.name);
                for (auto &n : f.notes) collect_one(fn, n);
            }
    };
    for (auto d : ast.topdecls) {
        if (auto fd = Is<FnDecl>(d)) {
            for (auto &n : fd->sf->notes) collect_one(fd->sf->qname, n);
        } else if (auto sd = Is<StructDecl>(d)) {
            for (auto &n : sd->st->notes) collect_one(sd->st->qname, n);
            collect_fields(sd->st->qname, sd->st->fields);
        } else if (auto ed = Is<EnumDecl>(d)) {
            for (auto &n : ed->en->notes) collect_one(ed->en->qname, n);
            for (auto &v : ed->en->variants) collect_fields(cat(ed->en->qname, ".", v.name), v.fields);
        } else if (auto ad = Is<AliasDecl>(d)) {
            for (auto &n : ad->al->notes) collect_one(ad->al->qname, n);
        } else if (auto vd = Is<VarDecl>(d)) {
            for (auto nm : vd->names) {
                auto qn = vd->ns.empty() ? string(nm) : cat(vd->ns, "::", nm);
                for (auto &n : vd->notes) collect_one(qn, n);
            }
        }
    }
    if (cands.empty()) {
        ast.eval_notes.clear();
        ast.eval_note_fields.clear();
        ast.eval_notes_sig.clear();
        return;
    }
    string sig;
    for (auto &c : cands) Append(sig, c.owner, '\x1f', c.name, '\x1f', c.expr, '\n');
    if (sig == ast.eval_notes_sig) return;

    // Collect only file-0 pure decls transitively referenced by candidate note expressions (lazy dump + worklist).
    auto mentions = [](string_view hay, string_view ident) -> bool {
        if (ident.empty()) return false;
        auto isid = [](char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
        };
        for (size_t pos = 0; (pos = hay.find(ident, pos)) != string_view::npos; pos += ident.size()) {
            bool left_ok = pos == 0 || !isid(hay[pos - 1]);
            bool right_ok = pos + ident.size() == hay.size() || !isid(hay[pos + ident.size()]);
            if (left_ok && right_ok) return true;
        }
        return false;
    };
    auto dump_decl = [](Node *d) {
        string t;
        if (auto fd = Is<FnDecl>(d)) {
            auto saved = std::move(fd->sf->notes);
            d->Dump(t, 0);
            fd->sf->notes = std::move(saved);
            t += "\n";
        } else if (auto sd = Is<StructDecl>(d)) {
            auto saved = std::move(sd->st->notes);
            d->Dump(t, 0);
            sd->st->notes = std::move(saved);
            t += "\n";
        } else if (auto ed = Is<EnumDecl>(d)) {
            auto saved = std::move(ed->en->notes);
            d->Dump(t, 0);
            ed->en->notes = std::move(saved);
            t += "\n";
        } else if (auto ad = Is<AliasDecl>(d)) {
            auto saved = std::move(ad->al->notes);
            d->Dump(t, 0);
            ad->al->notes = std::move(saved);
            t += "\n";
        } else if (auto vd = Is<VarDecl>(d)) {
            auto saved = std::move(vd->notes);
            d->Dump(t, 0);
            vd->notes = std::move(saved);
            t += ";\n";
        }
        return t;
    };
    struct RootDecl { Node *node; vector<string_view> names; string text; bool keep = false; };
    vector<RootDecl> rdecls;
    for (auto d : ast.topdecls) {
        if (d->line.fileidx != 0) continue;
        if (auto fd = Is<FnDecl>(d)) {
            if (!fd->sf->ispure || !fd->sf->dylib.empty() || fd->sf->qname == "main") continue;
            rdecls.push_back({ d, { fd->sf->name }, {}, false });
        } else if (auto sd = Is<StructDecl>(d)) {
            rdecls.push_back({ d, { sd->st->name }, {}, false });
        } else if (auto ed = Is<EnumDecl>(d)) {
            rdecls.push_back({ d, { ed->en->name }, {}, false });
        } else if (auto ad = Is<AliasDecl>(d)) {
            rdecls.push_back({ d, { ad->al->name }, {}, false });
        } else if (auto vd = Is<VarDecl>(d); vd && vd->isconst && !vd->isvar && !vd->names.empty()) {
            rdecls.push_back({ d, vd->names, {}, false });
        }
    }
    vector<string> chunks;
    string init_chunk;
    for (auto &c : cands) { init_chunk += c.expr; init_chunk += '\n'; }
    chunks.push_back(std::move(init_chunk));
    for (size_t ci = 0; ci < chunks.size(); ci++) {
        for (auto &rd : rdecls) {
            if (rd.keep) continue;
            bool hit = false;
            for (auto nm : rd.names) if (mentions(chunks[ci], nm)) { hit = true; break; }
            if (hit) {
                rd.keep = true;
                rd.text = dump_decl(rd.node);
                chunks.push_back(rd.text);
            }
        }
    }

    string prog = "import std, comptime;\n";
    if (ast.platform.active) prog += ast.platform.imports_src;
    // Keep only root imports referenced by candidate note expressions (directly or via a
    // root namespace alias) so Stage-0 note evaluation never pulls in unrelated runtime
    // or native-C packages (which `#run` cannot load and which aren't parsed yet at Stage 0).
    set<string> kept_mods = { "std", "comptime" };
    {
        auto any_mentions = [&](string_view nm) {
            if (nm.empty()) return false;
            for (auto &ch : chunks) if (mentions(ch, nm)) return true;
            return false;
        };
        auto parse_mod_leaf = [](string_view line) -> string_view {
            auto semi = line.find(';');
            auto body = semi == string_view::npos ? line : line.substr(0, semi);
            if (body.rfind("import ", 0) != 0) return {};
            auto spec = body.substr(7);
            if (auto fr = spec.find(" from "); fr != string_view::npos) spec = spec.substr(0, fr);
            while (!spec.empty() && (spec.front() == ' ' || spec.front() == '\t')) spec.remove_prefix(1);
            while (!spec.empty() && (spec.back() == ' ' || spec.back() == '\t')) spec.remove_suffix(1);
            if (auto dot = spec.rfind('.'); dot != string_view::npos) spec = spec.substr(dot + 1);
            return spec;
        };
        // Collect namespaces already pulled in by platform imports (e.g. web_routes).
        if (ast.platform.active) {
            size_t p = 0;
            while (p < ast.platform.imports_src.size()) {
                auto nl = ast.platform.imports_src.find('\n', p);
                if (nl == string::npos) nl = ast.platform.imports_src.size();
                auto leaf = parse_mod_leaf(string_view(ast.platform.imports_src.data() + p, nl - p));
                if (!leaf.empty()) kept_mods.insert(string(leaf));
                p = nl < ast.platform.imports_src.size() ? nl + 1 : nl;
            }
        }
        size_t pos = 0;
        while (pos < ast.root_imports_src.size()) {
            auto nl = ast.root_imports_src.find('\n', pos);
            if (nl == string::npos) nl = ast.root_imports_src.size();
            string_view line(ast.root_imports_src.data() + pos, nl - pos);
            pos = nl < ast.root_imports_src.size() ? nl + 1 : nl;
            auto mod_id = parse_mod_leaf(line);
            if (mod_id.empty()) continue;
            bool needed = any_mentions(mod_id);
            if (!needed) {
                for (auto &al : ast.nsaliases)
                    if (al.fileidx == 0 && al.target == mod_id && any_mentions(al.name)) { needed = true; break; }
            }
            if (needed) {
                Append(prog, line, "\n");
                kept_mods.insert(string(mod_id));
            }
        }
    }
    for (auto &al : ast.nsaliases)
        if (al.fileidx == 0 && kept_mods.count(string(al.target)))
            Append(prog, "namespace ", al.name, " = ", al.target, ";\n");
    for (auto &rd : rdecls)
        if (rd.keep) prog += rd.text;

    prog +=
        "fn __ct_note_esc(s: const u8[:], out: u8[>..]&) {\n"
        "    for c in s {\n"
        "        if c == '\\\\' { out.append(\"\\\\\\\\\"); }\n"
        "        else if c == '\\n' { out.append(\"\\\\n\"); }\n"
        "        else if c == '\\r' { out.append(\"\\\\r\"); }\n"
        "        else if c == '\\t' { out.append(\"\\\\t\"); }\n"
        "        else { out.push(c); }\n"
        "    }\n"
        "}\n"
        "fn __ct_note_emit_val<V>(tag: const u8[:], idx: i64, col: const u8[:], v: V) {\n"
        "    var b: u8[>..] = [];\n"
        "    const if same<V, const u8[:]> || same<V, u8[:]> {\n"
        "        format(b, tag, \"\\t\", idx, \"\\t\", col, \"\\t4\\t0\\t\");\n"
        "        __ct_note_esc(v, b); b.push('\\n');\n"
        "    } else const if same<V, u8[]> || same<V, u8[>..]> {\n"
        "        format(b, tag, \"\\t\", idx, \"\\t\", col, \"\\t4\\t0\\t\");\n"
        "        __ct_note_esc(v[..], b); b.push('\\n');\n"
        "    } else const if is_bool<V> {\n"
        "        format(b, tag, \"\\t\", idx, \"\\t\", col, \"\\t3\\t\", if v { 1 } else { 0 }, \"\\t\\n\");\n"
        "    } else const if is_int<V> {\n"
        "        format(b, tag, \"\\t\", idx, \"\\t\", col, \"\\t1\\t\", v as! i64, \"\\t\\n\");\n"
        "    } else const if is_float<V> {\n"
        "        format(b, tag, \"\\t\", idx, \"\\t\", col, \"\\t2\\t0\\t\", v, \"\\n\");\n"
        "    } else {\n"
        "        format(b, tag, \"\\t\", idx, \"\\t\", col, \"\\t5\\t0\\t\");\n"
        "        var tmp: u8[>..] = []; format(tmp, v); __ct_note_esc(tmp[..], b); b.push('\\n');\n"
        "    }\n"
        "    emit(b);\n"
        "}\n"
        "fn __ct_note_emit<T>(idx: i64, v: T) {\n"
        "    const if is_struct<T> {\n"
        "        var b: u8[>..] = [];\n"
        "        format(b, \"N\\t\", idx, \"\\t\", typename<T>, \"\\t0\\t0\\t\\n\");\n"
        "        emit(b);\n"
        "        const for <FN, FA, FTy> in fields<T> {\n"
        "            __ct_note_emit_val(\"F\", idx, FN, v.FA);\n"
        "        }\n"
        "    } else {\n"
        "        __ct_note_emit_val(\"N\", idx, typename<T>, v);\n"
        "    }\n"
        "}\n"
        "fn __ct_eval_notes() {\n";
    for (size_t i = 0; i < cands.size(); i++)
        Append(prog, "    __ct_note_emit(", i, ", ", cands[i].expr, ");\n");
    prog += "}\n";

    Ast::ComptimeRequest rq;
    rq.file = ast.sources.empty() ? string("<notes>") : ast.sources[0].first;
    rq.origin = rq.file;
    rq.line = cands[0].line;
    rq.imports = std::move(prog);
    rq.call = "__ct_eval_notes()";
    rq.nth = 9000;
    rq.internal = true;
    string emname;
    string out;
    try {
        out = RunComptime(rq, emname, env);
    } catch (CompileError &e) {
        Diagnostic d;
        d.where = LocOf(cands[0].line);
        d.message = e.msg;
        d.text = e.msg;
        ast.Report(d);
        return;
    }
    if (out.empty()) return;
    ast.eval_notes_sig = std::move(sig);

    auto unesc = [](string_view s) {
        string r;
        r.reserve(s.size());
        for (size_t i = 0; i < s.size(); i++) {
            if (s[i] == '\\' && i + 1 < s.size()) {
                char c = s[++i];
                if (c == 'n') r += '\n';
                else if (c == 'r') r += '\r';
                else if (c == 't') r += '\t';
                else r += c;
            } else {
                r += s[i];
            }
        }
        return r;
    };
    auto split_tabs = [](string_view line) {
        vector<string_view> cols;
        size_t p = 0;
        while (true) {
            auto t = line.find('\t', p);
            if (t == string_view::npos) { cols.push_back(line.substr(p)); break; }
            cols.push_back(line.substr(p, t - p));
            p = t + 1;
        }
        return cols;
    };

    ast.eval_notes.clear();
    ast.eval_note_fields.clear();
    ast.eval_notes.resize(cands.size());
    for (size_t i = 0; i < cands.size(); i++) {
        ast.eval_notes[i].owner = cands[i].owner;
        ast.eval_notes[i].name = cands[i].name;
        ast.eval_notes[i].line = cands[i].line;
    }
    for (size_t pos = 0; pos < out.size(); ) {
        auto nl = out.find('\n', pos);
        if (nl == string::npos) nl = out.size();
        auto line = string_view(out).substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        pos = nl + 1;
        if (line.empty()) continue;
        auto cols = split_tabs(line);
        if (cols.size() >= 6 && cols[0] == "N") {
            size_t idx = (size_t)strtoull(string(cols[1]).c_str(), nullptr, 10);
            if (idx >= ast.eval_notes.size()) continue;
            auto &nv = ast.eval_notes[idx];
            nv.type_name = string(cols[2]);
            nv.kind = strtoll(string(cols[3]).c_str(), nullptr, 10);
            nv.ival = strtoll(string(cols[4]).c_str(), nullptr, 10);
            nv.sval = unesc(cols[5]);
            nv.field_off = (int64_t)ast.eval_note_fields.size();
            nv.field_len = 0;
        } else if (cols.size() >= 6 && cols[0] == "F") {
            size_t idx = (size_t)strtoull(string(cols[1]).c_str(), nullptr, 10);
            if (idx >= ast.eval_notes.size()) continue;
            EvalNoteField nf;
            nf.note_idx = (int64_t)idx;
            nf.name = string(cols[2]);
            nf.kind = strtoll(string(cols[3]).c_str(), nullptr, 10);
            nf.ival = strtoll(string(cols[4]).c_str(), nullptr, 10);
            nf.sval = unesc(cols[5]);
            ast.eval_note_fields.push_back(std::move(nf));
            ast.eval_notes[idx].field_len++;
        }
    }
}

void InstallEditorComptime(Ast &ast, const vector<string> &stdlibdirs, const string &exe) {
    auto env = make_shared<ComptimeEnv>();
    env->stdlibdirs = stdlibdirs;
    env->exe = exe;
    env->limit = 2.0;
    env->cacheonly = true;
    env->outer = &ast;
    ast.comptime = [env](Ast::ComptimeRequest &rq, string &name) { return RunComptime(rq, name, *env); };
    ast.comptime_batch = [env](vector<Ast::BatchBakeItem> &items) { RunComptimeBatch(items, *env); };
    ast.eval_notes_fn = [env](Ast &a) { EvaluateComptimeNotes(a, *env); };
}

// Serializes a compile-time constant argument expression for `#const_check` execution.
inline bool SerializeConstArg(Node *n, string &out) {
    if (!n) return false;
    if (auto s = Is<StrLit>(n)) { EscapeString(out, s->val, '"'); return true; }
    if (auto i = Is<IntLit>(n)) {
        if (i->uns) Append(out, (uint64_t)i->val, "u64");
        else Append(out, i->val);
        return true;
    }
    if (auto f = Is<FltLit>(n)) { out += f->text; return true; }
    if (auto b = Is<BoolLit>(n)) { out += b->val ? "true" : "false"; return true; }
    if (auto u = Is<Unary>(n); u && u->op == T_MINUS) {
        if (auto i = Is<IntLit>(u->child)) { Append(out, "-", i->val); return true; }
        if (auto f = Is<FltLit>(u->child)) { Append(out, "-", f->text); return true; }
    }
    if (auto a = Is<ArrayLit>(n); a && !a->fillval) {
        out += "[";
        for (size_t k = 0; k < a->elems.size(); k++) {
            if (k) out += ", ";
            if (!SerializeConstArg(a->elems[k], out)) return false;
        }
        out += "]";
        return true;
    }
    return false;
}

inline string DumpPureDeclsForJit(const Ast &ast) {
    string vtext = "extern fn __gs_cc_fail(msg: const u8[:], file: const u8[:], line: i64) = \"gs_ct_fail\";\n";
    for (auto d : ast.topdecls) {
        if (auto fd = Is<FnDecl>(d)) {
            if (!fd->sf->ispure || !fd->sf->dylib.empty() || fd->sf->qname == "main") continue;
            auto saved = std::move(fd->sf->notes);
            d->Dump(vtext, 0);
            fd->sf->notes = std::move(saved);
            vtext += "\n";
        } else if (Is<StructDecl>(d) || Is<EnumDecl>(d) || Is<AliasDecl>(d)) {
            d->Dump(vtext, 0);
            vtext += "\n";
        } else if (auto vd = Is<VarDecl>(d); vd && !vd->isvar) {
            d->Dump(vtext, 0);
            vtext += ";\n";
        }
    }
    return vtext;
}

// Runs all `#const_check pure fn` call sites (and `<ns>::check_segments` for
// `<ns>::from_interpolation`) in one batched, content-cached TinyCC JIT pass.
inline void RunConstChecks(Ast &ast, const ComptimeEnv &env) {
    const auto &stdlibdirs = env.stdlibdirs;
    const auto &exe = env.exe;
    double limit = env.limit;
    int64_t steps = env.steps;
    bool cacheonly = env.cacheonly;
    auto report = [&](Line l, const string &msg) {
        Diagnostic d;
        d.message = msg;
        if (l.fileidx >= 0 && l.fileidx < (int)ast.sources.size()) {
            d.where = { l.fileidx, l.line, l.col, l.line, l.col };
            d.text = RenderDiagnostic(d, ast.sources[l.fileidx].first, *ast.sources[l.fileidx].second);
        }
        ast.Report(d);
    };
    bool anyfn = false;
    for (auto sf : ast.functions) {
        if (!HasNote(sf->notes, "const_check")) continue;
        anyfn = true;
        if (!sf->ispure)
            report(sf->line, "#const_check requires a pure fn");
    }
    if (!anyfn || !ast.errors.empty()) return;

    enum RetKind { CC_OTHER, CC_BOOL, CC_STR };
    auto retkind = [](const vector<TypeExpr *> &rets) -> RetKind {
        if (rets.size() != 1) return CC_OTHER;
        auto t = rets[0];
        if (t->kind == TY_BOOL) return CC_BOOL;
        if ((t->kind == TY_SLICE && IsU8(t->sub)) ||
            (t->kind == TY_ARRAY && IsU8(t->arr->sub))) return CC_STR;
        return CC_OTHER;
    };

    struct CheckSite {
        Line line;
        string fnname;
        string callexpr;
        RetKind rkind;
    };
    vector<CheckSite> sites;
    auto isstrlitarr = [](Node *n) -> bool {
        auto a = Is<ArrayLit>(n);
        if (!a || a->fillval) return false;
        for (auto e : a->elems) if (!Is<StrLit>(e)) return false;
        return true;
    };
    function<void(Node *)> walk = [&](Node *n) {
        if (!n) return;
        if (auto c = Is<Call>(n); c && c->spec && c->spec->sf) {
            auto sf = c->spec->sf;
            if (HasNote(sf->notes, "const_check")) {
                string args;
                bool ok = true;
                auto nargs = c->ndefaults > 0 ? (size_t)c->firstdefault : c->args.size();
                for (size_t i = 0; i < nargs; i++) {
                    if (i) args += ", ";
                    if (!SerializeConstArg(c->args[i], args)) { ok = false; break; }
                }
                if (ok) {
                    auto rk = retkind(c->rettypes);
                    sites.push_back({ c->line, string(sf->qname), cat(sf->qname, "(", args, ")"), rk });
                }
            } else if (!c->args.empty()) {
                string_view check_name;
                if (sf->name == "from_quote" && Is<StrLit>(c->args[0])) check_name = "check_quote";
                else if (sf->name == "from_interpolation" && isstrlitarr(c->args[0])) check_name = "check_segments";
                if (!check_name.empty()) {
                    for (auto csf : ast.functions) {
                        if (csf->ns == sf->ns && csf->name == check_name &&
                            HasNote(csf->notes, "const_check") && csf->ispure && csf->params.size() == 1) {
                            string arg;
                            if (SerializeConstArg(c->args[0], arg))
                                sites.push_back({ c->line, string(csf->qname), cat(csf->qname, "(", arg, ")"), retkind(csf->rets) });
                            break;
                        }
                    }
                }
            }
        }
        RunChildren(n, walk);
    };
    for (auto g : ast.globals) walk(g);
    for (auto sp : ast.fnspecs) {
        if (!sp->body || !sp->sf || HasNote(sp->sf->notes, "const_check")) continue;
        walk(sp->body);
    }
    if (sites.empty()) return;

    string vtext = DumpPureDeclsForJit(ast);
    vtext += "fn main() {\n";
    for (size_t i = 0; i < sites.size(); i++) {
        auto &s = sites[i];
        string fesc;
        auto fname = (s.line.fileidx >= 0 && s.line.fileidx < (int)ast.sources.size())
                         ? ast.sources[s.line.fileidx].first : string("<input>");
        EscapeString(fesc, fname, '"');
        if (s.rkind == CC_STR) {
            Append(vtext, "    let __cc", i, " = ", s.callexpr, ";\n",
                   "    if __cc", i, ".len > 0 { ::__gs_cc_fail(__cc", i, ", ", fesc, ", ", s.line.line, "); }\n");
        } else if (s.rkind == CC_BOOL) {
            Append(vtext, "    if !(", s.callexpr, ") { ::__gs_cc_fail(\"#const_check failed: ",
                   s.fnname, "\", ", fesc, ", ", s.line.line, "); }\n");
        } else {
            Append(vtext, "    let _ = ", s.callexpr, ";\n");
        }
    }
    vtext += "}\n";

    auto key = ComptimeHashHex(cat("constcheck1\n", CompilerVersion(), RuntimeVersion(), steps, '\0',
                                   ast.target.os, '\0', ast.target.arch, '\0', ast.target.ptr_bits, '\0',
                                   ast.target.debug ? "1" : "0", '\0', ast.target.release ? "1" : "0", "\n", vtext));
    auto entry = cat(GooseHome(), "/constcheck/", key, ".ok");
    auto diag_entry = cat(GooseHome(), "/constcheck/", key, ".diag");
    if (FileExists(entry)) {
        RecordComptimeTrace(env.stats, env.trace, cat("#const_check (", sites.size(), ")"), 0.0, "cached");
        return;
    }
    if (cacheonly) {
        string cached;
        if (LoadFile(diag_entry, cached) && !cached.empty()) {
            auto t1 = cached.find('\t');
            auto t2 = t1 == string::npos ? string::npos : cached.find('\t', t1 + 1);
            if (t1 != string::npos && t2 != string::npos) {
                auto f = cached.substr(0, t1);
                int ln = (int)strtol(cached.substr(t1 + 1, t2 - t1 - 1).c_str(), nullptr, 10);
                auto msg = cached.substr(t2 + 1);
                while (!msg.empty() && (msg.back() == '\n' || msg.back() == '\r')) msg.pop_back();
                int fidx = -1;
                for (size_t i = 0; i < ast.sources.size(); i++)
                    if (ast.sources[i].first == f) { fidx = (int)i; break; }
                Diagnostic d;
                d.message = msg;
                if (fidx >= 0) {
                    d.where = { fidx, ln, 1, ln, 1 };
                    d.text = RenderDiagnostic(d, ast.sources[fidx].first, *ast.sources[fidx].second);
                } else {
                    d.text = cat(f, ":", ln, ": error: ", msg);
                }
                ast.Report(d);
            }
        }
        return;
    }

    Ast sub;
    sub.cttick = true;
    sub.ctsteps = steps;
    sub.ctstackdepth = env.stack_depth;
    sub.target = ast.target;
    sub.sink = ast.sink;
    sub.shaders = ast.shaders;
    sub.baketypes = ast.baketypes;
    sub.nbakes = ast.nbakes;
    string vpath = "<const_check>";
    ParseProgram(sub, vpath, stdlibdirs, DirOf(exe),
                 [&](const string &p) -> const string * { return p == vpath ? &vtext : nullptr; });
    if (sub.errors.empty()) ResolveTypeNames(sub);
    if (sub.errors.empty()) TypeCheckProgram(sub, false, false, true);
    if (!sub.errors.empty()) {
        report(sites[0].line, "#const_check program failed to compile");
        return;
    }
    ComptimeRun run;
    run.outer = &ast;
    run.limit = limit;
    run.mem_limit_mb = ResolveComptimeMemLimitMB(env.mem_mb);
    run.trace = env.trace; run.stats = env.stats;
    run.label = "#const_check";
    int code = RunComptimeJit(sub, run, vpath, exe, "", steps, JIT_READ_NONE);
    if (run.failedat) {
        Diagnostic d;
        d.message = run.failmsg;
        d.text = cat(run.failfile, ":", run.failline, ": error: ", run.failmsg);
        ast.Report(d);
        WriteFileAtomic(diag_entry, cat(run.failfile, "\t", run.failline, "\t", run.failmsg, "\n"));
    } else if (run.mem_exceeded) {
        report(sites[0].line, cat("#const_check exceeded memory cap of ", run.mem_limit_mb, " MiB (--comptime-mem)"));
    } else if (run.expired) {
        report(sites[0].line, steps > 0
            ? cat("#const_check exceeded deterministic step budget of ", steps, " steps (--comptime-steps)")
            : cat("#const_check exceeded CPU time limit of ", limit, " s (--comptime-limit)"));
    } else if (code != 0) {
        report(sites[0].line, run.failure.empty()
            ? cat("#const_check aborted with exit code ", code)
            : cat("#const_check failed: ", run.failure));
    } else {
        WriteFileAtomic(entry, "ok\n");
    }
}

// Runs all top-level `expect <expr>;` and `@expect pure fn` checks in one batched,
// content-cached TinyCC JIT pass.
inline int RunExpects(Ast &ast, const ComptimeEnv &env) {
    const auto &stdlibdirs = env.stdlibdirs;
    const auto &exe = env.exe;
    double limit = env.limit;
    int64_t steps = env.steps;
    vector<SFunction *> expects;
    for (auto sf : ast.functions) {
        if (!HasNote(sf->notes, "expect")) continue;
        if (!sf->ispure || !sf->params.empty()) {
            Diagnostic d;
            d.where = { sf->line.fileidx, sf->line.line, sf->line.col, sf->line.line, sf->line.col };
            d.message = "@expect requires a 0-argument pure fn";
            if (sf->line.fileidx >= 0 && sf->line.fileidx < (int)ast.sources.size())
                d.text = RenderDiagnostic(d, ast.sources[sf->line.fileidx].first, *ast.sources[sf->line.fileidx].second);
            ast.Report(d);
            continue;
        }
        expects.push_back(sf);
    }
    if (expects.empty() || !ast.errors.empty()) return 0;

    string vtext = DumpPureDeclsForJit(ast);
    vtext += "fn main() {\n";
    for (auto sf : expects) {
        string fesc;
        auto fname = (sf->line.fileidx >= 0 && sf->line.fileidx < (int)ast.sources.size())
                         ? ast.sources[sf->line.fileidx].first : string("<input>");
        EscapeString(fesc, fname, '"');
        if (sf->rets.size() == 1 && sf->rets[0]->kind == TY_BOOL)
            Append(vtext, "    if !(", sf->qname, "()) { ::__gs_cc_fail(\"expect failed\", ", fesc, ", ", sf->line.line, "); }\n");
        else
            Append(vtext, "    ", sf->qname, "();\n");
    }
    vtext += "}\n";

    auto key = ComptimeHashHex(cat("expects1\n", CompilerVersion(), RuntimeVersion(), steps, '\0',
                                   ast.target.os, '\0', ast.target.arch, '\0', ast.target.ptr_bits, '\0',
                                   ast.target.debug ? "1" : "0", '\0', ast.target.release ? "1" : "0", "\n", vtext));
    auto entry = cat(GooseHome(), "/expects/", key, ".ok");
    if (FileExists(entry)) {
        RecordComptimeTrace(env.stats, env.trace, cat("@expect (", expects.size(), ")"), 0.0, "cached");
        return (int)expects.size();
    }

    Ast sub;
    sub.cttick = true;
    sub.ctsteps = steps;
    sub.ctstackdepth = env.stack_depth;
    sub.target = ast.target;
    sub.sink = ast.sink;
    sub.shaders = ast.shaders;
    sub.baketypes = ast.baketypes;
    sub.nbakes = ast.nbakes;
    string vpath = "<expects>";
    ParseProgram(sub, vpath, stdlibdirs, DirOf(exe),
                 [&](const string &p) -> const string * { return p == vpath ? &vtext : nullptr; });
    if (sub.errors.empty()) ResolveTypeNames(sub);
    if (sub.errors.empty()) TypeCheckProgram(sub, false, false, true);
    if (!sub.errors.empty()) {
        Diagnostic d;
        d.message = d.text = "error: expect test harness failed to compile";
        ast.Report(d);
        return 0;
    }
    ComptimeRun run;
    run.outer = &ast;
    run.limit = limit;
    run.mem_limit_mb = ResolveComptimeMemLimitMB(env.mem_mb);
    run.trace = env.trace; run.stats = env.stats;
    run.label = "@expect";
    int code = RunComptimeJit(sub, run, vpath, exe, "", steps, JIT_READ_NONE);
    if (run.failedat) {
        Diagnostic d;
        d.message = run.failmsg;
        d.text = cat(run.failfile, ":", run.failline, ": error: ", run.failmsg);
        ast.Report(d);
    } else if (run.mem_exceeded) {
        Diagnostic d;
        d.message = d.text = cat("error: expect exceeded memory cap of ", run.mem_limit_mb, " MiB (--comptime-mem)");
        ast.Report(d);
    } else if (run.expired || code != 0) {
        Diagnostic d;
        d.message = d.text = run.expired
            ? string("error: expect exceeded comptime limit")
            : run.failure.empty()
                ? cat("error: expect aborted with exit code ", code)
                : cat("error: expect failed: ", run.failure);
        ast.Report(d);
    } else {
        WriteFileAtomic(entry, "ok\n");
    }
    return (int)expects.size();
}

inline string UnescapeDirectiveField(string_view s) {
    string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '\\' && i + 1 < s.size()) {
            char c = s[++i];
            if (c == 'n') out.push_back('\n');
            else if (c == 't') out.push_back('\t');
            else if (c == 'r') out.push_back('\r');
            else out.push_back(c);
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

// Stage 2 `#check #run` & Stage 3 bounded pre-Optimizer instrumentation: runs post-TypeCheck &
// post-Purity with read-only Stage 1 flat SoA reflection tables (`DT_CALL_EDGE`, `DT_EFFECT`,
// `DT_FN_LOC`, `DT_BODY_NODE`). Emitted lines:
//   ERROR\t<file>\t<line>\t<msg>
//   WARN\t<file>\t<line>\t<msg>
//   NOTE\t<file>\t<line>\t<msg>
//   REQUIRES\t<fn_qname>\t<expr>
//   ENSURES\t<fn_qname>\t<expr>
//   INSERT_BEFORE\t<fn_qname>\t<escaped_stmt>
//   WRAP_FN\t<fn_qname>\t<escaped_before>\t<escaped_after>
//   REGISTER_MUTANT\t<fn_qname>\t<id>\t<escaped_guard>\t<escaped_stmt>
// Returns true if any contract or instrumentation AST edit was applied (max 1 bounded re-check).
inline bool RunCheckDirectives(Ast &ast, const Purity &purity, const ComptimeEnv &env) {
    bool need_recheck = false;
    auto find_file_idx = [&](const string &f) -> int {
        for (size_t i = 0; i < ast.sources.size(); i++)
            if (ast.sources[i].first == f) return (int)i;
        return -1;
    };
    ComptimeDecl snap_tables;
    if (!ast.check_requests.empty()) ComptimeDeclTables(ast, snap_tables, &purity);
    uint64_t tables_hash = ComptimeHash(14695981039346656037ull, snap_tables.text);
    for (size_t ti = 0; ti < DT_COUNT; ti++) tables_hash = ComptimeHash(tables_hash, snap_tables.tab[ti]);
    for (auto &rq : ast.check_requests) {
        auto dir = DirOf(rq.origin);
        auto vpath = cat(dir, PathStem(rq.file), "#check", rq.nth, ".goose");
        auto inp = ResolveComptimeInputs(rq, vpath, false);
        uint64_t files_hash = tables_hash;
        for (auto &[_, fh] : inp.filehashes) files_hash = ComptimeHash(files_hash, fh);
        auto vtext = cat(rq.imports, "\n", inp.declared, "fn main() {\n    ", rq.call, ";\n}\n");
        bool want_native = env.native_opt;
        double req_limit = env.limit;
        int64_t req_mem_mb = env.mem_mb;
        bool bad_note = false;
        ParseCheckBudgetNotes(rq.notes, want_native, req_limit, req_mem_mb, [&](Line nl, const string &msg) {
            bad_note = true;
            Diagnostic d;
            d.where = LocOf(nl);
            d.message = d.text = cat("error: ", msg);
            ast.Report(d);
        });
        if (bad_note) continue;
        Ast sub;
        sub.cttick = true;
        sub.ctsteps = env.steps;
        sub.ctstackdepth = env.stack_depth;
        sub.target = env.outer->target;
        sub.sink = ast.sink;
        ParseProgram(sub, vpath, env.stdlibdirs, DirOf(env.exe),
                     [&](const string &p) -> const string * { return p == vpath ? &vtext : nullptr; });
        string target_sig = cat(sub.target.os, '\0', sub.target.arch, '\0',
                                sub.target.ptr_bits, '\0', sub.target.debug ? "1" : "0",
                                '\0', sub.target.release ? "1" : "0");
        // Binary hash depends ONLY on the checker code & compiler/target — NOT `tables_hash`,
        // so editing the checked program reuses the cached `--release` native checker binary!
        uint64_t bin_h = ComptimeHash(14695981039346656037ull,
                                      cat("checkbin1\n", CompilerVersion(), RuntimeVersion(),
                                          target_sig, "\n", vtext));
        for (auto &[sp, textp] : sub.sources) {
            bin_h = ComptimeHash(bin_h, sp);
            bin_h = ComptimeHash(bin_h, *textp);
        }
        uint64_t ch = ComptimeHash(files_hash,
                                   cat(want_native ? "check2-native\n" : "check2\n",
                                       CompilerVersion(), RuntimeVersion(),
                                       target_sig, '\0', env.steps, '\0', env.stack_depth, "\n", vtext));
        for (auto &[sp, textp] : sub.sources) {
            ch = ComptimeHash(ch, sp);
            ch = ComptimeHash(ch, *textp);
        }
        auto ch_hex = Hex64(ch);
        auto bin_hex = Hex64(bin_h);
        auto home_abs = AbsolutePath(GooseHome());
        auto centry = cat(home_abs, "/checkcache/", ch_hex, ".out");
        string check_out;
        bool have_cached = LoadFile(centry, check_out);
        if (have_cached) RecordComptimeTrace(env.stats, env.trace, rq.call, 0.0, "cached");
        if (env.cacheonly && !have_cached) continue;
        if (!have_cached && want_native) {
            if (env.strict || env.pureonly) {
                Diagnostic d;
                d.where = LocOf(rq.line);
                d.message = d.text = "error: #comptime(native) cannot be combined with --comptime-strict or --comptime-pure";
                ast.Report(d);
                continue;
            }
            // Tier Native (`#comptime(native)` / `--comptime-opt`): compile once with `--release`
            // into `$GOOSE_HOME/checkbin/<bin_hash>` (full `par for`, `cuda_rt`, `io_ring`, `sqlite`),
            // stream live stderr progress, enforce time/RAM caps, and cache verdict output.
            auto checkbin_dir = cat(home_abs, "/checkbin");
            auto ckpt_dir = cat(home_abs, "/checkckpt/", ch_hex);
            std::error_code ec;
            filesystem::create_directories(checkbin_dir, ec);
            filesystem::create_directories(ckpt_dir, ec);
            auto uniq = RandomHex16();
            #ifdef _WIN32
                auto bin_path = cat(checkbin_dir, "/", bin_hex, ".exe");
                auto bin_tmp = cat(checkbin_dir, "/", bin_hex, ".", uniq, ".tmp.exe");
            #else
                auto bin_path = cat(checkbin_dir, "/", bin_hex);
                auto bin_tmp = cat(checkbin_dir, "/", bin_hex, ".", uniq, ".tmp");
            #endif
            auto tbl_path = cat(checkbin_dir, "/", ch_hex, ".", uniq, ".tables");
            auto out_path = cat(checkbin_dir, "/", ch_hex, ".", uniq, ".out.tmp");
            auto fail_path = cat(checkbin_dir, "/", ch_hex, ".", uniq, ".fail.tmp");
            struct TempFilesGuard {
                vector<string> paths;
                ~TempFilesGuard() {
                    std::error_code e;
                    for (auto &p : paths) if (!p.empty()) filesystem::remove(p, e);
                }
            } tmp_guard;
            tmp_guard.paths = { tbl_path, out_path, fail_path };
            if (!FileExists(bin_path)) {
                FileLock lock(cat(checkbin_dir, "/", bin_hex, ".lock"), "building native #check");
                if (!FileExists(bin_path)) {
                    auto vsrc_dir = dir.empty() ? checkbin_dir : AbsolutePath(dir);
                    auto vsrc = cat(vsrc_dir, "/.goose_ct_", bin_hex, "_", uniq, ".goose");
                    tmp_guard.paths.push_back(vsrc);
                    tmp_guard.paths.push_back(bin_tmp);
                    if (!WriteFileAtomic(vsrc, vtext)) {
                        // Fall back to checkbin_dir if source directory is read-only.
                        vsrc = cat(checkbin_dir, "/.goose_ct_", bin_hex, "_", uniq, ".goose");
                        tmp_guard.paths.push_back(vsrc);
                        if (!WriteFileAtomic(vsrc, vtext)) {
                            Diagnostic d;
                            d.where = LocOf(rq.line);
                            d.message = d.text = cat("error: #comptime(native) cannot write temporary source: ", vsrc);
                            ast.Report(d);
                            continue;
                        }
                    }
                    if (env.trace) {
                        fprintf(stderr, "[comptime] build native #check: %s\n", rq.call.c_str());
                        fflush(stderr);
                    }
                    vector<string> bargv = { env.exe, "build", "--release", vsrc, "-o", bin_tmp };
                    for (auto &sd : env.stdlibdirs) {
                        bargv.push_back("--stdlib");
                        bargv.push_back(sd);
                    }
                    auto bres = RunProcess(bargv, "", false);
                    if (!bres.started || bres.code != 0) {
                        Diagnostic d;
                        d.where = LocOf(rq.line);
                        d.message = d.text = cat("error: #comptime(native) #check #run failed to build: ",
                                                 rq.call, "\n", bres.output);
                        ast.Report(d);
                        continue;
                    }
                    ec = RenamePath(bin_tmp, bin_path);
                    if (ec) {
                        Diagnostic d;
                        d.where = LocOf(rq.line);
                        d.message = d.text = cat("error: #comptime(native) failed to install binary: ", bin_path);
                        ast.Report(d);
                        continue;
                    }
                }
            }
            if (!WriteComptimeTablesFile(tbl_path, snap_tables)) {
                Diagnostic d;
                d.where = LocOf(rq.line);
                d.message = d.text = cat("error: #comptime(native) cannot write reflection tables: ", tbl_path);
                ast.Report(d);
                continue;
            }
            struct NativeEnvGuard {
                struct Saved { string k, v; bool had = false; };
                vector<Saved> saved;
                void Set(const char *k, const string &v) {
                    const char *prev = getenv(k);
                    saved.push_back({ k, prev ? string(prev) : string(), prev != nullptr });
                    SetEnvVar(k, v);
                }
                ~NativeEnvGuard() {
                    for (auto it = saved.rbegin(); it != saved.rend(); ++it) {
                        if (it->had) SetEnvVar(it->k, it->v);
                        else UnsetEnvVar(it->k);
                    }
                }
            } env_guard;
            env_guard.Set("GOOSE_CT_TABLES_FILE", tbl_path);
            env_guard.Set("GOOSE_CT_OUT_FILE", out_path);
            env_guard.Set("GOOSE_CT_FAIL_FILE", fail_path);
            env_guard.Set("GOOSE_CT_CKPT_DIR", ckpt_dir);
            auto nt0 = chrono::steady_clock::now();
            if (env.trace) {
                fprintf(stderr, "[comptime] start native: %s\n", rq.call.c_str());
                fflush(stderr);
            }
            bool timed_out = false, mem_exceeded = false;
            int64_t eff_mem = ResolveComptimeMemLimitMB(req_mem_mb);
            int64_t child_peak_mb = 0;
            int nrc = RunPassthroughBounded({ bin_path }, req_limit, eff_mem, timed_out, mem_exceeded,
                                            env.trace ? &child_peak_mb : nullptr);
            if (env.trace) {
                double ms = chrono::duration<double, milli>(chrono::steady_clock::now() - nt0).count();
                RecordComptimeTrace(env.stats, env.trace, rq.call, ms, "native", nrc, child_peak_mb);
                fprintf(stderr, "[comptime] done native: %s in %.1f ms (rc=%d)\n", rq.call.c_str(), ms, nrc);
                fflush(stderr);
            }
            if (mem_exceeded) {
                Diagnostic d;
                d.where = LocOf(rq.line);
                d.message = d.text = cat("error: #comptime(native) #check #run exceeded memory cap of ",
                                         eff_mem, " MiB (--comptime-mem)");
                ast.Report(d);
                continue;
            }
            if (timed_out) {
                Diagnostic d;
                d.where = LocOf(rq.line);
                d.message = d.text = cat("error: #comptime(native) #check #run exceeded time limit of ",
                                         req_limit, " s");
                ast.Report(d);
                continue;
            }
            string fail_line;
            if (LoadFile(fail_path, fail_line) && !fail_line.empty()) {
                while (!fail_line.empty() && (fail_line.back() == '\n' || fail_line.back() == '\r'))
                    fail_line.pop_back();
                auto t1 = fail_line.find('\t');
                auto t2 = t1 == string::npos ? string::npos : fail_line.find('\t', t1 + 1);
                Diagnostic d;
                if (t1 != string::npos && t2 != string::npos) {
                    auto ff = fail_line.substr(0, t1);
                    auto fl = fail_line.substr(t1 + 1, t2 - t1 - 1);
                    d.message = fail_line.substr(t2 + 1);
                    d.text = cat(ff, ":", fl, ": error: ", d.message);
                } else {
                    d.where = LocOf(rq.line);
                    d.message = d.text = cat("error: #comptime(native) #check #run failed: ", fail_line);
                }
                ast.Report(d);
                continue;
            }
            if (nrc != 0) {
                Diagnostic d;
                d.where = LocOf(rq.line);
                d.message = d.text = cat("error: #comptime(native) #check #run aborted with exit code ", nrc);
                ast.Report(d);
                continue;
            }
            LoadFile(out_path, check_out);
            WriteFileAtomic(centry, check_out);
            have_cached = true;
        }
        if (!have_cached) {
            if (sub.errors.empty()) ResolveTypeNames(sub);
            if (sub.errors.empty()) TypeCheckProgram(sub, false, false, true);
            if (!sub.errors.empty()) {
                Diagnostic d;
                d.where = LocOf(rq.line);
                d.message = d.text = cat("error: #check #run program failed to compile: ", rq.call);
                ast.Report(d);
                continue;
            }
            ComptimeRun run;
            run.outer = &ast;
            run.purity = &purity;
            run.shared_tables = &snap_tables;
            run.usedecls = true;
            run.limit = req_limit;
            run.mem_limit_mb = ResolveComptimeMemLimitMB(req_mem_mb);
            run.trace = env.trace; run.stats = env.stats;
            run.label = rq.call;
            run.declared = inp.declaredpaths;
            run.allowed_dirs = inp.alloweddirs;
            run.strict = env.strict;
            int code = RunComptimeJit(sub, run, vpath, env.exe, dir, env.steps, JIT_READ_TRACK);
            if (!run.refused.empty()) {
                Diagnostic d;
                d.where = LocOf(rq.line);
                d.message = d.text = cat("error: #check #run reads ", run.refused[0],
                                         ", which no #import_file declares (--comptime-strict)");
                ast.Report(d);
                continue;
            }
            if (run.failedat) {
                Diagnostic d;
                d.message = run.failmsg;
                d.text = cat(run.failfile, ":", run.failline, ": error: ", run.failmsg);
                ast.Report(d);
                continue;
            }
            if (run.mem_exceeded) {
                Diagnostic d;
                d.where = LocOf(rq.line);
                d.message = d.text = cat("error: #check #run exceeded memory cap of ", run.mem_limit_mb,
                                         " MiB (--comptime-mem)");
                ast.Report(d);
                continue;
            }
            if (run.expired || code != 0) {
                Diagnostic d;
                d.where = LocOf(rq.line);
                d.message = d.text = run.expired
                    ? string("error: #check #run exceeded comptime limit")
                    : run.failure.empty()
                        ? cat("error: #check #run aborted with exit code ", code)
                        : cat("error: #check #run failed: ", run.failure);
                ast.Report(d);
                continue;
            }
            check_out = std::move(run.out);
            if (run.reads.empty()) WriteFileAtomic(centry, check_out);
        }
        auto find_target_fn = [&](const string &cmd, const string &fname) -> SFunction * {
            for (auto sf : ast.functions)
                if (sf->qname == fname) return sf;
            Diagnostic d;
            d.where = LocOf(rq.line);
            d.message = d.text = cat("error: #check #run: unknown function for ", cmd, ": ", fname);
            ast.Report(d);
            return nullptr;
        };
        // Process emitted check directives line by line.
        for (size_t pos = 0; pos < check_out.size(); ) {
            auto nl = check_out.find('\n', pos);
            if (nl == string::npos) nl = check_out.size();
            auto line = check_out.substr(pos, nl - pos);
            pos = nl + 1;
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty()) continue;
            auto t1 = line.find('\t');
            if (t1 == string::npos) continue;
            auto cmd = line.substr(0, t1);
            if (env.cacheonly && cmd != "ERROR" && cmd != "WARN") continue;
            if (cmd == "ERROR" || cmd == "WARN" || cmd == "NOTE") {
                auto t2 = line.find('\t', t1 + 1);
                auto t3 = t2 == string::npos ? string::npos : line.find('\t', t2 + 1);
                if (t2 == string::npos || t3 == string::npos) continue;
                auto f = line.substr(t1 + 1, t2 - t1 - 1);
                int ln = (int)strtol(line.substr(t2 + 1, t3 - t2 - 1).c_str(), nullptr, 10);
                auto msg = line.substr(t3 + 1);
                int fidx = find_file_idx(f);
                if (cmd == "ERROR") {
                    Diagnostic d;
                    if (fidx >= 0) {
                        d.where = { fidx, ln, 1, ln, 1 };
                        d.message = msg;
                        d.text = RenderDiagnostic(d, ast.sources[fidx].first, *ast.sources[fidx].second);
                    } else {
                        d.message = msg;
                        d.text = cat(f, ":", ln, ": error: ", msg);
                    }
                    ast.Report(d);
                } else if (cmd == "WARN") {
                    ast.Warn(fidx >= 0 ? LocOf(Line { fidx, ln, 1 }) : LocOf(rq.line), msg);
                } else {
                    fprintf(stderr, "%s:%d: note: %s\n", f.c_str(), ln, msg.c_str());
                }
            } else if (cmd == "BADGE") {
                auto t2 = line.find('\t', t1 + 1);
                auto t3 = t2 == string::npos ? string::npos : line.find('\t', t2 + 1);
                if (t2 == string::npos || t3 == string::npos) continue;
                auto f = line.substr(t1 + 1, t2 - t1 - 1);
                int ln = (int)strtol(line.substr(t2 + 1, t3 - t2 - 1).c_str(), nullptr, 10);
                auto msg = UnescapeDirectiveField(string_view(line).substr(t3 + 1));
                int fidx = find_file_idx(f);
                if (fidx >= 0 && ln >= 1) MergeVerdictBadge(ast.spec_badges[fidx], ln, msg);
            } else if (cmd == "BADGE_SYM") {
                auto t2 = line.find('\t', t1 + 1);
                if (t2 == string::npos) continue;
                auto sym = line.substr(t1 + 1, t2 - t1 - 1);
                auto msg = UnescapeDirectiveField(string_view(line).substr(t2 + 1));
                Line loc {};
                bool found_sym = false;
                // Prefer exact qname match across structs/functions before non-stdlib leaf-name fallback.
                for (auto st : ast.structs) {
                    if (st->qname == sym) { loc = st->line; found_sym = true; break; }
                }
                if (!found_sym) {
                    for (auto sf : ast.functions) {
                        if (sf->qname == sym) { loc = sf->line; found_sym = true; break; }
                    }
                }
                if (!found_sym) {
                    for (auto st : ast.structs) {
                        if (st->name == sym && !ast.StdlibFile(st->line.fileidx)) { loc = st->line; found_sym = true; break; }
                    }
                }
                if (!found_sym) {
                    for (auto sf : ast.functions) {
                        if (sf->name == sym && !ast.StdlibFile(sf->line.fileidx)) { loc = sf->line; found_sym = true; break; }
                    }
                }
                if (found_sym && loc.fileidx >= 0 && loc.line >= 1)
                    MergeVerdictBadge(ast.spec_badges[loc.fileidx], loc.line, msg);
            } else if (cmd == "REQUIRES" || cmd == "ENSURES") {
                auto t2 = line.find('\t', t1 + 1);
                if (t2 == string::npos) continue;
                auto fname = line.substr(t1 + 1, t2 - t1 - 1);
                auto expr = line.substr(t2 + 1);
                auto target = find_target_fn(cmd, fname);
                if (!target) continue;
                if (InjectContractClause(ast, target, cmd == "ENSURES", expr)) {
                    need_recheck = true;
                } else {
                    Diagnostic d;
                    d.where = LocOf(rq.line);
                    d.message = d.text = cat("error: #check #run: failed to parse ", cmd, " clause for ", fname, ": ", expr);
                    ast.Report(d);
                }
            } else if (cmd == "SHADOW_CHECK") {
                auto t2 = line.find('\t', t1 + 1);
                if (t2 == string::npos) continue;
                auto fname = line.substr(t1 + 1, t2 - t1 - 1);
                auto ref_name = UnescapeDirectiveField(string_view(line).substr(t2 + 1));
                auto target = find_target_fn(cmd, fname);
                if (!target) continue;
                // Zero runtime overhead in `--release` (active in `--profile checked`, `goose test`, `--debug`, JIT).
                if (ast.target.release) continue;
                if (InjectShadowWrapper(ast, target, ref_name)) {
                    need_recheck = true;
                } else {
                    Diagnostic d;
                    d.where = LocOf(rq.line);
                    d.message = d.text = cat("error: #check #run: failed to inject SHADOW_CHECK for ", fname, " -> ", ref_name);
                    ast.Report(d);
                }
            } else if (cmd == "INSERT_BEFORE" || cmd == "WRAP_FN" || cmd == "REGISTER_MUTANT") {
                auto t2 = line.find('\t', t1 + 1);
                if (t2 == string::npos) continue;
                auto fname = line.substr(t1 + 1, t2 - t1 - 1);
                auto target = find_target_fn(cmd, fname);
                if (!target) continue;
                string before_code, after_code;
                if (cmd == "INSERT_BEFORE") {
                    before_code = UnescapeDirectiveField(string_view(line).substr(t2 + 1));
                } else if (cmd == "WRAP_FN") {
                    auto t3 = line.find('\t', t2 + 1);
                    if (t3 == string::npos) continue;
                    before_code = UnescapeDirectiveField(string_view(line).substr(t2 + 1, t3 - t2 - 1));
                    after_code = UnescapeDirectiveField(string_view(line).substr(t3 + 1));
                } else {
                    // REGISTER_MUTANT\t<fn>\t<id>\t<guard>\t<stmt>
                    auto t3 = line.find('\t', t2 + 1);
                    auto t4 = t3 == string::npos ? string::npos : line.find('\t', t3 + 1);
                    if (t3 == string::npos || t4 == string::npos) continue;
                    auto guard = UnescapeDirectiveField(string_view(line).substr(t3 + 1, t4 - t3 - 1));
                    auto mstmt = UnescapeDirectiveField(string_view(line).substr(t4 + 1));
                    before_code = cat("if (", guard, ") {\n", mstmt, "\n}");
                }
                if (InstrumentFnBody(ast, target, before_code, after_code)) {
                    need_recheck = true;
                } else {
                    Diagnostic d;
                    d.where = LocOf(rq.line);
                    d.message = d.text = cat("error: #check #run: failed to parse ", cmd, " instrumentation for ", fname);
                    ast.Report(d);
                }
            }
        }
    }
    return need_recheck;
}

// `goose fix --codemod <script.goose> [--check] <target.goose>`:
// Runs a codemod script with Stage 1 flat SoA reflection tables for `<target.goose>`,
// collects byte/line `SourceEdit`s (`EDIT_BYTES` / `EDIT_LINES`), rejects overlapping
// ranges, applies edits in reverse offset order, and formats every modified file via
// `goose format` (`Format`). Returns 0 on success, 1 on error or `--check` drift.
inline int RunCodemod(Ast &ast, const Purity &purity, const string &codemod_path,
                      const ComptimeEnv &env, bool check_only, FILE *msgs) {
    Ast sub;
    sub.cttick = true;
    sub.ctsteps = env.steps;
    sub.ctstackdepth = env.stack_depth;
    sub.sink = ast.sink;
    ParseProgram(sub, codemod_path, env.stdlibdirs, DirOf(env.exe));
    if (sub.errors.empty()) ResolveTypeNames(sub);
    if (sub.errors.empty()) TypeCheckProgram(sub, false, false, true);
    if (!sub.errors.empty()) {
        fprintf(stderr, "error: codemod failed to compile: %s\n", codemod_path.c_str());
        return 1;
    }
    ComptimeRun run;
    run.outer = &ast;
    run.purity = &purity;
    run.limit = env.limit;
    run.mem_limit_mb = ResolveComptimeMemLimitMB(env.mem_mb);
    run.trace = env.trace; run.stats = env.stats;
    run.label = codemod_path;
    run.strict = env.strict;
    int code = RunComptimeJit(sub, run, codemod_path, env.exe, "", env.steps, JIT_READ_STRICT_ONLY);
    if (run.failedat) {
        fprintf(stderr, "%s:%lld: error: %s\n", run.failfile.c_str(), (long long)run.failline, run.failmsg.c_str());
        return 1;
    }
    if (run.mem_exceeded) {
        fprintf(stderr, "error: codemod exceeded memory cap of %lld MiB (--comptime-mem)\n",
                (long long)run.mem_limit_mb);
        return 1;
    }
    if (run.expired || code != 0) {
        fprintf(stderr, "error: codemod failed: %s\n",
                run.failure.empty() ? cat("exit code ", code).c_str() : run.failure.c_str());
        return 1;
    }

    struct RawEdit { bool by_line; int64_t start; int64_t end; string repl; };
    map<string, vector<RawEdit>> by_file;
    bool had_error = false;
    for (size_t pos = 0; pos < run.out.size(); ) {
        auto nl = run.out.find('\n', pos);
        if (nl == string::npos) nl = run.out.size();
        auto line = run.out.substr(pos, nl - pos);
        pos = nl + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        auto t1 = line.find('\t');
        if (t1 == string::npos) continue;
        auto cmd = line.substr(0, t1);
        if (cmd == "ERROR" || cmd == "WARN" || cmd == "NOTE") {
            auto t2 = line.find('\t', t1 + 1);
            auto t3 = t2 == string::npos ? string::npos : line.find('\t', t2 + 1);
            if (t2 == string::npos || t3 == string::npos) continue;
            auto f = line.substr(t1 + 1, t2 - t1 - 1);
            auto ln = line.substr(t2 + 1, t3 - t2 - 1);
            auto msg = line.substr(t3 + 1);
            fprintf(stderr, "%s:%s: %s: %s\n", f.c_str(), ln.c_str(),
                    cmd == "ERROR" ? "error" : cmd == "WARN" ? "warning" : "note", msg.c_str());
            if (cmd == "ERROR") had_error = true;
        } else if (cmd == "EDIT_BYTES" || cmd == "EDIT_LINES") {
            auto t2 = line.find('\t', t1 + 1);
            auto t3 = t2 == string::npos ? string::npos : line.find('\t', t2 + 1);
            auto t4 = t3 == string::npos ? string::npos : line.find('\t', t3 + 1);
            if (t2 == string::npos || t3 == string::npos || t4 == string::npos) continue;
            auto f = line.substr(t1 + 1, t2 - t1 - 1);
            int64_t s = strtoll(line.substr(t2 + 1, t3 - t2 - 1).c_str(), nullptr, 10);
            int64_t e = strtoll(line.substr(t3 + 1, t4 - t3 - 1).c_str(), nullptr, 10);
            auto repl = UnescapeDirectiveField(string_view(line).substr(t4 + 1));
            by_file[f].push_back({ cmd == "EDIT_LINES", s, e, std::move(repl) });
        }
    }
    if (had_error) return 1;

    bool any_changed = false;
    for (auto &[fpath, raw_edits] : by_file) {
        string orig;
        if (!LoadFile(fpath, orig)) {
            fprintf(stderr, "error: goose fix: cannot read %s\n", fpath.c_str());
            return 1;
        }
        // Build 1-based line -> byte offset table.
        vector<size_t> line_starts = { 0 };
        for (size_t i = 0; i < orig.size(); i++)
            if (orig[i] == '\n') line_starts.push_back(i + 1);
        if (orig.empty() || orig.back() != '\n') line_starts.push_back(orig.size());

        struct ByteEdit { size_t start, end; string repl; };
        vector<ByteEdit> edits;
        for (auto &re : raw_edits) {
            size_t bs = 0, be = 0;
            if (re.by_line) {
                if (re.start < 1 || re.end < re.start || (size_t)re.end >= line_starts.size()) {
                    fprintf(stderr, "error: goose fix: invalid line range %lld..%lld in %s\n",
                            (long long)re.start, (long long)re.end, fpath.c_str());
                    return 1;
                }
                bs = line_starts[(size_t)(re.start - 1)];
                be = line_starts[(size_t)re.end];
            } else {
                if (re.start < 0 || re.end < re.start || (size_t)re.end > orig.size()) {
                    fprintf(stderr, "error: goose fix: invalid byte range %lld..%lld in %s\n",
                            (long long)re.start, (long long)re.end, fpath.c_str());
                    return 1;
                }
                bs = (size_t)re.start;
                be = (size_t)re.end;
            }
            edits.push_back({ bs, be, re.repl });
        }
        sort(edits.begin(), edits.end(), [](const ByteEdit &a, const ByteEdit &b) {
            return a.start != b.start ? a.start < b.start : a.end < b.end;
        });
        for (size_t i = 1; i < edits.size(); i++) {
            if (edits[i - 1].end > edits[i].start) {
                fprintf(stderr, "error: goose fix: overlapping edits (%zu..%zu and %zu..%zu) in %s\n",
                        edits[i - 1].start, edits[i - 1].end, edits[i].start, edits[i].end, fpath.c_str());
                return 1;
            }
        }
        string updated = orig;
        for (size_t i = edits.size(); i-- > 0; )
            updated.replace(edits[i].start, edits[i].end - edits[i].start, edits[i].repl);
        auto fr = Format(updated, fpath, false);
        string final_text = fr.ok ? fr.text : updated;
        if (final_text != orig) {
            any_changed = true;
            if (check_only) {
                fprintf(msgs, "goose fix --check: %s would be modified (%zu edit(s))\n",
                        fpath.c_str(), edits.size());
            } else {
                if (!WriteFileAtomic(fpath, final_text)) {
                    fprintf(stderr, "error: goose fix: cannot write %s\n", fpath.c_str());
                    return 1;
                }
                fprintf(msgs, "goose fix: %s (%zu edit(s) applied and formatted)\n",
                        fpath.c_str(), edits.size());
            }
        }
    }
    if (check_only && any_changed) return 1;
    return 0;
}

// Replays cached `#const_check` and `#check #run` diagnostics for `goose lsp`
// without executing user code in the editor process (2s interactive bound, cache-only).
void RunEditorChecks(Ast &ast, const Purity &purity, const vector<string> &stdlibdirs, const string &exe) {
    ComptimeEnv cenv { stdlibdirs, exe, "", nullptr, &ast, 2.0, 0, true, false, false };
    RunConstChecks(ast, cenv);
    if (!ast.check_requests.empty()) RunCheckDirectives(ast, purity, cenv);
}
