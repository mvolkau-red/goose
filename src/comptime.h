// Goose compiler — compile-time execution (docs/design/contracts_smt_comptime.md 2):
// what `#insert #run f(args);` does. The expression becomes the main of a program of its
// own, parsed with the including file's imports, compiled to C and run on TinyCC inside
// this process; the text it emitted (stdlib/comptime.goose) is what the parser splices
// in (Parser::ParseRunDirective). Its result is kept under GOOSE_HOME/comptime, keyed by
// everything the program is made of, so that an unchanged one is not run again.
#pragma once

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

void PrintComptimeTraceSummary(const ComptimeStats &st) {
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

enum DeclTable { DT_POOL, DT_STRUCT, DT_FIELD, DT_ENUM, DT_VARIANT, DT_ALIAS, DT_GLOBAL, DT_FN,
                 DT_PARAM, DT_RET, DT_CLAUSE, DT_NOTE,
                 DT_CALL_EDGE, DT_EFFECT, DT_FN_LOC, DT_BODY_NODE,
                 DT_LAYOUT, DT_FIELD_LAYOUT, DT_NOTE_VAL, DT_NOTE_FIELD, DT_FIELD_ACCESS, DT_CLAIM, DT_COUNT };

struct ComptimeDecl {
    struct SvHash {
        using is_transparent = void;
        size_t operator()(string_view sv) const noexcept { return std::hash<string_view>{}(sv); }
    };
    string text, tab[DT_COUNT];
    uint64_t dt_built_mask = 0;   // Step 42-0: bit `ti` set iff `tab[ti]` is populated
    bool text_built = false;      // Step 42-0: true iff `text` is populated
    bool fn_index_built = false;  // cached fn_index / fn_list across incremental EnsureDeclTables calls
    unordered_map<const SFunction *, int64_t> fn_index;
    vector<const SFunction *> fn_list;
    unordered_map<string, pair<int64_t, int64_t>, SvHash, std::equal_to<>> pool_intern;
    void I(DeclTable t, int64_t v) { for (auto i = 0; i < 8; i++) tab[t] += (char)((uint64_t)v >> (8 * i)); }
    void S(DeclTable t, string_view s) {
        if (auto it = pool_intern.find(s); it != pool_intern.end()) {
            I(t, it->second.first); I(t, it->second.second);
            return;
        }
        int64_t off = (int64_t)tab[DT_POOL].size(), len = (int64_t)s.size();
        I(t, off); I(t, len); tab[DT_POOL] += s;
        pool_intern.emplace(string(s), pair<int64_t, int64_t>{ off, len });
    }
    void SRec(DeclTable t, string_view s) { S(t, s); }
    void SIntern(DeclTable t, string_view s) { S(t, s); }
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
    ComptimeDecl *shared_tables = nullptr; // Precomputed lazy snapshot (avoids deep copy in #check #run).
    bool usedecls = false;
    bool used_full_decls = false;
    uint64_t tables_used_mask = 0;
    uint64_t pool_hint_mask = ~1ULL & ~((1ULL << DT_FIELD_ACCESS) | (1ULL << DT_CLAIM));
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
// Step 42-0: Lazy per-bit `ComptimeDeclTables` builder (`dt_built_mask`).
// Populates ONLY the requested table bits in `want_mask` (and `text` only when `want_text` is true),
// avoiding expensive AST body walks (`DT_CALL_EDGE`/`DT_BODY_NODE`) and struct layout walks
// (`DT_LAYOUT`/`DT_FIELD_LAYOUT`) when warm `@decls_mask` CAS hits do not touch them!
inline void EnsureDeclTables(const Ast &ast, ComptimeDecl &out, const Purity *purity,
                             uint64_t want_mask, bool want_text = false, bool allow_eval_notes = true) {
    constexpr uint64_t kStage1Mask =
        (1ULL << DT_STRUCT) | (1ULL << DT_FIELD) | (1ULL << DT_ENUM) | (1ULL << DT_VARIANT) |
        (1ULL << DT_ALIAS) | (1ULL << DT_GLOBAL) | (1ULL << DT_FN) | (1ULL << DT_PARAM) |
        (1ULL << DT_RET) | (1ULL << DT_CLAUSE) | (1ULL << DT_NOTE) |
        (1ULL << DT_NOTE_VAL) | (1ULL << DT_NOTE_FIELD);
    constexpr uint64_t kStage2Mask =
        (1ULL << DT_CALL_EDGE) | (1ULL << DT_EFFECT) | (1ULL << DT_FN_LOC) |
        (1ULL << DT_BODY_NODE) | (1ULL << DT_LAYOUT) | (1ULL << DT_FIELD_LAYOUT) |
        (1ULL << DT_FIELD_ACCESS) | (1ULL << DT_CLAIM);
    constexpr uint64_t kTopDeclMask =
        (1ULL << DT_STRUCT) | (1ULL << DT_FIELD) | (1ULL << DT_ENUM) | (1ULL << DT_VARIANT) |
        (1ULL << DT_ALIAS) | (1ULL << DT_GLOBAL) | (1ULL << DT_FN) | (1ULL << DT_PARAM) |
        (1ULL << DT_RET) | (1ULL << DT_CLAUSE) | (1ULL << DT_NOTE);

    uint64_t avail = kStage1Mask | (purity ? kStage2Mask : 0ULL);
    if ((want_mask & (1ULL << DT_FIELD_ACCESS)) && !(out.dt_built_mask & (1ULL << DT_FIELD)))
        want_mask |= (1ULL << DT_FIELD);
    if ((want_mask & (1ULL << DT_CLAIM)) && !(out.dt_built_mask & (1ULL << DT_FN)))
        want_mask |= (1ULL << DT_FN);
    uint64_t todo = (want_mask & avail) & ~out.dt_built_mask;
    bool build_text = want_text && !out.text_built;
    if (todo == 0 && !build_text) return;
    if (allow_eval_notes && ((todo & ((1ULL << DT_NOTE_VAL) | (1ULL << DT_NOTE_FIELD))) || build_text))
        ast.EnsureEvalNotes();

    auto need = [&](DeclTable dt) -> bool { return (todo & (1ULL << dt)) != 0; };
    auto &s = out.text;
    auto row = [&](std::initializer_list<string_view> cols) {
        if (!build_text) return;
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
    auto file_of = [&](const Line &ln) -> string_view {
        if (ln.fileidx >= 0 && ln.fileidx < (int)ast.sources.size())
            return ast.sources[ln.fileidx].first;
        return "<unknown>";
    };
    bool want_note = need(DT_NOTE);
    bool want_field = need(DT_FIELD);
    auto emitnotes = [&](string_view owner, const vector<Note> &ns) {
        if (!want_note && !build_text) return;
        for (auto &n : ns) {
            row({ "note", owner, n.name, n.args });
            if (want_note) {
                out.S(DT_NOTE, owner); out.S(DT_NOTE, n.name); out.S(DT_NOTE, n.args);
                out.S(DT_NOTE, file_of(n.line)); out.I(DT_NOTE, n.line.line);
            }
        }
    };
    auto fields = [&](string_view owner, const vector<Field> &fs) {
        if (!want_field && !want_note && !build_text) return;
        for (auto &f : fs)
            if (!f.ispad) {
                if (want_field || build_text) {
                    auto ty = type(f.type);
                    row({ "field", owner, f.name, ty });
                    if (want_field) {
                        out.SRec(DT_FIELD, owner); out.SRec(DT_FIELD, f.name); out.S(DT_FIELD, ty);
                        out.S(DT_FIELD, file_of(f.line)); out.I(DT_FIELD, f.line.line);
                    }
                }
                if (!f.notes.empty()) emitnotes(cat(owner, ".", f.name), f.notes);
            }
    };

    if (!out.fn_index_built) {
        int64_t idx = 0;
        for (auto d : ast.topdecls) {
            if (auto fd = Is<FnDecl>(d)) {
                out.fn_index[fd->sf] = idx++;
                out.fn_list.push_back(fd->sf);
            }
        }
        out.fn_index_built = true;
    }

    if ((todo & kTopDeclMask) || build_text) {
        bool want_fn = need(DT_FN), want_param = need(DT_PARAM), want_ret = need(DT_RET);
        bool want_clause = need(DT_CLAUSE), want_struct = need(DT_STRUCT), want_enum = need(DT_ENUM);
        bool want_variant = need(DT_VARIANT), want_alias = need(DT_ALIAS), want_global = need(DT_GLOBAL);
        int64_t nfns = 0, nstructs = 0;
        for (auto d : ast.topdecls) {
            if (auto fd = Is<FnDecl>(d)) {
                auto sf = fd->sf;
                if (want_fn || want_param || want_ret || build_text) {
                    string params, rets, flags;
                    int64_t bits = 0;
                    if (want_param || build_text) {
                        for (auto &p : sf->params) {
                            auto ty = type(p.type);
                            if (build_text) {
                                if (!params.empty()) params += ", ";
                                Append(params, p.isvar ? "var " : "", p.name, p.type ? ": " : "", ty);
                            }
                            if (want_param) {
                                int64_t pflags = (p.isvar ? 1 : 0) | (p.isdistinct ? 2 : 0);
                                out.I(DT_PARAM, nfns); out.S(DT_PARAM, p.name); out.S(DT_PARAM, ty); out.I(DT_PARAM, pflags);
                            }
                        }
                    }
                    if (want_ret || build_text) {
                        for (auto r : sf->rets) {
                            auto rt = type(r);
                            if (build_text) Append(rets, rets.empty() ? "" : ", ", rt);
                            if (want_ret) { out.I(DT_RET, nfns); out.S(DT_RET, rt); }
                        }
                    }
                    if (want_fn || build_text) {
                        auto bit = 1;
                        for (auto [on, name] : { pair { sf->isextern, "extern" }, { sf->checkfree, "checkfree" },
                                                 { sf->isinline, "inline" }, { sf->isrec, "recursive" },
                                                 { sf->issimd, "simd" }, { sf->isthread, "thread" },
                                                 { !sf->generics.empty(), "generic" }, { sf->ispure, "pure" } }) {
                            if (on) { if (build_text) Append(flags, flags.empty() ? "" : " ", name); bits |= bit; }
                            bit <<= 1;
                        }
                        row({ "fn", sf->qname, params, rets, flags });
                        if (want_fn) {
                            out.S(DT_FN, sf->qname); out.I(DT_FN, bits);
                            out.S(DT_FN, file_of(sf->line)); out.I(DT_FN, sf->line.line);
                        }
                    }
                }
                if (want_clause || build_text) {
                    if (sf->clause) {
                        string c;
                        sf->clause->Dump(c, 0);
                        row({ "requires", sf->qname, c });
                        if (want_clause) { out.I(DT_CLAUSE, nfns); out.I(DT_CLAUSE, 0); out.S(DT_CLAUSE, c); }
                    }
                    for (auto c : sf->requires_src) {
                        row({ "requires", sf->qname, c });
                        if (want_clause) { out.I(DT_CLAUSE, nfns); out.I(DT_CLAUSE, 0); out.S(DT_CLAUSE, c); }
                    }
                    if (sf->promise) {
                        string c;
                        sf->promise->Dump(c, 0);
                        row({ "ensures", sf->qname, c });
                        if (want_clause) { out.I(DT_CLAUSE, nfns); out.I(DT_CLAUSE, 1); out.S(DT_CLAUSE, c); }
                    }
                    for (auto c : sf->ensures_src) {
                        row({ "ensures", sf->qname, c });
                        if (want_clause) { out.I(DT_CLAUSE, nfns); out.I(DT_CLAUSE, 1); out.S(DT_CLAUSE, c); }
                    }
                }
                if (!sf->notes.empty()) emitnotes(sf->qname, sf->notes);
                nfns++;
            } else if (auto sd = Is<StructDecl>(d)) {
                row({ "struct", sd->st->qname });
                if (want_struct) {
                    out.S(DT_STRUCT, sd->st->qname);
                    out.S(DT_STRUCT, file_of(sd->st->line)); out.I(DT_STRUCT, sd->st->line.line);
                }
                if (!sd->st->notes.empty()) emitnotes(sd->st->qname, sd->st->notes);
                if (want_clause || build_text) {
                    for (auto inv : sd->st->invariants) {
                        string itxt;
                        bool prev_dw = dumpwritten;
                        dumpwritten = true;
                        inv->Dump(itxt, 0);
                        dumpwritten = prev_dw;
                        row({ "invariant", sd->st->qname, itxt });
                        if (want_clause) { out.I(DT_CLAUSE, -(nstructs + 1)); out.I(DT_CLAUSE, 2); out.S(DT_CLAUSE, itxt); }
                    }
                }
                fields(sd->st->qname, sd->st->fields);
                nstructs++;
            } else if (auto ed = Is<EnumDecl>(d)) {
                row({ "enum", ed->en->qname });
                if (want_enum) out.S(DT_ENUM, ed->en->qname);
                if (!ed->en->notes.empty()) emitnotes(ed->en->qname, ed->en->notes);
                if (want_variant || want_field || want_note || build_text) {
                    for (auto &v : ed->en->variants) {
                        row({ "variant", ed->en->qname, v.name });
                        if (want_variant) { out.S(DT_VARIANT, ed->en->qname); out.S(DT_VARIANT, v.name); }
                        auto vowner = cat(ed->en->qname, ".", v.name);
                        if (!v.notes.empty()) emitnotes(vowner, v.notes);
                        fields(vowner, v.fields);
                    }
                }
            } else if (auto ad = Is<AliasDecl>(d)) {
                if (want_alias || build_text) {
                    auto target = type(ad->al->type);
                    row({ "type", ad->al->qname, target });
                    if (want_alias) { out.S(DT_ALIAS, ad->al->qname); out.S(DT_ALIAS, target); }
                }
                if (!ad->al->notes.empty()) emitnotes(ad->al->qname, ad->al->notes);
            } else if (auto vd = Is<VarDecl>(d)) {
                if (want_global || want_note || build_text) {
                    for (auto n : vd->names) {
                        auto kind = vd->isconst ? "const" : vd->isvar ? "var" : "let";
                        auto name = vd->ns.empty() ? string(n) : cat(vd->ns, "::", n);
                        if (want_global || build_text) {
                            auto ty = type(vd->type);
                            row({ "global", kind, name, ty });
                            if (want_global) {
                                out.I(DT_GLOBAL, vd->isconst ? 2 : vd->isvar ? 1 : 0);
                                out.S(DT_GLOBAL, name); out.S(DT_GLOBAL, ty);
                            }
                        }
                        if (!vd->notes.empty()) emitnotes(name, vd->notes);
                    }
                }
            }
        }
        if (!ast.standalone_notes.empty()) emitnotes("", ast.standalone_notes);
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
    if (need(DT_NOTE_VAL) || build_text) {
        bool want_nv = need(DT_NOTE_VAL);
        for (auto &nv : ast.eval_notes) {
            auto nvf = file_of(nv.line);
            if (build_text) {
                auto es = esc_row(nv.sval);
                row({ "noteval", nv.owner, nv.name, nv.type_name, to_string(nv.kind), to_string(nv.ival),
                      es, to_string(nv.field_off), to_string(nv.field_len), nvf, to_string(nv.line.line) });
            }
            if (want_nv) {
                out.S(DT_NOTE_VAL, nv.owner);
                out.S(DT_NOTE_VAL, nv.name);
                out.S(DT_NOTE_VAL, nv.type_name);
                out.I(DT_NOTE_VAL, nv.kind);
                out.I(DT_NOTE_VAL, nv.ival);
                out.S(DT_NOTE_VAL, nv.sval);
                out.I(DT_NOTE_VAL, nv.field_off);
                out.I(DT_NOTE_VAL, nv.field_len);
                out.S(DT_NOTE_VAL, nvf);
                out.I(DT_NOTE_VAL, nv.line.line);
            }
        }
    }
    if (need(DT_NOTE_FIELD) || build_text) {
        bool want_nf = need(DT_NOTE_FIELD);
        for (auto &nf : ast.eval_note_fields) {
            if (build_text) {
                auto es = esc_row(nf.sval);
                row({ "notefield", to_string(nf.note_idx), nf.name, to_string(nf.kind), to_string(nf.ival), es });
            }
            if (want_nf) {
                out.I(DT_NOTE_FIELD, nf.note_idx);
                out.S(DT_NOTE_FIELD, nf.name);
                out.I(DT_NOTE_FIELD, nf.kind);
                out.I(DT_NOTE_FIELD, nf.ival);
                out.S(DT_NOTE_FIELD, nf.sval);
            }
        }
    }

    if (purity && (todo & kStage2Mask)) {
        auto &fn_index = out.fn_index;
        auto &fn_list = out.fn_list;
        bool want_loc = need(DT_FN_LOC);
        bool want_eff = need(DT_EFFECT);
        bool want_ce = need(DT_CALL_EDGE);
        bool want_bn = need(DT_BODY_NODE);
        bool want_fa = need(DT_FIELD_ACCESS);
        if (want_loc || want_eff || want_ce || want_bn || want_fa) {
            for (int64_t fi = 0; fi < (int64_t)fn_list.size(); fi++) {
                auto sf = fn_list[fi];
                auto ffile = file_of(sf->line);
                if (want_loc) {
                    uint32_t fmask = purity->EffectsOfFn(sf);
                    bool fisp = purity->IsPureFn(sf);
                    bool is_cf = !sf->isextern && !sf->specs.empty() && (fmask & EF_ABORT) == 0u;
                    bool is_nb_pure = is_cf && fisp && (fmask & (EF_BLOCKING | EF_FS | EF_NET | EF_THREAD | EF_SUSPEND)) == 0u;
                    int64_t loc_flags = (sf->trusted ? 1 : 0) |
                                        (ast.StdlibFile(sf->line.fileidx) ? 2 : 0) |
                                        (sf->isexport ? 4 : 0) |
                                        (sf->isextern ? 8 : 0) |
                                        (((sf->line.fileidx >= 0 && sf->line.fileidx < (int)ast.filepkg.size() && ast.filepkg[sf->line.fileidx] > 0) ||
                                          ast.FetchedOrBuiltinFile(sf->line.fileidx)) ? 16 : 0) |
                                        (is_cf ? 32 : 0) |
                                        (is_nb_pure ? 64 : 0);
                    out.I(DT_FN_LOC, fi); out.S(DT_FN_LOC, ffile);
                    out.I(DT_FN_LOC, sf->line.line); out.I(DT_FN_LOC, loc_flags);
                }
                if (want_eff) {
                    if (sf->isexport) {
                        out.I(DT_EFFECT, fi); out.I(DT_EFFECT, 6);
                        out.S(DT_EFFECT, sf->cname.empty() ? sf->name : sf->cname);
                        out.S(DT_EFFECT, ffile); out.I(DT_EFFECT, sf->line.line);
                    }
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
                    uint32_t mask = purity->EffectsOfFn(sf);
                    bool isp = purity->IsPureFn(sf);
                    int64_t packed = (int64_t)mask | (isp ? ((int64_t)1 << 31) : 0);
                    auto desc = FormatEffectMask(mask, isp);
                    out.I(DT_EFFECT, fi); out.I(DT_EFFECT, 5); out.S(DT_EFFECT, desc);
                    out.S(DT_EFFECT, ffile); out.I(DT_EFFECT, packed);
                }
                if (!want_ce && !want_bn && !want_fa) continue;
                vector<Node *> roots;
                for (auto sp : sf->specs) if (sp && sp->body) roots.push_back(sp->body);
                if (roots.empty() && sf->body) roots.push_back(sf->body);
                if (roots.empty()) continue;
                set<int64_t> extra_callees;
                map<pair<string, string>, pair<int64_t, int64_t>> fa_acc; // (owner, field) -> (access_mask, first_line)
                auto resolve_dot_field = [](const Dot *d) -> pair<string_view, string_view> {
                    if (!d || !d->obj || !d->obj->exprtype) return { "", "" };
                    auto ot = d->obj->exprtype;
                    if (ot->kind == TY_REF && ot->ref) ot = ot->ref->sub;
                    if (!ot) return { "", "" };
                    if (d->IsField() && d->fieldidx >= 0 && ot->kind == TY_STRUCT && ot->struc && ot->struc->st) {
                        auto st = ot->struc->st;
                        if (d->fieldidx < (int)st->fields.size() && !st->fields[d->fieldidx].ispad)
                            return { st->qname, st->fields[d->fieldidx].name };
                    }
                    if (d->colidx >= 0) {
                        TypeExpr *et = (ot->kind == TY_SLICE) ? ot->sub
                                     : (ot->kind == TY_ARRAY && ot->arr) ? ot->arr->sub : nullptr;
                        if (et && et->kind == TY_STRUCT && et->struc && et->struc->st) {
                            auto st = et->struc->st;
                            if (d->colidx < (int)st->fields.size() && !st->fields[d->colidx].ispad)
                                return { st->qname, st->fields[d->colidx].name };
                        }
                    }
                    return { "", "" };
                };
                auto note_fa = [&](const Dot *d, int64_t bits) {
                    if (!want_fa) return;
                    auto [own, fld] = resolve_dot_field(d);
                    if (own.empty() || fld.empty()) return;
                    auto &e = fa_acc[{ string(own), string(fld) }];
                    if (e.first == 0 || (d->line.line > 0 && (e.second == 0 || d->line.line < e.second)))
                        e.second = d->line.line;
                    e.first |= bits;
                };
                auto mark_write_chain = [&](Node *lv, int64_t leaf_bits) {
                    if (!want_fa) return;
                    bool first = true;
                    while (lv) {
                        if (auto d = Is<Dot>(lv)) {
                            note_fa(d, first ? leaf_bits : 2);
                            first = false;
                            lv = d->obj;
                        } else if (auto ix = Is<Index>(lv)) {
                            lv = ix->obj;
                        } else if (auto u = Is<Unary>(lv); u && u->op == T_BITAND) {
                            lv = u->child;
                        } else break;
                    }
                };
                auto emit_sf_edge = [&](SFunction *tsf, Line cln) {
                    if (!want_ce || !tsf) return;
                    auto it = fn_index.find(tsf);
                    if (it == fn_index.end() || !extra_callees.insert(it->second).second) return;
                    out.I(DT_CALL_EDGE, fi); out.I(DT_CALL_EDGE, it->second);
                    out.S(DT_CALL_EDGE, file_of(cln)); out.I(DT_CALL_EDGE, cln.line);
                    out.I(DT_CALL_EDGE, 0);
                };
                auto emit_extra_edge = [&](FnSpec *dsp, Line cln) { if (dsp) emit_sf_edge(dsp->sf, cln); };
                for (size_t ri = 0; ri < roots.size(); ri++) {
                    bool primary = (ri == 0);
                    if (!primary && !want_ce && !want_fa) break;
                    set<const Node *> stmt_calls;
                    set<const Node *> write_dots;
                    function<void(Node *)> walk = [&](Node *n) {
                        if (!n) return;
                        if (want_fa) {
                            if (auto asg = Is<Assign>(n)) {
                                int64_t leaf_bits = (asg->op == T_ASSIGN) ? 2 : 3;
                                mark_write_chain(asg->lval, leaf_bits);
                                for (Node *lv = asg->lval; lv;) {
                                    if (auto d = Is<Dot>(lv)) { write_dots.insert(d); lv = d->obj; }
                                    else if (auto ix = Is<Index>(lv)) lv = ix->obj;
                                    else if (auto u = Is<Unary>(lv); u && u->op == T_BITAND) lv = u->child;
                                    else break;
                                }
                            } else if (auto idc = Is<IncDec>(n)) {
                                mark_write_chain(idc->lval, 3);
                                for (Node *lv = idc->lval; lv;) {
                                    if (auto d = Is<Dot>(lv)) { write_dots.insert(d); lv = d->obj; }
                                    else if (auto ix = Is<Index>(lv)) lv = ix->obj;
                                    else break;
                                }
                            } else if (auto u = Is<Unary>(n); u && u->op == T_BITAND && u->writes) {
                                mark_write_chain(u->child, 3);
                            } else if (auto d = Is<Dot>(n)) {
                                if (!write_dots.count(d)) note_fa(d, 1);
                            }
                        }
                        if (primary) {
                            if (auto b = Is<Block>(n)) {
                                for (auto st : b->stmts)
                                    if (auto c = Is<Call>(st)) stmt_calls.insert(c);
                            }
                        }
                        if (auto c = Is<Call>(n)) {
                            if (want_fa && c->builtin >= 0) {
                                auto &bd = BuiltinByKind(c->builtin);
                                if (bd.flags & BF_OUTARG) {
                                    if (!c->args.empty()) mark_write_chain(c->args.back(), 3);
                                } else if ((bd.flags & BF_WRITE) || c->builtin == B_TAKE || c->builtin == B_REPLACE) {
                                    if (auto cd = Is<Dot>(c->callee); cd && cd->obj) mark_write_chain(cd->obj, 3);
                                    else if (!c->args.empty()) mark_write_chain(c->args[0], 3);
                                }
                            }
                            if (primary) {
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
                                    if (it != fn_index.end()) {
                                        callee_idx = it->second;
                                        extra_callees.insert(callee_idx);
                                    }
                                    target = c->spec->sf->qname;
                                    has_ret = !c->spec->sf->rets.empty();
                                } else if (auto id = Is<Ident>(c->callee)) {
                                    target = id->name;
                                }
                                if (want_ce) {
                                    int64_t discarded = (stmt_calls.count(c) && has_ret) ? 1 : 0;
                                    out.I(DT_CALL_EDGE, fi); out.I(DT_CALL_EDGE, callee_idx);
                                    out.S(DT_CALL_EDGE, file_of(c->line)); out.I(DT_CALL_EDGE, c->line.line);
                                    out.I(DT_CALL_EDGE, discarded);
                                }
                                if (want_bn) {
                                    out.I(DT_BODY_NODE, fi); out.I(DT_BODY_NODE, 1);
                                    out.S(DT_BODY_NODE, target); out.I(DT_BODY_NODE, c->line.line);
                                }
                            } else {
                                emit_extra_edge(c->spec, c->line);
                            }
                            if (want_ce) {
                                for (auto d : c->dispatch) emit_extra_edge(d, c->line);
                                for (auto &fs : c->fmtspecs) emit_extra_edge(fs.second, c->line);
                            }
                        } else if (auto ib = Is<InlineBlock>(n)) {
                            emit_extra_edge(ib->spec, ib->line);
                        } else if (auto id = Is<Ident>(n); id && id->fnref) {
                            emit_sf_edge(id->fnref, id->line);
                        } else if (primary && want_bn) {
                            if (Is<While>(n) || Is<ForLoop>(n) || Is<LoopExpr>(n)) {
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
                        }
                        RunChildren(n, walk);
                    };
                    walk(roots[ri]);
                }
                if (want_fa) {
                    for (auto &[kf, val] : fa_acc) {
                        // Only emit fields already interned by `DT_FIELD` so `DT_FIELD_ACCESS`
                        // appends 0 bytes to `DT_POOL`, keeping prior `decl_pool()` snapshots valid!
                        auto oit = out.pool_intern.find(kf.first);
                        auto fit = out.pool_intern.find(kf.second);
                        if (oit == out.pool_intern.end() || fit == out.pool_intern.end()) continue;
                        out.I(DT_FIELD_ACCESS, fi);
                        out.I(DT_FIELD_ACCESS, oit->second.first); out.I(DT_FIELD_ACCESS, oit->second.second);
                        out.I(DT_FIELD_ACCESS, fit->second.first); out.I(DT_FIELD_ACCESS, fit->second.second);
                        out.I(DT_FIELD_ACCESS, val.first);
                        out.I(DT_FIELD_ACCESS, val.second);
                    }
                }
            }
        }
        if (want_ce) {
            set<int64_t> root_callees;
            auto emit_root = [&](FnSpec *dsp, Line cln) {
                if (!dsp || !dsp->sf) return;
                auto it = fn_index.find(dsp->sf);
                if (it == fn_index.end() || !root_callees.insert(it->second).second) return;
                out.I(DT_CALL_EDGE, -1); out.I(DT_CALL_EDGE, it->second);
                out.S(DT_CALL_EDGE, file_of(cln)); out.I(DT_CALL_EDGE, cln.line);
                out.I(DT_CALL_EDGE, 0);
            };
            function<void(Node *)> rwalk = [&](Node *n) {
                if (!n) return;
                if (auto c = Is<Call>(n)) {
                    emit_root(c->spec, c->line);
                    for (auto d : c->dispatch) emit_root(d, c->line);
                    for (auto &fs : c->fmtspecs) emit_root(fs.second, c->line);
                } else if (auto ib = Is<InlineBlock>(n)) {
                    emit_root(ib->spec, ib->line);
                }
                RunChildren(n, rwalk);
            };
            for (auto g : ast.globals) for (auto init : g->inits) rwalk(init);
        }
        if (need(DT_LAYOUT) || need(DT_FIELD_LAYOUT)) {
            bool want_lay = need(DT_LAYOUT);
            bool want_flay = need(DT_FIELD_LAYOUT);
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
                    int64_t st_sz = total < 0 ? 0 : total;
                    int64_t st_align = ParseStructAlign(st->notes);
                    for (size_t i = 0; i < st->fields.size() && i < inst->ftypes.size(); i++) {
                        if (st->fields[i].ispad) continue;
                        auto fa = TypeAlignOf(inst->ftypes[i], ptr_bytes);
                        if (fa > st_align) st_align = fa;
                        if (st->fields[i].hidden) continue;
                        if (want_flay) {
                            auto fsz = TypeByteSize(inst->ftypes[i], ptr_bytes);
                            out.S(DT_FIELD_LAYOUT, qname);
                            out.S(DT_FIELD_LAYOUT, st->fields[i].name);
                            out.I(DT_FIELD_LAYOUT, offs[i] < 0 ? 0 : offs[i]);
                            out.I(DT_FIELD_LAYOUT, fsz < 0 ? 0 : fsz);
                            out.I(DT_FIELD_LAYOUT, fa);
                        }
                    }
                    if (want_lay) {
                        int64_t ea = ExplicitStructAlign(inst);
                        if (ea > 1) st_sz = st_sz == 0 ? ea : ((st_sz + ea - 1) / ea * ea);
                        out.S(DT_LAYOUT, qname);
                        out.I(DT_LAYOUT, st_sz);
                        out.I(DT_LAYOUT, st_align);
                        out.I(DT_LAYOUT, (st->issoa ? 1 : 0) | (st->coro ? 2 : 0));
                    }
                }
            }
        }
        if (need(DT_CLAIM)) {
            // Stage 50A-2 + 53C-UPSTREAM-SYNC: Unified `DT_CLAIM` populated directly from
            // upstream `Claims` (`CollectComptimeClaims`), curing the `simd_lowered` estimate.
            // Row schema `"SIIIII"` (7 i64 words): fn_name, abort_mask, kept_check_cnt,
            // would_hold, distinct_mask, simd_lowered.
            auto cclaims = CollectComptimeClaims(ast);
            for (const SFunction *sf : fn_list) {
                if (!sf) continue;
                int64_t abort_mask = purity ? (int64_t)purity->EffectsOfFn(sf) : 0;
                uint64_t distinct_mask = 0;
                for (size_t pi = 0; pi < sf->params.size() && pi < 64; pi++)
                    if (sf->params[pi].isdistinct) distinct_mask |= (1ULL << pi);
                auto it = cclaims.find(sf);
                int64_t kept_checks = it != cclaims.end() ? it->second.kept_checks : 0;
                int64_t simd_loops = it != cclaims.end() ? it->second.simd_loops : (sf->issimd ? 1 : 0);
                bool no_abort = (abort_mask & (int64_t)EF_ABORT) == 0 && (it == cclaims.end() || it->second.abort_free);
                int64_t would_hold = (no_abort && (sf->checkfree || (it != cclaims.end() && it->second.bounds_free))) ? 1 : 0;
                out.S(DT_CLAIM, sf->qname);
                out.I(DT_CLAIM, abort_mask);
                out.I(DT_CLAIM, kept_checks);
                out.I(DT_CLAIM, would_hold);
                out.I(DT_CLAIM, (int64_t)distinct_mask);
                out.I(DT_CLAIM, simd_loops);
            }
        }
    }
    out.dt_built_mask |= todo;
    if (build_text) out.text_built = true;
}

inline void ComptimeDeclTables(const Ast &ast, ComptimeDecl &out, const Purity *purity = nullptr) {
    EnsureDeclTables(ast, out, purity, ~1ULL, true);
}

uint64_t ComptimeHash(uint64_t h, string_view s) {
    for (auto c : s) h = (h ^ (uint8_t)c) * 1099511628211ull;
    return h;
}

string ComptimeHashHex(string_view text) {
    return Blake3::HashHex(text);
}

// A file's content hash as a cache entry records it, 64 BLAKE3-256 hex chars; dashes if missing.
inline string ComptimeFileHash(const string &path, const SourceProvider *overlay = nullptr) {
    if (overlay && *overlay) {
        if (auto otext = (*overlay)(path)) return ComptimeHashHex(*otext);
    }
    string text;
    return LoadFile(path, text) ? ComptimeHashHex(text) : string(64, '-');
}

// Semantic hash of a subset of Stage-1 reflection tables (resolving DT_POOL string bytes directly
// so unrelated declarations shifting pool offsets never invalidate filtered generators).
inline string HashDeclTableSemantic(const ComptimeDecl &dt, uint64_t mask) {
    static const char *const kSchema[DT_COUNT] = {
        "",         // DT_POOL
        "SSI",      // DT_STRUCT
        "SSSSI",    // DT_FIELD
        "S",        // DT_ENUM
        "SS",       // DT_VARIANT
        "SS",       // DT_ALIAS
        "ISS",      // DT_GLOBAL
        "SISI",     // DT_FN
        "ISSI",     // DT_PARAM
        "IS",       // DT_RET
        "IIS",      // DT_CLAUSE
        "SSSSI",    // DT_NOTE
        "IISII",    // DT_CALL_EDGE
        "IISSI",    // DT_EFFECT
        "ISII",     // DT_FN_LOC
        "IISI",     // DT_BODY_NODE
        "SIII",     // DT_LAYOUT
        "SSIII",    // DT_FIELD_LAYOUT
        "SSSIISIISI", // DT_NOTE_VAL
        "ISIIS",    // DT_NOTE_FIELD
        "ISSII",    // DT_FIELD_ACCESS
        "SIIIII",   // DT_CLAIM
    };
    auto rd64 = [](const string &buf, size_t off) -> uint64_t {
        uint64_t v = 0;
        for (int i = 0; i < 8; i++) v |= (uint64_t)(uint8_t)buf[off + i] << (8 * i);
        return v;
    };
    Blake3 b3;
    const auto &pool = dt.tab[DT_POOL];
    for (int ti = 1; ti < DT_COUNT; ti++) {
        if (!(mask & (1ULL << ti))) continue;
        b3.Update(cat("T", ti, ":"));
        const auto &tb = dt.tab[ti];
        const char *sc = kSchema[ti];
        size_t stride = 0;
        for (const char *p = sc; *p; p++) stride += (*p == 'S' ? 16 : 8);
        if (stride == 0 || (tb.size() % stride) != 0) {
            b3.Update(tb);
            continue;
        }
        for (size_t off = 0; off < tb.size(); ) {
            for (const char *p = sc; *p; p++) {
                if (*p == 'S') {
                    uint64_t so = rd64(tb, off);
                    uint64_t sl = rd64(tb, off + 8);
                    off += 16;
                    b3.Update(cat("S", sl, ":"));
                    if (so <= pool.size() && sl <= pool.size() - so)
                        b3.Update(string_view(pool.data() + so, (size_t)sl));
                } else {
                    b3.Update(string_view(tb.data() + off, 8));
                    off += 8;
                }
            }
            b3.Update("\n");
        }
    }
    return b3.Hex();
}

// Fast comment-aware bitmask of build-mode constants referenced in source (incl. `${BUILD_*}`):
// bit 0 = BUILD_DEBUG, bit 1 = BUILD_RELEASE, bit 2 = BUILD_MODE.
inline uint8_t SourceUsesBuildTargetMask(string_view s) {
    if (s.find("BUILD_") == string_view::npos) return 0;
    uint8_t mask = 0;
    size_t i = 0, n = s.size();
    while (i < n && mask != 7) {
        char c = s[i];
        if (c == '/' && i + 1 < n && s[i + 1] == '/') {
            i += 2; while (i < n && s[i] != '\n') i++; continue;
        }
        if (c == '/' && i + 1 < n && s[i + 1] == '*') {
            i += 2; int d = 1;
            while (i + 1 < n && d > 0) {
                if (s[i] == '/' && s[i + 1] == '*') { d++; i += 2; }
                else if (s[i] == '*' && s[i + 1] == '/') { d--; i += 2; }
                else i++;
            }
            continue;
        }
        if (isalpha((unsigned char)c) || c == '_') {
            size_t st = i;
            while (i < n && (isalnum((unsigned char)s[i]) || s[i] == '_')) i++;
            string_view w = s.substr(st, i - st);
            if (w == "BUILD_DEBUG") mask |= 1;
            else if (w == "BUILD_RELEASE") mask |= 2;
            else if (w == "BUILD_MODE") mask |= 4;
            continue;
        }
        i++;
    }
    return mask;
}

template<typename Tgt>
inline string BuildTargetSigForMask(const Tgt &tgt, uint8_t mask) {
    string out;
    if (mask & 1) Append(out, "d=", tgt.debug ? "1" : "0", " ");
    if (mask & 2) Append(out, "r=", tgt.release ? "1" : "0", " ");
    if (mask & 4) Append(out, "m=", tgt.mode, " ");
    if (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

static bool IsPathUnderStdlibDirs(const string &abs_p, const vector<string> &stdlibdirs, const string &exedir) {
    string norm = ForwardSlashes(abs_p);
    auto has_dir_prefix = [&](const string &raw_dir) -> bool {
        if (raw_dir.empty()) return false;
        string sdn = ForwardSlashes(AbsolutePath(raw_dir));
        if (sdn.empty()) return false;
        if (sdn.back() != '/') sdn += '/';
        if (norm.size() <= sdn.size()) return false;
#ifdef _WIN32
        for (size_t i = 0; i < sdn.size(); i++) {
            if (tolower((unsigned char)norm[i]) != tolower((unsigned char)sdn[i])) return false;
        }
        return true;
#else
        return norm.compare(0, sdn.size(), sdn) == 0;
#endif
    };
    for (auto &sd : stdlibdirs) if (has_dir_prefix(sd)) return true;
    if (!exedir.empty()) {
        string std_sub = cat(exedir, (exedir.back() == '/' || exedir.back() == '\\') ? "stdlib" : "/stdlib");
        if (has_dir_prefix(std_sub)) return true;
    }
    return false;
}

// Fast lexical import-graph hasher (runs BEFORE ParseProgram so warm cache hits cost <0.2 ms).
// Returns false if any `from <pkg>`, `#import`/`#run`/`#insert`/`#platform`/`#include`,
// `embed_file`/`embed_shader`, raw/triple-quoted string, or `goose.toml` is encountered.
bool HashComptimeSourceGraphEx(const string &vtext, const string &vpath, const string &dir,
                               const vector<string> &stdlibdirs, const string &exedir,
                               string &out_hex, uint8_t *out_target_mask) {
    if (out_target_mask) *out_target_mask = 0;
    {
        std::error_code ec;
        auto cur = dir.empty() ? filesystem::current_path(ec)
                               : filesystem::weakly_canonical(filesystem::path(dir), ec);
        if (!ec) {
            for (;;) {
                if (FileExists((cur / "goose.toml").string())) return false;
                auto par = cur.parent_path();
                if (par.empty() || par == cur) break;
                cur = par;
            }
        } else if (FileExists(cat(dir, "goose.toml"))) {
            return false;
        }
    }
    auto resolve_mod = [&](const string &root_dir, bool allow_local, const string &mod_rel) -> pair<string, bool> {
        string rel = mod_rel;
        for (char &c : rel) if (c == '.') c = '/';
        rel += ".goose";
        if (allow_local) {
            string cand = cat(root_dir, rel);
            if (FileExists(cand)) {
                string abs_c = AbsolutePath(cand);
                return { abs_c, IsPathUnderStdlibDirs(abs_c, stdlibdirs, exedir) };
            }
        }
        for (auto &sd : stdlibdirs) {
            string cand = cat(sd, "/", rel);
            if (FileExists(cand)) return { AbsolutePath(cand), true };
            string pcand = cat(sd, "/platform/", rel);
            if (FileExists(pcand)) return { AbsolutePath(pcand), true };
        }
        if (!exedir.empty()) {
            string cand = cat(exedir, "stdlib/", rel);
            if (FileExists(cand)) return { AbsolutePath(cand), true };
            string pcand = cat(exedir, "stdlib/platform/", rel);
            if (FileExists(pcand)) return { AbsolutePath(pcand), true };
        }
        return { "", false };
    };
    auto extract_imports = [out_target_mask](string_view src, vector<string> &mods) -> bool {
        size_t i = 0, n = src.size();
        auto skip_ws_cmt = [&]() {
            while (i < n) {
                if (isspace((unsigned char)src[i])) { i++; continue; }
                if (i + 1 < n && src[i] == '/' && src[i + 1] == '/') {
                    i += 2;
                    while (i < n && src[i] != '\n') i++;
                    continue;
                }
                if (i + 1 < n && src[i] == '/' && src[i + 1] == '*') {
                    i += 2;
                    int d = 1;
                    while (i + 1 < n && d > 0) {
                        if (src[i] == '/' && src[i + 1] == '*') { d++; i += 2; }
                        else if (src[i] == '*' && src[i + 1] == '/') { d--; i += 2; }
                        else i++;
                    }
                    continue;
                }
                break;
            }
        };
        auto read_ident = [&]() -> string_view {
            size_t s = i;
            while (i < n && (isalnum((unsigned char)src[i]) || src[i] == '_')) i++;
            return src.substr(s, i - s);
        };
        bool at_stmt_start = true;
        while (i < n) {
            skip_ws_cmt();
            if (i >= n) break;
            char c = src[i];
            if (c == '"') {
                if (i + 2 < n && src[i + 1] == '"' && src[i + 2] == '"') return false; // Triple-quoted string -> fallback
                i++;
                while (i < n && src[i] != '"') {
                    if (src[i] == '\\' && i + 1 < n) { i += 2; continue; }
                    if (src[i] == '$' && i + 1 < n && src[i + 1] == '{') return false; // Interpolation -> fallback
                    i++;
                }
                if (i < n) i++;
                at_stmt_start = false;
                continue;
            }
            if (c == '\'') {
                i++;
                while (i < n && src[i] != '\'') { if (src[i] == '\\' && i + 1 < n) i++; i++; }
                if (i < n) i++;
                at_stmt_start = false;
                continue;
            }
            if (c == ';' || c == '{' || c == '}') { i++; at_stmt_start = true; continue; }
            if (c == '#' && i + 1 < n) {
                i++;
                if (src[i] == '"') return false; // Raw string `#"..."#` -> fallback
                skip_ws_cmt();
                auto kw = read_ident();
                if (kw == "import" || kw == "import_file" || kw == "import_dir" ||
                    kw == "insert" || kw == "run" || kw == "platform" ||
                    kw == "include" || kw == "native" || kw == "link") return false;
                if (i < n && src[i] == '"') return false; // Tagged string `#tag"..."`
                at_stmt_start = false;
                continue;
            }
            if (isalpha((unsigned char)c) || c == '_') {
                auto kw = read_ident();
                if (out_target_mask) {
                    if (kw == "BUILD_DEBUG") *out_target_mask |= 1;
                    else if (kw == "BUILD_RELEASE") *out_target_mask |= 2;
                    else if (kw == "BUILD_MODE") *out_target_mask |= 4;
                }
                if (kw == "embed_file" || kw == "embed_shader") return false;
                if (at_stmt_start && kw == "import") {
                    for (;;) {
                        skip_ws_cmt();
                        if (i >= n || (!isalpha((unsigned char)src[i]) && src[i] != '_')) return false;
                        string mod(read_ident());
                        while (i < n) {
                            skip_ws_cmt();
                            if (i < n && src[i] == '.') {
                                i++;
                                skip_ws_cmt();
                                auto part = read_ident();
                                if (part.empty()) return false;
                                mod += '.'; mod += part;
                            } else break;
                        }
                        skip_ws_cmt();
                        if (i < n && (isalpha((unsigned char)src[i]) || src[i] == '_')) {
                            auto subkw = read_ident();
                            if (subkw == "from") return false; // External/package import -> fallback to ParseProgram.
                            if (subkw == "as") {
                                skip_ws_cmt();
                                read_ident();
                                skip_ws_cmt();
                            } else return false;
                        }
                        mods.push_back(std::move(mod));
                        if (i < n && src[i] == ',') { i++; continue; }
                        if (i < n && src[i] == ';') { i++; break; }
                        return false;
                    }
                    at_stmt_start = true;
                    continue;
                }
                at_stmt_start = false;
                continue;
            }
            i++;
            at_stmt_start = false;
        }
        return true;
    };
    Blake3 b3;
    b3.Update("srcgraph4\n");
    b3.Update(vtext);
    set<string> visited;
    struct QueueMod { string fpath; bool is_std; string mod_name; };
    vector<QueueMod> queue;
    vector<string> init_mods;
    if (!extract_imports(vtext, init_mods)) return false;
    for (auto &m : init_mods) {
        auto [p, is_std] = resolve_mod(dir, true, m);
        if (p.empty()) return false;
        if (visited.insert(p).second) queue.push_back({ p, is_std, m });
    }
    for (size_t qi = 0; qi < queue.size(); qi++) {
        auto [fpath, is_std, mod_name] = queue[qi];
        string body_buf;
        string_view body_sv;
        string std_b3;
        if (is_std) {
            if (auto ce = StdlibFileCache::Instance().Get(fpath, false)) {
                body_sv = *ce->bytes;
                std_b3 = ce->blake3_hex;
            }
        }
        if (std_b3.empty()) {
            if (is_std) {
                if (!LoadSource(fpath, body_buf)) return false;
                body_sv = body_buf;
                std_b3 = Blake3::HashHex(body_sv);
            } else {
                if (!LoadFile(fpath, body_buf)) return false;
                body_sv = body_buf;
            }
        }
        b3.UpdateByte(0x1f);
        b3.Update(is_std ? "std:" : "loc:");
        b3.Update(mod_name);
        b3.UpdateByte(0x1e);
        if (is_std) { b3.Update("b3:"); b3.Update(std_b3); }
        else b3.Update(body_sv);
        vector<string> sub_mods;
        if (!extract_imports(body_sv, sub_mods)) return false;
        for (auto &m : sub_mods) {
            auto [p, sub_std] = resolve_mod(dir, !is_std, m);
            if (p.empty()) return false;
            if (visited.insert(p).second) queue.push_back({ p, sub_std, m });
        }
    }
    (void)vpath;
    out_hex = b3.Hex();
    return true;
}

bool HashComptimeSourceGraph(const string &vtext, const string &vpath, const string &dir,
                             const vector<string> &stdlibdirs, const string &exedir,
                             string &out_hex) {
    return HashComptimeSourceGraphEx(vtext, vpath, dir, stdlibdirs, exedir, out_hex, nullptr);
}

// Rejects compiler-owned Z3/BCE proof badges if a user `#check #run` attempts to forge them.
inline bool IsCompilerOwnedBadge(string_view msg) {
    string norm;
    norm.reserve(msg.size());
    bool prev_sp = true;
    for (unsigned char c : msg) {
        if (c < 0x20 || c == 0x7f || c == ' ') {
            if (!prev_sp) { norm.push_back(' '); prev_sp = true; }
        } else {
            norm.push_back((char)c);
            prev_sp = false;
        }
    }
    if (!norm.empty() && norm.back() == ' ') norm.pop_back();
    if (norm == "proved" || norm == "checkfree") return true;
    static const char *const kPrefixes[] = {
        "✓ proved", "✓ checkfree", "✓ monoid", "✓ abortfree", "✓ assoc", "✓ comm", "✓ @"
    };
    for (auto *p : kPrefixes)
        if (norm.find(p) != string::npos) return true;
    return false;
}

struct ComptimeInputs {
    string declared;
    set<string> declaredpaths;
    vector<string> alloweddirs;
    vector<pair<string, string>> filehashes;
    vector<pair<string, string>> overlaid_files;
};

inline void SeedComptimeOverlaidFiles(Ast &sub, const ComptimeInputs &inp) {
    for (auto &[k, v] : inp.overlaid_files) sub.shaders[k] = v;
}

inline string CanonicalComptimePath(const string &p) {
    std::error_code ec;
    auto abs = filesystem::absolute(filesystem::path(p), ec);
    if (ec) return filesystem::path(p).lexically_normal().generic_string();
    auto wc = filesystem::weakly_canonical(abs, ec);
    return (ec ? abs.lexically_normal() : wc).generic_string();
}

// Normalizes `#import_dir` and `#import_file` declarations for `#run` and `#check #run`.
inline ComptimeInputs ResolveComptimeInputs(const Ast::ComptimeRequest &rq, const string &vpath,
                                            bool require_files, const SourceProvider *overlay = nullptr) {
    ComptimeInputs out;
    for (auto &dpath : rq.dirs) {
        auto resolved = CanonicalComptimePath(EmbeddedShaderPath(vpath, dpath));
        if (!resolved.empty() && resolved.back() != '/') resolved += '/';
        out.alloweddirs.push_back(std::move(resolved));
    }
    for (auto &[fname, fpath] : rq.files) {
        auto resolved = EmbeddedShaderPath(vpath, fpath);
        string bytes;
        bool loaded = false;
        if (overlay && *overlay) {
            if (auto otext = (*overlay)(resolved)) {
                bytes = *otext;
                loaded = true;
                out.overlaid_files.emplace_back(cat("file\n", resolved), bytes);
            }
        }
        if (!loaded) loaded = LoadFile(resolved, bytes);
        if (loaded) {
            out.filehashes.emplace_back(ForwardSlashes(fpath), ComptimeHashHex(bytes));
        } else if (require_files) {
            throw CompileError { cat("#import_file: cannot open ", resolved) };
        }
        out.declaredpaths.insert(CanonicalComptimePath(resolved));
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
                          function<void(const string &)> on_pre_error = nullptr,
                          bool pure_only = false) {
    // Demand-driven `DT_POOL` mask (`CP-138`): infer exact `DT_*` tables `sub` can read before
    // optimizing so `let pool = decl_pool()` never eagerly materializes unused Stage-2 tables.
    {
        uint64_t mask = 0;
        bool exact = true;
        bool uses_decls_text = false;
        function<void(Node *, bool)> scan = [&](Node *n, bool in_decl_rows) {
            if (!n || !exact) return;
            if (auto c = Is<Call>(n)) {
                if (!c->dispatch.empty() || c->fvbody) { exact = false; return; }
                if (c->spec && c->spec->sf) {
                    auto qn = c->spec->sf->qname;
                    if (c->spec->sf->cname == "gs_ct_decls" || qn == "comptime::decls" || qn == "decls")
                        uses_decls_text = true;
                    bool is_rows = (qn == "comptime::decl_rows" || qn == "decl_rows");
                    bool is_img = (!in_decl_rows && (qn == "comptime::decl_image" || qn == "decl_image" ||
                                                     c->spec->sf->cname == "gs_ct_table"));
                    if (is_rows || is_img) {
                        if (!c->args.empty()) {
                            if (auto il = Is<IntLit>(c->args[0]); il && il->val >= 0 && il->val < DT_COUNT) {
                                if (il->val > 0) mask |= (1ULL << il->val);
                            } else {
                                exact = false;
                            }
                        } else {
                            exact = false;
                        }
                    }
                }
            } else if (auto id = Is<Ident>(n); id && !in_decl_rows) {
                if (id->name == "decl_image" || id->name == "comptime::decl_image" ||
                    id->name == "decl_rows" || id->name == "comptime::decl_rows") {
                    exact = false;
                }
            }
            RunChildren(n, [&](Node *ch) {
                if (auto c = Is<Call>(n); c && ch == c->callee) return;
                scan(ch, in_decl_rows);
            });
        };
        for (auto sp : sub.fnspecs) {
            if (!sp || !sp->body || !sp->sf) continue;
            bool in_rows = (sp->sf->qname == "comptime::decl_rows" || sp->sf->qname == "decl_rows");
            scan(sp->body, in_rows);
            if (!exact) break;
        }
        if (mask & (1ULL << DT_FIELD_ACCESS)) mask |= (1ULL << DT_FIELD);
        if (mask & (1ULL << DT_CLAIM)) mask |= (1ULL << DT_FN);
        run.pool_hint_mask = exact ? mask : (~1ULL & ~((1ULL << DT_FIELD_ACCESS) | (1ULL << DT_CLAIM)));
        // Evaluate Stage-0 typed notes BEFORE starting this JIT process (never inside a JIT callback!).
        if (run.outer && (uses_decls_text || (run.pool_hint_mask & ((1ULL << DT_NOTE_VAL) | (1ULL << DT_NOTE_FIELD)))))
            run.outer->EnsureEvalNotes();
    }
    RunOptimizer(sub, 0);
    // Comptime `#run` always executes on the host TinyCC JIT: enforce host arch and pointer width
    // during JIT C emission so cross-compiling for WASM never corrupts host layout or blocks host `#run` threads!
    int saved_ptr_bits = sub.target.ptr_bits;
    string saved_arch = sub.target.arch;
    sub.target.ptr_bits = (int)(sizeof(void *) * 8);
    sub.target.arch = sub.target.host_arch;
    struct RestoreHostTarget {
        Ast &a; int pb; string arch;
        ~RestoreHostTarget() { a.target.ptr_bits = pb; a.target.arch = std::move(arch); }
    } restore_ht { sub, saved_ptr_bits, std::move(saved_arch) };
    auto stackcfg = StackConfigOf({});
    CodeGen cg(sub, RuntimeFileText("runtime_ext.h"), false, false, false, stackcfg.maxstacks,
               false, false, false, /*_slim_ext=*/true);
    if (on_pre_error) {
        if (!NativePackagesUsed(sub, cg.usedexterns).empty())
            on_pre_error("a #run program cannot use a package with a native part yet");
        if (cg.usesthreads && !cg.fromids.empty())
            on_pre_error("a #run program cannot combine threads with long-distance `return ... from` on TinyCC");
    }
    auto program = AssembleC(cg, vpath, {}, {}, true, true);
    auto jit = CompileJit(program, JitLibPath(DirOf(exe)), {}, false, pure_only);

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
            string raw = (s && n > 0) ? string((const char *)s, (size_t)n) : string();
            auto path = CanonicalComptimePath(raw);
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
        auto &tbl = r.shared_tables ? *r.shared_tables : r.tables;
        EnsureDeclTables(*r.outer, tbl, r.purity, ~1ULL, true, false);
        if (!r.shared_tables && r.decls.empty()) r.decls = tbl.text;
        r.usedecls = true;
        r.used_full_decls = true;
        const auto &txt = r.shared_tables ? r.shared_tables->text : r.decls;
        *n = (int64_t)txt.size();
        return txt.data();
    };
    hooks.table = [](int64_t which, int64_t *n) -> const char * {
        auto &r = *ComptimeRun::current;
        lock_guard<mutex> lk(r.mu);
        if (which < 0 || which >= DT_COUNT) return nullptr;
        auto &tbl = r.shared_tables ? *r.shared_tables : r.tables;
        // `decl_pool()` snapshots `tab[DT_POOL]` upfront before per-table calls, so materialize
        // all stage-available tables except lazy `DT_FIELD_ACCESS` (whose owner/field names reuse
        // `DT_FIELD`'s interned pool spans with 0 bytes appended, keeping `DT_FIELD_ACCESS` 0 ms when unused!).
        if (which == DT_POOL) EnsureDeclTables(*r.outer, tbl, r.purity, r.pool_hint_mask, false, false);
        else if (which == DT_FIELD_ACCESS) EnsureDeclTables(*r.outer, tbl, r.purity, (1ULL << DT_FIELD) | (1ULL << DT_FIELD_ACCESS), false, false);
        else if (which == DT_CLAIM) EnsureDeclTables(*r.outer, tbl, r.purity, (1ULL << DT_FN) | (1ULL << DT_CLAIM), false, false);
        else EnsureDeclTables(*r.outer, tbl, r.purity, (1ULL << which), false, false);
        r.usedecls = true;
        if (which > 0) r.tables_used_mask |= (1ULL << which);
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

struct ComptimeModHeader {
    string ns;
    vector<string> root_syms;    // `fn/struct/enum/const/let/var/type ::<sym>` or `<other_ns>::<sym>`
    vector<string> direct_imps;  // direct `import` leaf names (for umbrella re-export retention)
};

// Shared lexical helpers for `ScopeComptimeImports`: skips whitespace, `//`, nested `/* */`.
inline void CtSkipWsComment(string_view s, size_t &i) {
    size_t n = s.size();
    while (i < n) {
        if (isspace((unsigned char)s[i])) { i++; continue; }
        if (i + 1 < n && s[i] == '/' && s[i + 1] == '/') {
            i += 2; while (i < n && s[i] != '\n') i++; continue;
        }
        if (i + 1 < n && s[i] == '/' && s[i + 1] == '*') {
            i += 2; int d = 1;
            while (i + 1 < n && d > 0) {
                if (s[i] == '/' && s[i + 1] == '*') { d++; i += 2; }
                else if (s[i] == '*' && s[i + 1] == '/') { d--; i += 2; }
                else i++;
            }
            continue;
        }
        break;
    }
}

// Skips `"""..."""` raw strings (no backslash escapes), `'...'`, and `"..."` (optionally scanning
// `${...}` interpolation holes for identifiers via `on_hole`).
inline void CtSkipString(string_view s, size_t &i,
                         const function<void(string_view)> &on_hole = nullptr) {
    size_t n = s.size();
    if (i + 2 < n && s[i] == '"' && s[i + 1] == '"' && s[i + 2] == '"') {
        i += 3;
        while (i + 2 < n && !(s[i] == '"' && s[i + 1] == '"' && s[i + 2] == '"')) i++;
        i = (i + 2 < n) ? i + 3 : n;
        return;
    }
    char q = s[i++];
    while (i < n && s[i] != q) {
        if (s[i] == '\\' && i + 1 < n) { i += 2; continue; }
        if (q == '"' && i + 1 < n && s[i] == '$' && s[i + 1] == '{') {
            i += 2;
            size_t hst = i;
            int depth = 1;
            while (i < n && depth > 0) {
                if (s[i] == '"' || s[i] == '\'') { CtSkipString(s, i, nullptr); continue; }
                if (s[i] == '/' && i + 1 < n && (s[i + 1] == '/' || s[i + 1] == '*')) {
                    CtSkipWsComment(s, i);
                    continue;
                }
                if (s[i] == '{') depth++;
                else if (s[i] == '}') { if (--depth == 0) break; }
                i++;
            }
            if (on_hole) on_hole(s.substr(hst, i - hst));
            if (i < n && s[i] == '}') i++;
            continue;
        }
        i++;
    }
    if (i < n) i++;
}

inline ComptimeModHeader ParseComptimeModHeader(string_view src) {
    ComptimeModHeader mh;
    size_t i = 0, n = src.size();
    auto read_id = [&]() -> string_view {
        size_t st = i;
        while (i < n && (isalnum((unsigned char)src[i]) || src[i] == '_')) i++;
        return src.substr(st, i - st);
    };
    int paren = 0;
    while (i < n) {
        CtSkipWsComment(src, i);
        if (i >= n) break;
        if (src[i] == '"' || src[i] == '\'') { CtSkipString(src, i); continue; }
        if (src[i] == '(' || src[i] == '[') { paren++; i++; continue; }
        if (src[i] == ')' || src[i] == ']') { if (paren > 0) paren--; i++; continue; }
        if (isalpha((unsigned char)src[i]) || src[i] == '_') {
            string_view kw = read_id();
            if (paren != 0) continue;
            if (kw == "namespace" && mh.ns.empty()) {
                CtSkipWsComment(src, i);
                string_view nm = read_id();
                CtSkipWsComment(src, i);
                if (!nm.empty() && i < n && src[i] == ';') mh.ns.assign(nm);
            } else if (kw == "import") {
                // Collect direct imported module leaf names (handles `import a, b.c;` and `from`).
                while (i < n) {
                    CtSkipWsComment(src, i);
                    if (i < n && src[i] == '.') i++;
                    string_view leaf;
                    while (i < n) {
                        string_view seg = read_id();
                        if (!seg.empty()) leaf = seg;
                        if (i < n && src[i] == '.') { i++; continue; }
                        break;
                    }
                    if (!leaf.empty() && leaf != "std" && leaf != "comptime")
                        mh.direct_imps.emplace_back(leaf);
                    CtSkipWsComment(src, i);
                    if (i < n && src[i] == ',') { i++; continue; }
                    while (i < n && src[i] != ';' && src[i] != '\n') {
                        if (src[i] == '"' || src[i] == '\'') CtSkipString(src, i);
                        else i++;
                    }
                    if (i < n && src[i] == ';') i++;
                    break;
                }
            } else if (kw == "fn" || kw == "struct" || kw == "enum" ||
                       kw == "const" || kw == "let" || kw == "var" || kw == "type") {
                CtSkipWsComment(src, i);
                if (i + 1 < n && src[i] == ':' && src[i + 1] == ':') {
                    i += 2;
                    CtSkipWsComment(src, i);
                    string_view sym = read_id();
                    if (!sym.empty()) mh.root_syms.emplace_back(sym);
                } else {
                    string_view first = read_id();
                    CtSkipWsComment(src, i);
                    if (!first.empty() && i + 1 < n && src[i] == ':' && src[i + 1] == ':') {
                        i += 2;
                        CtSkipWsComment(src, i);
                        string_view sym = read_id();
                        CtSkipWsComment(src, i);
                        bool is_val_decl = (kw == "const" || kw == "let" || kw == "var" || kw == "type");
                        // Exclude `-> const ns::Type&` return types: only record cross-ns `const/let/var/type` when followed by `:` or `=`.
                        if (!sym.empty() && (!is_val_decl || (i < n && (src[i] == '=' || src[i] == ':'))))
                            mh.root_syms.emplace_back(first);
                    }
                }
            }
            continue;
        }
        i++;
    }
    return mh;
}

// Scopes `#run` / `#check #run` imports to modules transitively needed by `call` + `declared`
// (`CP-155`): drops unrelated namespaced host imports (such as `tcp`, `tls_crypto`, `s3`) so
// mixed-network files can run `#insert #run law::emit_proofs()` without pulling native packages
// into TinyCC or invalidating CAS keys on unrelated runtime edits.
inline string ScopeComptimeImports(const string &all_imports, const string &call,
                                   const string &declared, const string &dir,
                                   const string &origin,
                                   const vector<string> &stdlibdirs, const string &exedir,
                                   const Ast *outer,
                                   unordered_map<string, ComptimeModHeader> *hdr_cache = nullptr) {
    if (all_imports.empty()) return all_imports;
    unordered_set<string> used_idents;
    function<void(string_view)> collect_idents = [&](string_view s) {
        size_t i = 0, n = s.size();
        while (i < n) {
            CtSkipWsComment(s, i);
            if (i >= n) break;
            if (s[i] == '"' || s[i] == '\'') { CtSkipString(s, i, collect_idents); continue; }
            if (isalpha((unsigned char)s[i]) || s[i] == '_') {
                size_t st = i;
                while (i < n && (isalnum((unsigned char)s[i]) || s[i] == '_')) i++;
                used_idents.emplace(s.substr(st, i - st));
                continue;
            }
            i++;
        }
    };
    collect_idents(call);
    collect_idents(declared);
    if (outer) {
        for (auto &al : outer->nsaliases) {
            if (used_idents.count(string(al.name))) used_idents.emplace(al.target);
        }
    }

    const string norm_origin = origin.empty() ? string() : ForwardSlashes(AbsolutePath(origin));

    auto locate_mod_file = [&](string_view mod_spec, string_view from_src, string_view leaf,
                               bool &is_std) -> string {
        is_std = false;
        string rel(mod_spec);
        bool is_rel = !rel.empty() && rel[0] == '.';
        if (is_rel) rel.erase(0, 1);
        for (char &c : rel) if (c == '.') c = '/';
        if (!from_src.empty()) {
            filesystem::path fp(from_src);
            string base = fp.is_absolute() ? fp.generic_string() : cat(dir, from_src);
            if (!base.empty() && base.back() != '/' && base.back() != '\\') base += '/';
            for (auto &cand : { cat(base, rel, ".goose"), cat(base, leaf, ".goose"),
                                cat(base, "src/", leaf, ".goose") }) {
                if (FileExists(cand)) return cand;
            }
            return {};
        }
        {
            string cand = cat(dir, rel, ".goose");
            if (FileExists(cand)) {
                string abs_c = AbsolutePath(cand);
                if (is_rel || norm_origin.empty() || ForwardSlashes(abs_c) != norm_origin) {
                    is_std = IsPathUnderStdlibDirs(abs_c, stdlibdirs, exedir);
                    return cand;
                }
            }
        }
        if (!is_rel) {
            for (auto &sd : stdlibdirs) {
                string cand = cat(sd, "/", rel, ".goose");
                if (FileExists(cand)) { is_std = true; return cand; }
            }
            if (!exedir.empty()) {
                string cand = cat(exedir, "stdlib/", rel, ".goose");
                if (FileExists(cand)) { is_std = true; return cand; }
            }
            auto slash = rel.find('/');
            string first = slash == string::npos ? rel : rel.substr(0, slash);
            string rest = slash == string::npos ? rel : rel.substr(slash + 1);
            if (auto *be = BlessedLookup(first)) {
                if (auto *bi = BuiltinLookup(be->package)) {
                    string cand = cat(BuiltinSrcDir(*bi, exedir), rest, ".goose");
                    if (FileExists(cand)) return cand;
                }
                string bsrc = be->source;
                if (bsrc.rfind("./", 0) == 0) bsrc.erase(0, 2);
                vector<string> roots;
                for (auto &sd : stdlibdirs) {
                    auto p = filesystem::path(sd).lexically_normal();
                    if (p.filename().empty()) p = p.parent_path();
                    roots.push_back(p.parent_path().generic_string());
                }
                if (!exedir.empty()) {
                    roots.push_back(exedir);
                    roots.push_back(cat(exedir, "../"));
                }
                roots.push_back("");
                for (auto &rt : roots) {
                    string base = rt.empty() ? bsrc : cat(rt, rt.back() == '/' ? "" : "/", bsrc);
                    string cand = cat(base, "/", rest, ".goose");
                    if (FileExists(cand)) return cand;
                }
            }
        }
        return {};
    };

    struct SharedHdrEntry {
        int64_t mtime_ns = 0;
        uint64_t fsize = 0;
        ComptimeModHeader hdr;
    };
    static mutex shared_hdr_mu;
    static unordered_map<string, SharedHdrEntry> shared_hdr_cache;

    auto get_header = [&](const string &fpath, bool is_std, ComptimeModHeader &out_mh) -> bool {
        if (hdr_cache) {
            if (auto it = hdr_cache->find(fpath); it != hdr_cache->end()) {
                out_mh = it->second;
                return true;
            }
        }
        string abs_f = is_std ? AbsolutePath(fpath) : string();
        std::error_code sec1, sec2;
        uint64_t fsz = 0;
        int64_t mt_ns = 0;
        bool have_stat = false;
        if (is_std) {
            auto sz = filesystem::file_size(filesystem::path(abs_f), sec1);
            auto fmt = filesystem::last_write_time(filesystem::path(abs_f), sec2);
            have_stat = (!sec1 && !sec2);
            if (have_stat) {
                fsz = (uint64_t)sz;
                mt_ns = (int64_t)fmt.time_since_epoch().count();
                lock_guard<mutex> lk(shared_hdr_mu);
                auto it = shared_hdr_cache.find(abs_f);
                if (it != shared_hdr_cache.end() && it->second.mtime_ns == mt_ns && it->second.fsize == fsz) {
                    out_mh = it->second.hdr;
                    if (hdr_cache) hdr_cache->emplace(fpath, out_mh);
                    return true;
                }
            }
        }
        string src_buf;
        string_view src_sv;
        if (is_std) {
            if (auto ce = StdlibFileCache::Instance().Get(abs_f, false)) src_sv = *ce->bytes;
        }
        if (src_sv.empty()) {
            if (!LoadFile(fpath, src_buf)) return false;
            src_sv = src_buf;
        }
        out_mh = ParseComptimeModHeader(src_sv);
        if (is_std && have_stat) {
            lock_guard<mutex> lk(shared_hdr_mu);
            shared_hdr_cache[abs_f] = SharedHdrEntry { mt_ns, fsz, out_mh };
        }
        if (hdr_cache) hdr_cache->emplace(fpath, out_mh);
        return true;
    };

    struct ParsedImp {
        string_view line;
        string_view body;
        string_view from_src;
        string_view first;
        string_view leaf;
        bool is_import = false;
        bool is_alias = false;
        string_view alias_name;
        string_view alias_target;
        bool keep = false;
        bool parsed_hdr = false;
        ComptimeModHeader hdr;
    };
    vector<ParsedImp> imps;
    size_t pos = 0;
    while (pos < all_imports.size()) {
        auto nl = all_imports.find('\n', pos);
        if (nl == string::npos) nl = all_imports.size();
        string_view line(all_imports.data() + pos, nl - pos);
        pos = nl < all_imports.size() ? nl + 1 : nl;
        string_view t = line;
        while (!t.empty() && (t.front() == ' ' || t.front() == '\t' || t.front() == '\r')) t.remove_prefix(1);
        while (!t.empty() && (t.back() == ' ' || t.back() == '\t' || t.back() == '\r')) t.remove_suffix(1);
        if (t.empty()) continue;
        ParsedImp pi;
        pi.line = line;
        if (t.rfind("namespace ", 0) == 0) {
            auto eq = t.find('=');
            auto semi = t.find(';');
            if (eq != string_view::npos) {
                auto lhs = t.substr(10, eq - 10);
                auto rhs = semi == string_view::npos ? t.substr(eq + 1) : t.substr(eq + 1, semi - (eq + 1));
                while (!lhs.empty() && isspace((unsigned char)lhs.front())) lhs.remove_prefix(1);
                while (!lhs.empty() && isspace((unsigned char)lhs.back())) lhs.remove_suffix(1);
                while (!rhs.empty() && isspace((unsigned char)rhs.front())) rhs.remove_prefix(1);
                while (!rhs.empty() && isspace((unsigned char)rhs.back())) rhs.remove_suffix(1);
                pi.is_alias = true;
                pi.alias_name = lhs;
                pi.alias_target = rhs;
                if (used_idents.count(string(lhs))) {
                    pi.keep = true;
                    auto last_cc = rhs.rfind("::");
                    auto leaf_t = last_cc == string_view::npos ? rhs : rhs.substr(last_cc + 2);
                    if (!leaf_t.empty()) used_idents.insert(string(leaf_t));
                    auto first_cc = rhs.find("::");
                    if (first_cc != string_view::npos) used_idents.insert(string(rhs.substr(0, first_cc)));
                }
                imps.push_back(std::move(pi));
                continue;
            }
            pi.keep = true;
            imps.push_back(std::move(pi));
            continue;
        }
        if (t.rfind("import ", 0) != 0) {
            pi.keep = true;
            imps.push_back(std::move(pi));
            continue;
        }
        pi.is_import = true;
        auto semi = t.find(';');
        auto body = semi == string_view::npos ? t.substr(7) : t.substr(7, semi - 7);
        if (auto fr = body.find(" from "); fr != string_view::npos) {
            auto rhs = body.substr(fr + 6);
            body = body.substr(0, fr);
            auto q1 = rhs.find('"');
            auto q2 = q1 != string_view::npos ? rhs.find('"', q1 + 1) : string_view::npos;
            if (q1 != string_view::npos && q2 != string_view::npos) pi.from_src = rhs.substr(q1 + 1, q2 - q1 - 1);
        }
        while (!body.empty() && isspace((unsigned char)body.front())) body.remove_prefix(1);
        while (!body.empty() && isspace((unsigned char)body.back())) body.remove_suffix(1);
        pi.body = body;
        auto first_dot = body.find('.');
        pi.first = first_dot == string_view::npos ? body : body.substr(0, first_dot);
        auto last_dot = body.rfind('.');
        pi.leaf = last_dot == string_view::npos ? body : body.substr(last_dot + 1);
        if (pi.leaf.empty() || pi.leaf == "std" || pi.leaf == "comptime" ||
            used_idents.count(string(pi.leaf))) {
            pi.keep = true;
        }
        imps.push_back(std::move(pi));
    }

    // Pass 0.5: Re-check imports against any namespace alias targets added after `import` lines.
    for (auto &pi : imps) {
        if (pi.is_import && !pi.keep && !pi.leaf.empty() && used_idents.count(string(pi.leaf)))
            pi.keep = true;
    }

    // Pass 1: inspect unkept imports for unnamespaced modules, matching namespace, or exact root `::` exports.
    unordered_set<string> kept_leaves;
    for (auto &pi : imps) {
        if (!pi.is_import) continue;
        if (pi.keep) {
            if (!pi.leaf.empty()) kept_leaves.emplace(pi.leaf);
            continue;
        }
        bool is_std = false;
        string fpath = locate_mod_file(pi.body, pi.from_src, pi.leaf, is_std);
        if (fpath.empty()) {
            // Remote blessed package (e.g. physics/gfx/audio/ui) not referenced by call -> drop cleanly!
            auto *be = BlessedLookup(string(pi.first));
            if (be && be->ref != "local" && !used_idents.count(be->package) && !used_idents.count(string(pi.first)))
                continue;
            pi.keep = true;
            if (!pi.leaf.empty()) kept_leaves.emplace(pi.leaf);
            continue;
        }
        if (!get_header(fpath, is_std, pi.hdr)) {
            pi.keep = true;
            if (!pi.leaf.empty()) kept_leaves.emplace(pi.leaf);
            continue;
        }
        pi.parsed_hdr = true;
        bool need = pi.hdr.ns.empty() || used_idents.count(pi.hdr.ns);
        if (!need) {
            for (auto &sym : pi.hdr.root_syms) {
                if (used_idents.count(sym)) { need = true; break; }
            }
        }
        if (need) {
            pi.keep = true;
            kept_leaves.emplace(pi.leaf);
            if (!pi.hdr.ns.empty()) kept_leaves.emplace(pi.hdr.ns);
        }
    }

    // Pass 2: retain umbrella re-export modules (e.g. `import gfork_cluster;` supplying `gfork_vsr`)
    // when a direct sub-import matches `used_idents` and is not already satisfied by another kept import,
    // plus any `import <pkg> from ...;` whose `<pkg>` is needed by a kept `<pkg>.<sub>` sibling import!
    for (auto &pi : imps) {
        if (pi.keep || !pi.parsed_hdr) continue;
        for (auto &sub : pi.hdr.direct_imps) {
            if (used_idents.count(sub) && !kept_leaves.count(sub)) {
                pi.keep = true;
                kept_leaves.emplace(pi.leaf);
                break;
            }
        }
    }
    unordered_set<string> kept_pkg_roots;
    for (auto &pi : imps) {
        if (pi.keep && pi.is_import && pi.body.find('.') != string_view::npos && !pi.first.empty())
            kept_pkg_roots.emplace(pi.first);
    }
    for (auto &pi : imps) {
        if (!pi.keep && pi.is_import && !pi.from_src.empty() && kept_pkg_roots.count(string(pi.first)))
            pi.keep = true;
    }

    string out;
    out.reserve(all_imports.size());
    for (auto &pi : imps) {
        if (pi.keep) Append(out, pi.line, "\n");
    }
    return out;
}

static bool MentionsIdent(string_view hay, string_view ident) {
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
}

// Reads a file's authoritative `namespace <ident>;` header directive (which Goose requires
// before all declarations) directly from `ast.sources[target_fi]`. Returns `""` if none.
static string ExtractFileNamespace(const Ast &ast, int target_fi) {
    if (target_fi < 0 || (size_t)target_fi >= ast.sources.size() || !ast.sources[target_fi].second) return {};
    string_view src = *ast.sources[target_fi].second;
    size_t i = 0, n = src.size();
    auto read_id = [&]() -> string_view {
        size_t s = i;
        while (i < n && (isalnum((unsigned char)src[i]) || src[i] == '_')) i++;
        return src.substr(s, i - s);
    };
    auto skip_stmt = [&]() {
        while (i < n) {
            CtSkipWsComment(src, i);
            if (i >= n) return;
            if (src[i] == '"' || src[i] == '\'') { CtSkipString(src, i); continue; }
            if (src[i] == ';') { i++; return; }
            i++;
        }
    };
    while (i < n) {
        CtSkipWsComment(src, i);
        if (i >= n) break;
        if (src[i] == '#') {
            i++;
            CtSkipWsComment(src, i);
            auto kw = read_id();
            if (kw == "import" || kw == "platform") { skip_stmt(); continue; }
            break;
        }
        if (!isalpha((unsigned char)src[i]) && src[i] != '_') break;
        auto kw = read_id();
        if (kw == "import") { skip_stmt(); continue; }
        if (kw == "namespace") {
            CtSkipWsComment(src, i);
            auto nm = read_id();
            CtSkipWsComment(src, i);
            if (!nm.empty() && i < n && src[i] == ';') return string(nm);
            // `namespace alias = target;` — skip and continue scanning header.
            skip_stmt();
            continue;
        }
        break;
    }
    return {};
}

static inline string ComptimeEntryQName(string_view file_ns) {
    return file_ns.empty() ? string("main") : cat(file_ns, "::__ct_run_entry");
}

static string BuildComptimeSource(string_view imports, string_view file_ns, string_view declared,
                                  string_view local_decls, string_view body_stmts) {
    string out;
    Append(out, imports, "\n");
    if (!file_ns.empty()) Append(out, "namespace ", file_ns, ";\n");
    Append(out, declared, local_decls);
    if (file_ns.empty()) {
        Append(out, "fn main() {\n", body_stmts, "}\n");
    } else {
        Append(out, "fn __ct_run_entry() {\n", body_stmts, "}\nfn ::main() {\n    ",
               file_ns, "::__ct_run_entry();\n}\n");
    }
    return out;
}

// Dumps pure fns, consts, and types from `origin_fileidx` transitively referenced by `seeds`.
// Used by `#run`, auto-baked `const X = pure_fn(...)`, and Stage-0 typed note evaluation.
static string DumpSameFilePureDecls(const Ast &ast, int origin_fileidx, const vector<string> &seeds,
                                    const set<pair<int, int>> &skip_vd_lines = {},
                                    vector<string> *out_chunks = nullptr,
                                    bool strip_file_ns = true,
                                    string *out_file_ns = nullptr) {
    if (out_file_ns) out_file_ns->clear();
    if (origin_fileidx < 0 || seeds.empty()) return {};
    auto origin_of = [&](int fi) {
        int seen = 0;
        for (auto it = ast.runsites.find(fi); it != ast.runsites.end() && seen++ < 32; it = ast.runsites.find(fi))
            fi = it->second.fileidx;
        return fi;
    };
    int target_fi = origin_of(origin_fileidx);
    string file_ns = (strip_file_ns || out_file_ns) ? ExtractFileNamespace(ast, target_fi) : string();
    if (out_file_ns) *out_file_ns = file_ns;
    auto extract_ns = [&](string_view qn, string_view nm) -> string_view {
        if (qn.size() > nm.size() + 2 && qn.compare(qn.size() - nm.size(), nm.size(), nm) == 0 &&
            qn[qn.size() - nm.size() - 1] == ':' && qn[qn.size() - nm.size() - 2] == ':')
            return qn.substr(0, qn.size() - nm.size() - 2);
        return {};
    };
    auto rewrite_qname = [&](string_view qn, string_view nm, string &tmp_buf) -> string_view {
        if (!strip_file_ns) return qn;
        auto dns = extract_ns(qn, nm);
        if (dns == file_ns) return nm;
        if (!file_ns.empty() && dns.empty() && qn == nm) {
            tmp_buf = cat("::", nm);
            return tmp_buf;
        }
        return qn;
    };
    auto dump_decl = [&](Node *d) {
        string t;
        string tmp_qn;
        auto dump_named = [&](auto *obj) {
            auto saved = std::move(obj->notes);
            auto sq = obj->qname;
            obj->qname = rewrite_qname(sq, obj->name, tmp_qn);
            d->Dump(t, 0);
            obj->qname = sq;
            obj->notes = std::move(saved);
            t += "\n";
        };
        if (auto fd = Is<FnDecl>(d)) dump_named(fd->sf);
        else if (auto sd = Is<StructDecl>(d)) dump_named(sd->st);
        else if (auto ed = Is<EnumDecl>(d)) dump_named(ed->en);
        else if (auto ad = Is<AliasDecl>(d)) dump_named(ad->al);
        else if (auto vd = Is<VarDecl>(d)) {
            auto saved = std::move(vd->notes);
            auto sns = vd->ns;
            vector<string_view> orig_names;
            vector<string> root_bufs;
            if (strip_file_ns && sns == file_ns) {
                vd->ns = {};
            } else if (strip_file_ns && !file_ns.empty() && sns.empty() && !vd->names.empty()) {
                orig_names = vd->names;
                root_bufs.reserve(vd->names.size());
                for (auto &nm : vd->names) {
                    root_bufs.push_back(cat("::", nm));
                    nm = root_bufs.back();
                }
            }
            d->Dump(t, 0);
            if (!orig_names.empty()) vd->names = std::move(orig_names);
            vd->ns = sns;
            vd->notes = std::move(saved);
            t += ";\n";
        }
        return t;
    };
    struct RootDecl { Node *node; vector<string_view> names; string text; bool keep = false; };
    vector<RootDecl> rdecls;
    for (auto d : ast.topdecls) {
        if (origin_of(d->line.fileidx) != target_fi) continue;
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
            if (skip_vd_lines.count({ d->line.fileidx, d->line.line })) continue;
            rdecls.push_back({ d, vd->names, {}, false });
        }
    }
    vector<string> chunks = seeds;
    for (size_t ci = 0; ci < chunks.size(); ci++) {
        for (auto &rd : rdecls) {
            if (rd.keep) continue;
            bool hit = false;
            for (auto nm : rd.names) if (MentionsIdent(chunks[ci], nm)) { hit = true; break; }
            if (hit) {
                string txt = dump_decl(rd.node);
                if (Is<VarDecl>(rd.node) &&
                    (txt.find("#run") != string::npos || txt.find("__baked(") != string::npos))
                    continue;
                rd.keep = true;
                rd.text = std::move(txt);
                chunks.push_back(rd.text);
            }
        }
    }
    string out;
    for (auto &rd : rdecls) if (rd.keep) out += rd.text;
    if (out_chunks) *out_chunks = std::move(chunks);
    return out;
}

// The text the #run `rq` emits, called by the parser with the file's name for it in
// `name`, which a dump may change. Throws a CompileError with what went wrong.
string RunComptime(Ast::ComptimeRequest &rq, string &name, const ComptimeEnv &env) {
    auto t0 = chrono::steady_clock::now();
    auto dir = DirOf(rq.origin);
    auto vpath = cat(dir, PathStem(rq.file), "#run", rq.nth, ".goose");
    auto inp = ResolveComptimeInputs(rq, vpath, true, &env.overlay);
    auto in_allowed_dir = [&](const string &p) -> bool {
        for (auto &d : inp.alloweddirs)
            if (p.size() >= d.size() && p.compare(0, d.size(), d) == 0) return true;
        return false;
    };
    string file_ns;
    const string local_decls = (!rq.internal && env.outer)
        ? DumpSameFilePureDecls(*env.outer, rq.line.fileidx, { rq.call },
                                { { rq.line.fileidx, rq.line.line } }, nullptr, true, &file_ns)
        : string {};
    string scope_seed = local_decls.empty() ? inp.declared : cat(inp.declared, "\n", local_decls);
    if (!file_ns.empty()) Append(scope_seed, "\n", file_ns);
    const string scoped_imports = (rq.internal || (bool)env.overlay)
        ? rq.imports
        : ScopeComptimeImports(rq.imports, rq.call, scope_seed,
                               dir, rq.origin, env.stdlibdirs, DirOf(env.exe), env.outer);
    const string body_stmt = cat("    ", rq.value ? "__ct_bake(" : "", rq.call, rq.value ? ")" : "", ";\n");
    // A value's program hands its bytes over (B_CT_BAKE) where the text's emits its text.
    // `vtext_fast` omits `inp.declared` (whose `#import_file` targets are already content-hashed
    // in `inp.filehashes`) so warm CAS hits stay on the fast lex-hash path instead of re-parsing!
    auto vtext_fast = BuildComptimeSource(scoped_imports, file_ns, {}, local_decls, body_stmt);
    auto vtext = BuildComptimeSource(scoped_imports, file_ns, inp.declared, local_decls, body_stmt);
    auto &tgt = env.outer->target;
    auto fail = [&](const string &what) {
        throw CompileError { cat(what, "\n  the program for `", rq.call, "`: ", vpath) };
    };
    string key_meta = cat("ct4\n", CompilerSemHash(), RuntimeVersion(),
                          tgt.os, '\0', tgt.arch, '\0', tgt.ptr_bits);
    if (env.steps > 0) Append(key_meta, '\0', "steps:", env.steps);
    for (auto &[file, hash] : inp.filehashes) Append(key_meta, '\0', file, ':', hash);
    if (!inp.declared.empty()) Append(key_meta, '\0', "decl:", ComptimeHashHex(inp.declared));

    string src_graph_hex;
    uint8_t target_mask = 0;
    bool lex_ok = !env.overlay && HashComptimeSourceGraphEx(vtext_fast, vpath, dir, env.stdlibdirs, DirOf(env.exe),
                                            src_graph_hex, &target_mask);
    unique_ptr<Ast> subp;
    auto parse_sub = [&]() -> Ast & {
        if (!subp) {
            subp = make_unique<Ast>();
            subp->cttick = true;
            subp->ctsteps = env.steps;
            subp->ctstackdepth = env.stack_depth;
            subp->target = tgt;
            if (!env.cacheonly) subp->sink = env.outer->sink;
            subp->comptime = env.outer->comptime;
            ParseProgram(*subp, vpath, env.stdlibdirs, DirOf(env.exe),
                         [&](const string &p) -> const string * { return p == vpath ? &vtext : nullptr; },
                         env.overlay);
            if (!subp->errors.empty()) fail("the program this #run runs has errors");
        }
        return *subp;
    };
    string key;
    if (lex_ok) {
        if (target_mask) Append(key_meta, '\0', "tm:", (int)target_mask, ':', BuildTargetSigForMask(tgt, target_mask));
        Blake3 b3;
        b3.Update(key_meta);
        b3.UpdateSep("lex:");
        b3.Update(src_graph_hex);
        key = b3.Hex();
    } else {
        auto &sub = parse_sub();
        for (auto &[file, text] : sub.sources) {
            if (text) target_mask |= SourceUsesBuildTargetMask(*text);
        }
        if (target_mask) Append(key_meta, '\0', "tm:", (int)target_mask, ':', BuildTargetSigForMask(tgt, target_mask));
        Blake3 b3;
        b3.Update(key_meta);
        for (auto &[file, text] : sub.sources) b3.UpdateSep(*text);
        key = b3.Hex();
    }
    string tgt_sig = BuildTargetSigForMask(tgt, target_mask);
    string abs_dir = ForwardSlashes(AbsolutePath(dir.empty() ? "." : dir));
    auto entry = cas::ObjectPath(cas::KeyHex("ct", key), "txt");
    auto site_key = cat(rq.file, "#", rq.nth);

    string text;
    auto cached = false, cachedpure = false, cachedpurelinked = false;
    vector<string> reads;   // The files the program opened, from the entry or the run.
    // An entry: its dependencies, one `hash path` line each, the text's `@size`, `---`, the text.
    // An entry whose text is not `@size` bytes long is a torn one, a miss.
    size_t size = 0;
    auto sized = false;
    if (string saved; LoadFile(entry, saved)) {
        auto pos = saved.find('\n');
        auto ok = pos != string::npos && saved.compare(0, pos, "goose-comptime 3") == 0;
        for (++pos; ok;) {
            auto eol = saved.find('\n', pos);
            if (eol == string::npos) { ok = false; break; }
            auto line = saved.substr(pos, eol - pos);
            pos = eol + 1;
            if (line == "---") break;
            // `@decls <hash>`: the program read the full declarations table.
            if (line.compare(0, 7, "@decls ") == 0) {
                ComptimeDecl dt;
                EnsureDeclTables(*env.outer, dt, nullptr, ~1ULL, true);
                ok = line.substr(7) == ComptimeHashHex(cat(dt.text, '\0', HashDeclTableSemantic(dt, ~1ULL)));
            } else if (line.compare(0, 12, "@decls_mask ") == 0) {
                auto sp = line.find(' ', 12);
                if (sp == string::npos) { ok = false; }
                else {
                    uint64_t mask = strtoull(line.substr(12, sp - 12).c_str(), nullptr, 16);
                    ComptimeDecl dt;
                    EnsureDeclTables(*env.outer, dt, nullptr, mask, false);
                    ok = line.substr(sp + 1) == HashDeclTableSemantic(dt, mask);
                }
            } else if (line == "@pure")
                cachedpure = true;
            else if (line == "@pure_linked")
                cachedpurelinked = true;
            else if (line.compare(0, 13, "@uses_target ") == 0)
                ok = (line.substr(13) == tgt_sig);
            else if (line.compare(0, 5, "@dir ") == 0)
                ok = (line.substr(5) == abs_dir);
            else if (line.compare(0, 7, "@value ") == 0)
                rq.type = line.substr(7);   // A value's type, as the program that made it spells it.
            else if (line.compare(0, 6, "@size ") == 0)
                sized = true, size = strtoull(line.c_str() + 6, nullptr, 10);
            else {
                ok = line.size() > 65 && ComptimeFileHash(line.substr(65), &env.overlay) == line.substr(0, 64);
                if (ok) reads.push_back(line.substr(65));
            }
        }
        bool need_pure_link = env.pureonly || rq.auto_pure;
        if (ok && sized && saved.size() - pos == size &&
            (!need_pure_link || (cachedpure && cachedpurelinked))) {
            text = saved.substr(pos);
            cached = true;
        }
    }
    auto pureprog = cachedpure;
    string impurewhy;
    if (!cached && env.cacheonly) {
        if (!rq.value && !rq.internal) {
            auto here = DirOf(rq.file);
            auto nested = here.size() > 19 && here.compare(here.size() - 19, 19, "comptime-generated/") == 0;
            auto ddir = !env.dumpdir.empty() ? env.dumpdir : nested ? here.substr(0, here.size() - 1) : cat(here, "comptime-generated");
            auto path = cat(ddir, "/", PathStem(rq.file), ".run", rq.nth, ".goose");
            if (env.stale_fallback) {
                auto it = env.stale_fallback->find(site_key);
                if (it != env.stale_fallback->end()) {
                    name = path;
                    return it->second;
                }
            }
            string disk;
            if (LoadFile(path, disk) && disk.rfind("// Written by the compiler:", 0) == 0) {
                name = path;
                if (env.stale_fallback) (*env.stale_fallback)[site_key] = disk;
                return disk;
            }
        }
        return "";   // Not run yet: no declarations from it, no error.
    }
    if (!cached) {
        auto &sub = parse_sub();
        SeedComptimeOverlaidFiles(sub, inp);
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
        const string entry_qname = ComptimeEntryQName(file_ns);
        for (auto sp : sub.fnspecs) {
            if (!sp->body || sp->sf->qname != entry_qname) continue;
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
        bool run_pure_only = env.pureonly || rq.auto_pure;
        auto code = RunComptimeJit(sub, run, vpath, env.exe, dir, env.steps, JIT_READ_TRACK, fail,
                                   run_pure_only);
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
        string saved = "goose-comptime 3\n";
        std::sort(run.reads.begin(), run.reads.end());
        run.reads.erase(std::unique(run.reads.begin(), run.reads.end()), run.reads.end());
        reads = run.reads;
        for (auto &path : run.reads) Append(saved, ComptimeFileHash(path, &env.overlay), " ", path, "\n");
        if (run.usedecls) {
            if (!run.used_full_decls && run.tables_used_mask != 0)
                Append(saved, "@decls_mask ", Hex64(run.tables_used_mask), " ",
                       HashDeclTableSemantic(run.tables, run.tables_used_mask), "\n");
            else
                Append(saved, "@decls ", ComptimeHashHex(cat(run.decls, '\0', HashDeclTableSemantic(run.tables, ~1ULL))), "\n");
        }
        if (pureprog) Append(saved, "@pure\n");
        else Append(saved, "@dir ", abs_dir, "\n");
        if (pureprog && run_pure_only) Append(saved, "@pure_linked\n");
        if (target_mask) Append(saved, "@uses_target ", tgt_sig, "\n");
        if (rq.value) Append(saved, "@value ", rq.type, "\n");
        Append(saved, "@size ", text.size(), "\n---\n", text);
        WriteFileAtomic(entry, saved);   // A cache that cannot be written is only slower.
    }
    // A hit says the same as the run did: the files read are in the entry. Reads of the
    // declared files are fine; the others are an error under --comptime-strict, and else
    // a warning, since a result that depends on files nothing declares is not covered by
    // the declarations.
    for (auto &raw_path : reads) {
        auto path = CanonicalComptimePath(raw_path);
        if (inp.declaredpaths.count(path) || in_allowed_dir(path)) continue;
        auto what = cat("the #run reads ", path, ", which no #import_file declares");
        if (env.strict) throw CompileError { cat(what, " (--comptime-strict)") };
        if (!env.cacheonly) env.outer->Warn(LocOf(rq.line), cat(what, "; --comptime-strict makes it an error"));
    }
    if (env.outer && !rq.internal) {
        env.outer->comptime_tcb.push_back({
            rq.value ? "run" : "insert", rq.call, rq.file, rq.line.line,
            false, pureprog, cached, reads
        });
    }
    if (!rq.value && !rq.internal) {
        // The text as compiled is a file beside the including file (or in --dump-comptime's
        // directory), under the name diagnostics, run-time aborts and a debugger's #line give.
        auto here = DirOf(rq.file);
        auto nested = here.size() > 19 && here.compare(here.size() - 19, 19, "comptime-generated/") == 0;
        auto ddir = !env.dumpdir.empty() ? env.dumpdir : nested ? here.substr(0, here.size() - 1) : cat(here, "comptime-generated");
        auto stem = PathStem(rq.file);
        auto fname = cat(stem, ".run", rq.nth, ".goose");
        auto path = cat(ddir, "/", fname);
        auto call = rq.call;
        for (auto &c : call) if (c == '\n' || c == '\r') c = ' ';
        auto content = cat("// Written by the compiler: the text of the #insert #run at ", rq.file, ":",
                           rq.line.line, "\n//     #run ", call, "\n// cache key ", key, ", ",
                           CompilerVersion(), ". Rewritten at every compile; edit the generator, not this.\n",
                           text);
        string old;
        if (env.cacheonly || (LoadFile(path, old) && old == content) || WriteFileAtomic(path, content))
            name = path;
        if (!env.cacheonly && env.outer) {
            env.outer->ct_written_gen[ddir].insert(fname);
            env.outer->ct_written_stems[ddir].insert(stem);
        }
        text = std::move(content);
        if (env.stale_fallback) (*env.stale_fallback)[site_key] = text;
    }
    if (env.stats) {
        (cached ? env.stats->hits : env.stats->runs)++;
        env.stats->pure += pureprog;
        env.stats->ms += chrono::duration<double, milli>(chrono::steady_clock::now() - t0).count();
        if (cached) RecordComptimeTrace(env.stats, env.trace, rq.call, 0.0, "cached");
    }
    return text;
}

inline string UnionImportLines(const vector<string> &srcs, const vector<size_t> &idxs) {
    set<string> seen;
    string out;
    for (auto idx : idxs) {
        const auto &s = srcs[idx];
        for (size_t pos = 0; pos < s.size(); ) {
            auto nl = s.find('\n', pos);
            if (nl == string::npos) nl = s.size();
            auto ln = s.substr(pos, nl - pos);
            pos = nl + 1;
            if (!ln.empty() && ln.back() == '\r') ln.pop_back();
            if (ln.empty()) continue;
            if (seen.insert(ln).second) { out += ln; out.push_back('\n'); }
        }
    }
    return out;
}

// The language server's directives: a result the compiler kept is spliced in, so the
// names it declares are known to the editor; one that was never run, or whose files
// changed, declares nothing. The editor runs no program.
// Batched single-JIT execution for `#run` value expressions (and automatic pure-const baking)
// sharing the same file/import context: 1 parse + 1 typecheck + 1 TinyCC compile instead of K.
void RunComptimeBatch(vector<Ast::BatchBakeItem> &items, const ComptimeEnv &env) {
    if (items.empty()) return;
    vector<ComptimeInputs> resolved(items.size());
    vector<string> scoped_imps(items.size());
    vector<string> local_decls(items.size());
    vector<string> item_file_ns(items.size());
    vector<string> cache_entries(items.size());
    unordered_map<string, ComptimeModHeader> hdr_cache;
    map<string, vector<size_t>> all_groups;
    for (size_t i = 0; i < items.size(); i++) {
        auto &it = items[i];
        auto dir = DirOf(it.rq.origin);
        auto vpath = cat(dir, PathStem(it.rq.file), "#run", it.rq.nth, ".goose");
        resolved[i] = ResolveComptimeInputs(it.rq, vpath, !it.rq.auto_pure, &env.overlay);
        if (!it.rq.internal && env.outer) {
            local_decls[i] = DumpSameFilePureDecls(*env.outer, it.rq.line.fileidx, { it.rq.call },
                                                   { { it.rq.line.fileidx, it.rq.line.line } },
                                                   nullptr, true, &item_file_ns[i]);
        }
        string scope_seed = local_decls[i].empty() ? resolved[i].declared
                                                   : cat(resolved[i].declared, "\n", local_decls[i]);
        if (!item_file_ns[i].empty()) Append(scope_seed, "\n", item_file_ns[i]);
        scoped_imps[i] = (it.rq.internal || (bool)env.overlay)
            ? it.rq.imports
            : ScopeComptimeImports(it.rq.imports, it.rq.call, scope_seed,
                                   dir, it.rq.origin, env.stdlibdirs, DirOf(env.exe), env.outer, &hdr_cache);
        string dirs_key;
        for (auto &ad : resolved[i].alloweddirs) Append(dirs_key, ad, '\x1e');
        auto gkey = cat(dir, "\x1f", resolved[i].declared, "\x1f",
                        dirs_key, "\x1f", it.rq.auto_pure ? "1" : "0");
        if (!local_decls[i].empty()) Append(gkey, "\x1fL:", it.rq.line.fileidx);
        if (!item_file_ns[i].empty()) Append(gkey, "\x1fNS:", item_file_ns[i]);
        all_groups[gkey].push_back(i);
    }

    for (auto &[gkey, all_grp] : all_groups) {
        bool is_auto = items[all_grp[0]].rq.auto_pure;
        auto &first = items[all_grp[0]];
        auto dir = DirOf(first.rq.origin);
        auto &tgt = env.outer->target;
        string abs_dir = ForwardSlashes(AbsolutePath(dir.empty() ? "." : dir));
        string base_meta = cat("ct4\n", CompilerSemHash(), RuntimeVersion(),
                               tgt.os, '\0', tgt.arch, '\0', tgt.ptr_bits);
        if (env.steps > 0) Append(base_meta, '\0', "steps:", env.steps);

        auto check_batch_reads = [&](const ComptimeInputs &inp, const vector<string> &reads,
                                     const Ast::ComptimeRequest &rq) {
            auto in_allowed = [&](const string &p) {
                for (auto &ad : inp.alloweddirs)
                    if (!ad.empty() && p.size() >= ad.size() && p.compare(0, ad.size(), ad) == 0) return true;
                return false;
            };
            for (auto &raw_path : reads) {
                auto path = CanonicalComptimePath(raw_path);
                if (inp.declaredpaths.count(path) || in_allowed(path)) continue;
                auto what = cat("the #run reads ", path, ", which no #import_file declares");
                if (env.strict) throw CompileError { cat(what, " (--comptime-strict)") };
                if (!env.cacheonly && !rq.auto_pure)
                    env.outer->Warn(LocOf(rq.line), cat(what, "; --comptime-strict makes it an error"));
            }
        };

        vector<size_t> grp;
        vector<uint8_t> item_target_mask(items.size(), 0);
        for (auto idx : all_grp) {
            auto &it = items[idx];
            auto vpath_i = cat(dir, PathStem(it.rq.file), "#run", it.rq.nth, ".goose");
            const string body_i = cat("    __ct_bake(", it.rq.call, ");\n");
            auto vtext_fast_i = BuildComptimeSource(scoped_imps[idx], item_file_ns[idx], {}, local_decls[idx], body_i);
            string src_graph_hex;
            uint8_t tm = 0;
            bool lex_ok = !env.overlay && HashComptimeSourceGraphEx(vtext_fast_i, vpath_i, dir, env.stdlibdirs, DirOf(env.exe),
                                                    src_graph_hex, &tm);
            string key_meta = base_meta;
            for (auto &[file, hash] : resolved[idx].filehashes) Append(key_meta, '\0', file, ':', hash);
            if (!resolved[idx].declared.empty()) Append(key_meta, '\0', "decl:", ComptimeHashHex(resolved[idx].declared));
            string item_sig;
            string key;
            if (lex_ok) {
                item_sig = BuildTargetSigForMask(tgt, tm);
                if (tm) Append(key_meta, '\0', "tm:", (int)tm, ':', item_sig);
                Blake3 b3;
                b3.Update(key_meta);
                b3.UpdateSep("lex:");
                b3.Update(src_graph_hex);
                key = b3.Hex();
            } else {
                auto vtext_i = BuildComptimeSource(scoped_imps[idx], item_file_ns[idx], resolved[idx].declared, local_decls[idx], body_i);
                Ast sub_i;
                sub_i.target = tgt;
                sub_i.sink = [](const Diagnostic &) {};
                ParseProgram(sub_i, vpath_i, env.stdlibdirs, DirOf(env.exe),
                             [&](const string &p) -> const string * { return p == vpath_i ? &vtext_i : nullptr; },
                             env.overlay);
                if (!sub_i.errors.empty()) {
                    if (!is_auto && !env.cacheonly) grp.push_back(idx);
                    continue;
                }
                for (auto &[_, txt] : sub_i.sources) if (txt) tm |= SourceUsesBuildTargetMask(*txt);
                item_sig = BuildTargetSigForMask(tgt, tm);
                if (tm) Append(key_meta, '\0', "tm:", (int)tm, ':', item_sig);
                Blake3 b3;
                b3.Update(key_meta);
                for (auto &[_, txt] : sub_i.sources) b3.UpdateSep(*txt);
                key = b3.Hex();
            }
            item_target_mask[idx] = tm;
            cache_entries[idx] = cas::ObjectPath(cas::KeyHex("ct", key), "txt");
            if (string saved; LoadFile(cache_entries[idx], saved)) {
                auto pos = saved.find('\n');
                bool ok = pos != string::npos && saved.compare(0, pos, "goose-comptime 3") == 0;
                bool sized = false, cachedpure = false, cachedpurelinked = false;
                size_t sz = 0;
                string ty;
                vector<string> cached_reads;
                for (++pos; ok;) {
                    auto eol = saved.find('\n', pos);
                    if (eol == string::npos) { ok = false; break; }
                    auto line = saved.substr(pos, eol - pos);
                    pos = eol + 1;
                    if (line == "---") break;
                    if (line.compare(0, 7, "@decls ") == 0) {
                        ComptimeDecl dt;
                        EnsureDeclTables(*env.outer, dt, nullptr, ~1ULL, true);
                        ok = line.substr(7) == ComptimeHashHex(cat(dt.text, '\0', HashDeclTableSemantic(dt, ~1ULL)));
                    } else if (line.compare(0, 12, "@decls_mask ") == 0) {
                        auto sp = line.find(' ', 12);
                        if (sp == string::npos) { ok = false; }
                        else {
                            uint64_t mask = strtoull(line.substr(12, sp - 12).c_str(), nullptr, 16);
                            ComptimeDecl dt;
                            EnsureDeclTables(*env.outer, dt, nullptr, mask, false);
                            ok = line.substr(sp + 1) == HashDeclTableSemantic(dt, mask);
                        }
                    } else if (line == "@pure") cachedpure = true;
                    else if (line == "@pure_linked") cachedpurelinked = true;
                    else if (line.compare(0, 13, "@uses_target ") == 0) ok = (line.substr(13) == item_sig);
                    else if (line.compare(0, 5, "@dir ") == 0) ok = (line.substr(5) == abs_dir);
                    else if (line.compare(0, 7, "@value ") == 0) ty = line.substr(7);
                    else if (line.compare(0, 6, "@size ") == 0) sized = true, sz = strtoull(line.c_str() + 6, nullptr, 10);
                    else {
                        ok = line.size() > 65 && ComptimeFileHash(line.substr(65), &env.overlay) == line.substr(0, 64);
                        if (ok) cached_reads.push_back(line.substr(65));
                    }
                }
                bool need_pure_link = env.pureonly || it.rq.auto_pure;
                if (ok && sized && !ty.empty() && saved.size() - pos == sz &&
                    (!need_pure_link || (cachedpure && cachedpurelinked))) {
                    check_batch_reads(resolved[idx], cached_reads, it.rq);
                    it.rq.type = ty;
                    it.bytes = saved.substr(pos);
                    it.ok = true;
                    if (env.outer && !it.rq.internal && !it.rq.auto_pure) {
                        env.outer->comptime_tcb.push_back({ "run", it.rq.call, it.rq.file, it.rq.line.line, false, cachedpure, true, cached_reads });
                    }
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
        string batch_imps = UnionImportLines(scoped_imps, grp);
        string batch_local;
        string grp_ns = item_file_ns[grp[0]];
        if (!local_decls[grp[0]].empty() && env.outer) {
            vector<string> grp_seeds;
            set<pair<int, int>> grp_skip;
            for (auto idx : grp) {
                grp_seeds.push_back(items[idx].rq.call);
                grp_skip.insert({ items[idx].rq.line.fileidx, items[idx].rq.line.line });
            }
            batch_local = DumpSameFilePureDecls(*env.outer, g0.rq.line.fileidx, grp_seeds, grp_skip,
                                                nullptr, true, &grp_ns);
        }
        string batch_body;
        for (auto idx : grp) Append(batch_body, "    __ct_bake(", items[idx].rq.call, ");\n");
        string vtext = BuildComptimeSource(batch_imps, grp_ns, resolved[grp[0]].declared, batch_local, batch_body);
        Ast sub;
        sub.cttick = true;
        sub.ctsteps = env.steps;
        sub.ctstackdepth = env.stack_depth;
        sub.target = env.outer->target;
        if (is_auto || grp.size() > 1) sub.sink = [](const Diagnostic &) {};
        else if (!env.cacheonly) sub.sink = env.outer->sink;
        sub.comptime = env.outer->comptime;
        ParseProgram(sub, vpath, env.stdlibdirs, DirOf(env.exe),
                     [&](const string &p) -> const string * { return p == vpath ? &vtext : nullptr; },
                     env.overlay);
        SeedComptimeOverlaidFiles(sub, resolved[grp[0]]);
        if (sub.errors.empty()) ResolveTypeNames(sub);
        if (sub.errors.empty()) TypeCheckProgram(sub, false, false, true);
        Purity pu(sub);
        bool pureprog = false;
        const string entry_qname = ComptimeEntryQName(grp_ns);
        if (sub.errors.empty()) {
            pu.comptimeok = true;
            pu.Run();
            pureprog = sub.errors.empty();
            for (auto sp : sub.fnspecs) {
                if (!sp->body || sp->sf->qname != entry_qname) continue;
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
        bool batch_pure_only = env.pureonly || is_auto;
        int code = -1;
        try {
            code = RunComptimeJit(sub, run, vpath, env.exe, dir, env.steps, JIT_READ_TRACK,
                                  nullptr, batch_pure_only);
        } catch (const CompileError &) {
            retry_each();
            continue;
        }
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
            check_batch_reads(resolved[idx], run.reads, it.rq);
            it.rq.type.clear();
            sub.baketypes[k]->Dump(it.rq.type);
            it.bytes = std::move(run.slots[k]);
            it.ok = true;
            string saved = "goose-comptime 3\n";
            for (auto &path : run.reads) Append(saved, ComptimeFileHash(path, &env.overlay), " ", path, "\n");
            if (run.usedecls) {
                if (!run.used_full_decls && run.tables_used_mask != 0)
                    Append(saved, "@decls_mask ", Hex64(run.tables_used_mask), " ",
                           HashDeclTableSemantic(run.tables, run.tables_used_mask), "\n");
                else
                    Append(saved, "@decls ", ComptimeHashHex(cat(run.decls, '\0', HashDeclTableSemantic(run.tables, ~1ULL))), "\n");
            }
            if (pureprog) Append(saved, "@pure\n");
            else Append(saved, "@dir ", abs_dir, "\n");
            if (pureprog && batch_pure_only) Append(saved, "@pure_linked\n");
            if (item_target_mask[idx]) Append(saved, "@uses_target ", BuildTargetSigForMask(tgt, item_target_mask[idx]), "\n");
            Append(saved, "@value ", it.rq.type, "\n@size ", it.bytes.size(), "\n---\n", it.bytes);
            if (!cache_entries[idx].empty()) WriteFileAtomic(cache_entries[idx], saved);
            if (env.outer && !it.rq.internal && !it.rq.auto_pure) {
                env.outer->comptime_tcb.push_back({ "run", it.rq.call, it.rq.file, it.rq.line.line, false, pureprog, false, run.reads });
            }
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
void EvaluateComptimeNotes(Ast &ast, const ComptimeEnv &env) {
    struct Cand {
        string owner;
        string name;
        string expr;
        string ns;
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
    auto origin_of = [&](int fidx) -> int {
        for (auto it = ast.runsites.find(fidx); it != ast.runsites.end(); it = ast.runsites.find(fidx))
            fidx = it->second.fileidx;
        return fidx;
    };
    auto resolve_ns_for = [&](string_view ns, int fidx) -> string_view {
        if (ns.empty()) return ns;
        int orig = origin_of(fidx);
        for (auto &al : ast.nsaliases)
            if ((al.fileidx == fidx || al.fileidx == orig) && al.name == ns) return al.target;
        return ns;
    };
    auto collect_one = [&](string_view owner, const Note &n) {
        if (n.name.rfind("z3::", 0) == 0) return;
        if (n.standalone) {
            if (!n.expr_src.empty()) cands.push_back({ "", string(n.name), n.expr_src, string(n.ns), n.line });
            return;
        }
        if (!n.expr_src.empty()) {
            string expr = n.expr_src;
            // Allow bare qualified pure-fn notes with all-default params (e.g. `@spec::model`,
            // `@spec::invariant`, `@spec::action`, `#gpu::kernel`) without requiring empty `()`.
            if (n.args.empty() && expr.find('{') == string::npos && expr.find('(') == string::npos &&
                expr.find('"') == string::npos) {
                string_view lns = n.ns, lnm = n.name;
                if (auto sep = lnm.rfind("::"); sep != string_view::npos) {
                    lns = resolve_ns_for(lnm.substr(0, sep), n.line.fileidx);
                    lnm = lnm.substr(sep + 2);
                } else {
                    lns = resolve_ns_for(lns, n.line.fileidx);
                }
                if (!ast.LookupGlobal(lnm, lns)) {
                    for (auto sf : ast.LookupFunctions(lnm, lns)) {
                        if (!sf->ispure) continue;
                        bool all_def = true;
                        for (auto &p : sf->params) if (!p.defaultval) { all_def = false; break; }
                        if (all_def) { expr += "()"; break; }
                    }
                }
            }
            cands.push_back({ string(owner), string(n.name), std::move(expr), string(n.ns), n.line });
            return;
        }
        if (!ast.StdlibFile(n.line.fileidx) && is_declared_head(n.name, n.ns, n.args)) {
            string expr = n.args.empty() ? string(n.name) : cat(n.name, "(", n.args, ")");
            cands.push_back({ string(owner), string(n.name), std::move(expr), string(n.ns), n.line });
            return;
        }
        if (!n.args.empty() && !ast.StdlibFile(n.line.fileidx) && is_structural_or_computed_arg(n.args)) {
            cands.push_back({ string(owner), string(n.name), n.args, string(n.ns), n.line });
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
            for (auto &v : ed->en->variants) {
                auto vowner = cat(ed->en->qname, ".", v.name);
                for (auto &n : v.notes) collect_one(vowner, n);
                collect_fields(vowner, v.fields);
            }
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
    for (auto &c : cands)
        Append(sig, c.owner, '\x1f', c.name, '\x1f', c.ns, '\x1f', origin_of(c.line.fileidx), '\x1f', c.expr, '\n');
    if (sig == ast.eval_notes_sig) return;

    // Stage-0 C++ const AST evaluator: resolves literals, simple arithmetic, StructLit with defaults,
    // and single-expression pure fn note constructors in <0.1 ms without invoking TinyCC.
    // Evaluated per-candidate (`CP-023b`) so one complex root note never drags imported notes into TinyCC!
    struct ConstField {
        string name;
        int64_t kind = 0;
        int64_t ival = 0;
        string sval;
    };
    struct ConstVal {
        int64_t kind = 0; // 0=struct, 1=int, 2=float, 3=bool, 4=str, 5=other(enum)
        string type_name;
        int64_t ival = 0;
        string sval;
        vector<ConstField> fields;
        bool is_uns = false;
        double fval = 0.0;
        bool typed = false;
    };
    vector<ConstVal> vals(cands.size());
    vector<char> const_ok(cands.size(), 0);
    vector<size_t> tcc_idxs;
    {
        auto resolve_ns = [&](string_view ns, int fileidx) -> string_view {
            return resolve_ns_for(ns, fileidx);
        };
        auto split_qname = [&](string_view raw, string_view cur_ns, int fidx, string_view &out_ns, string_view &out_nm) {
            auto sep = raw.rfind("::");
            if (sep != string_view::npos) {
                out_ns = resolve_ns(raw.substr(0, sep), fidx);
                out_nm = raw.substr(sep + 2);
            } else {
                out_ns = cur_ns;
                out_nm = raw;
            }
        };
        auto type_matches = [&](const ConstVal &cv, const TypeExpr *ty, string_view cur_ns, int fidx) -> bool {
            if (!ty) return true;
            if (ty->lq || ty->ix) return false;
            if (ty->kind == TY_BOOL) return cv.kind == 3;
            if (ty->kind == TY_INT) {
                if (cv.kind != 1 || !FitsIntStorage(cv.ival, cv.is_uns, ty->intstorage)) return false;
                if (cv.typed) {
                    string exp_nm;
                    ty->Dump(exp_nm);
                    return cv.type_name == exp_nm;
                }
                return true;
            }
            if (ty->kind == TY_FLT) {
                if (cv.kind != 2) return false;
                if (cv.typed) {
                    string exp_nm = ty->fltstorage == FS_F32 ? "f32" : "f64";
                    return cv.type_name == exp_nm;
                }
                return true;
            }
            if (ty->kind == TY_SLICE && ty->cq && ty->sub && ty->sub->kind == TY_INT && ty->sub->intstorage == IS_U8)
                return cv.kind == 4;
            if (ty->kind == TY_UNRESOLVED && ty->named && ty->named->args.empty()) {
                string_view sns, sname;
                split_qname(ty->named->name, cur_ns, fidx, sns, sname);
                if (auto st = ast.LookupStruct(sname, sns); st || (!sns.empty() && (st = ast.LookupStruct(sname, ""))))
                    return cv.kind == 0 && cv.type_name == st->qname;
                if (auto en = ast.LookupEnum(sname, sns); en || (!sns.empty() && (en = ast.LookupEnum(sname, ""))))
                    return cv.kind == 5 && cv.type_name == en->qname;
                return false;
            }
            if (ty->kind == TY_STRUCT && ty->struc && ty->struc->st)
                return cv.kind == 0 && cv.type_name == ty->struc->st->qname;
            if (ty->kind == TY_ENUM && ty->enu && ty->enu->en)
                return cv.kind == 5 && cv.type_name == ty->enu->en->qname;
            return false;
        };
        function<bool(Node *, const map<string, ConstVal> &, string_view, int, int, const TypeExpr *, ConstVal &)> eval_node =
            [&](Node *n, const map<string, ConstVal> &locals, string_view cur_ns, int fidx, int depth,
                const TypeExpr *exp_ty, ConstVal &out) -> bool {
            if (!n || depth > 16) return false;
            if (auto il = Is<IntLit>(n)) {
                string tnm = "i64";
                if (exp_ty && exp_ty->kind == TY_INT) { tnm.clear(); exp_ty->Dump(tnm); }
                else if (il->uns) tnm = "u64";
                out = { 1, std::move(tnm), il->val, "", {}, il->uns, 0.0, false };
                return type_matches(out, exp_ty, cur_ns, fidx);
            }
            if (auto fl = Is<FltLit>(n)) {
                string tnm = (exp_ty && exp_ty->kind == TY_FLT && exp_ty->fltstorage == FS_F32) ? "f32" : "f64";
                out = { 2, std::move(tnm), 0, cat(fl->val), {}, false, fl->val, false };
                return type_matches(out, exp_ty, cur_ns, fidx);
            }
            if (auto bl = Is<BoolLit>(n)) {
                out = { 3, "bool", bl->val ? 1 : 0, "", {}, false, 0.0, true };
                return type_matches(out, exp_ty, cur_ns, fidx);
            }
            if (auto sl = Is<StrLit>(n)) {
                out = { 4, "const u8[:]", 0, string(sl->val), {}, false, 0.0, true };
                return type_matches(out, exp_ty, cur_ns, fidx);
            }
            if (auto dt = Is<Dot>(n)) {
                if (dt->enumtype) return false;
                if (auto eid = Is<Ident>(dt->obj)) {
                    string_view ens, enm;
                    split_qname(eid->name, cur_ns, fidx, ens, enm);
                    auto en = ast.LookupEnum(enm, ens);
                    if (!en && !ens.empty()) en = ast.LookupEnum(enm, "");
                    if (en && en->generics.empty()) {
                        for (auto &v : en->variants) {
                            if (v.name == dt->name && v.fields.empty()) {
                                out = { 5, string(en->qname), 0, string(v.name), {}, false, 0.0, true };
                                return type_matches(out, exp_ty, cur_ns, fidx);
                            }
                        }
                    }
                }
                return false;
            }
            if (auto id = Is<Ident>(n)) {
                if (id->name.find("::") == string_view::npos) {
                    auto it = locals.find(string(id->name));
                    if (it != locals.end()) {
                        out = it->second;
                        return type_matches(out, exp_ty, cur_ns, fidx);
                    }
                }
                string_view ns, nm;
                split_qname(id->name, cur_ns, fidx, ns, nm);
                auto g = ast.LookupGlobal(nm, ns);
                if (!g && !ns.empty()) g = ast.LookupGlobal(nm, "");
                if (g && g->isconst && g->inits.size() == 1) {
                    if (!eval_node(g->inits[0], {}, g->ns, g->line.fileidx, depth + 1, g->type, out)) return false;
                    if (g->type) out.typed = true;
                    return type_matches(out, exp_ty, cur_ns, fidx);
                }
                return false;
            }
            if (auto u = Is<Unary>(n)) {
                ConstVal cv;
                if (!eval_node(u->child, locals, cur_ns, fidx, depth + 1, nullptr, cv)) return false;
                if (u->op == T_MINUS && cv.kind == 1 && !cv.is_uns) {
                    if (cv.ival == INT64_MIN) return false;
                    string tnm = cv.typed ? cv.type_name : string("i64");
                    if (!cv.typed && exp_ty && exp_ty->kind == TY_INT) { tnm.clear(); exp_ty->Dump(tnm); }
                    out = { 1, std::move(tnm), -cv.ival, "", {}, false, 0.0, cv.typed };
                    return type_matches(out, exp_ty, cur_ns, fidx);
                }
                if (u->op == T_MINUS && cv.kind == 2) {
                    double nv = -cv.fval;
                    string tnm = cv.typed ? cv.type_name
                                          : ((exp_ty && exp_ty->kind == TY_FLT && exp_ty->fltstorage == FS_F32) ? "f32" : "f64");
                    out = { 2, std::move(tnm), 0, cat(nv), {}, false, nv, cv.typed };
                    return type_matches(out, exp_ty, cur_ns, fidx);
                }
                if (u->op == T_NOT && cv.kind == 3) {
                    out = { 3, "bool", cv.ival ? 0 : 1, "", {}, false, 0.0, true };
                    return type_matches(out, exp_ty, cur_ns, fidx);
                }
                return false;
            }
            if (auto b = Is<Binary>(n)) {
                ConstVal lv, rv;
                if (!eval_node(b->left, locals, cur_ns, fidx, depth + 1, nullptr, lv) ||
                    !eval_node(b->right, locals, cur_ns, fidx, depth + 1, nullptr, rv)) return false;
                if (lv.kind == 1 && rv.kind == 1 && !lv.is_uns && !rv.is_uns) {
                    int64_t r = 0;
                    if (b->op == T_PLUS) {
                        if ((rv.ival > 0 && lv.ival > INT64_MAX - rv.ival) ||
                            (rv.ival < 0 && lv.ival < INT64_MIN - rv.ival)) return false;
                        r = lv.ival + rv.ival;
                    } else if (b->op == T_MINUS) {
                        if ((rv.ival < 0 && lv.ival > INT64_MAX + rv.ival) ||
                            (rv.ival > 0 && lv.ival < INT64_MIN + rv.ival)) return false;
                        r = lv.ival - rv.ival;
                    } else if (b->op == T_MUL) {
                        if (lv.ival == 0 || rv.ival == 0) r = 0;
                        else if ((lv.ival == -1 && rv.ival == INT64_MIN) ||
                                 (rv.ival == -1 && lv.ival == INT64_MIN)) return false;
                        else {
                            bool neg = (lv.ival < 0) != (rv.ival < 0);
                            uint64_t ua = lv.ival < 0 ? (uint64_t)(-(lv.ival + 1)) + 1ULL : (uint64_t)lv.ival;
                            uint64_t ub = rv.ival < 0 ? (uint64_t)(-(rv.ival + 1)) + 1ULL : (uint64_t)rv.ival;
                            uint64_t lim = neg ? ((uint64_t)INT64_MAX + 1ULL) : (uint64_t)INT64_MAX;
                            if (ua > lim / ub) return false;
                            uint64_t prod = ua * ub;
                            r = neg ? (prod == (uint64_t)INT64_MAX + 1ULL ? INT64_MIN : -(int64_t)prod) : (int64_t)prod;
                        }
                    } else if (b->op == T_DIV) { if (rv.ival == 0 || (lv.ival == INT64_MIN && rv.ival == -1)) return false; r = lv.ival / rv.ival; }
                    else if (b->op == T_MOD) { if (rv.ival == 0) return false; r = EuclidMod(lv.ival, rv.ival); }
                    else if (b->op == T_SHL) {
                        if (lv.ival < 0 || rv.ival < 0 || rv.ival >= 63) return false;
                        uint64_t ur = (uint64_t)lv.ival << (unsigned)rv.ival;
                        if (ur > (uint64_t)INT64_MAX || (int64_t)(ur >> (unsigned)rv.ival) != lv.ival) return false;
                        r = (int64_t)ur;
                    } else if (b->op == T_SHR) {
                        if (lv.ival < 0 || rv.ival < 0 || rv.ival >= 63) return false;
                        r = (int64_t)((uint64_t)lv.ival >> (unsigned)rv.ival);
                    } else if (b->op == T_BITOR) r = lv.ival | rv.ival;
                    else if (b->op == T_BITAND) r = lv.ival & rv.ival;
                    else return false;
                    out = { 1, "i64", r, "", {} };
                    return type_matches(out, exp_ty, cur_ns, fidx);
                }
                return false;
            }
            if (auto sl = Is<StructLit>(n)) {
                const TypeExpr *sty = sl->type ? sl->type : exp_ty;
                if (!sty) return false;
                string_view raw_name;
                if (sty->kind == TY_UNRESOLVED && sty->named) {
                    if (!sty->named->args.empty()) return false;
                    raw_name = sty->named->name;
                } else if (sty->kind == TY_STRUCT && sty->struc && sty->struc->st) {
                    raw_name = sty->struc->st->qname;
                } else return false;
                string_view sns, sname;
                split_qname(raw_name, cur_ns, fidx, sns, sname);
                auto st = ast.LookupStruct(sname, sns);
                if (!st && !sns.empty()) st = ast.LookupStruct(sname, "");
                if (!st || !st->generics.empty() ||
                    (st->issealed && origin_of(st->line.fileidx) != origin_of(fidx))) return false;
                set<string> valid_fields;
                for (auto &f : st->fields) if (!f.ispad) valid_fields.insert(string(f.name));
                map<string, ConstVal> by_name;
                size_t pos_i = 0;
                for (auto &fi : sl->inits) {
                    ConstVal fv;
                    if (!eval_node(fi.val, locals, cur_ns, fidx, depth + 1, nullptr, fv)) return false;
                    string fname;
                    if (!fi.name.empty()) {
                        fname = string(fi.name);
                        if (!valid_fields.count(fname)) return false; // Unknown field -> let TinyCC diagnose!
                    } else {
                        while (pos_i < st->fields.size() && st->fields[pos_i].ispad) pos_i++;
                        if (pos_i >= st->fields.size()) return false;
                        fname = string(st->fields[pos_i++].name);
                    }
                    if (!by_name.emplace(fname, std::move(fv)).second) return false; // Duplicate field
                }
                out = { 0, string(st->qname), 0, "", {} };
                for (auto &f : st->fields) {
                    if (f.ispad) continue;
                    ConstVal fv;
                    auto it = by_name.find(string(f.name));
                    if (it != by_name.end()) {
                        fv = std::move(it->second);
                    } else if (f.defaultval) {
                        if (!eval_node(f.defaultval, {}, st->ns, st->line.fileidx, depth + 1, f.type, fv)) return false;
                    } else if (sl->defaultall && f.type && !f.type->lq && !f.type->ix && f.type->kind == TY_BOOL) {
                        fv = { 3, "bool", 0, "", {}, false };
                    } else if (sl->defaultall && f.type && !f.type->lq && !f.type->ix && f.type->kind == TY_INT) {
                        string ft; f.type->Dump(ft);
                        fv = { 1, std::move(ft), 0, "", {}, false };
                    } else if (sl->defaultall && f.type && !f.type->lq && !f.type->ix && f.type->kind == TY_FLT) {
                        string ft; f.type->Dump(ft);
                        fv = { 2, std::move(ft), 0, "0", {}, false };
                    } else if (sl->defaultall && f.type && f.type->cq && !f.type->lq && !f.type->ix &&
                               f.type->kind == TY_SLICE && f.type->sub &&
                               f.type->sub->kind == TY_INT && f.type->sub->intstorage == IS_U8) {
                        fv = { 4, "const u8[:]", 0, "", {}, false };
                    } else {
                        return false;
                    }
                    if (fv.kind == 0 || !type_matches(fv, f.type, st->ns, st->line.fileidx)) return false;
                    out.fields.push_back({ string(f.name), fv.kind, fv.ival, std::move(fv.sval) });
                }
                return type_matches(out, exp_ty, cur_ns, fidx);
            }
            if (auto cl = Is<Call>(n)) {
                auto id = Is<Ident>(cl->callee);
                if (!id || !cl->tyargs.empty() || cl->trailing) return false;
                string_view ns, nm;
                split_qname(id->name, cur_ns, fidx, ns, nm);
                auto fns = ast.LookupFunctions(nm, ns);
                if (fns.empty() && !ns.empty()) fns = ast.LookupFunctions(nm, "");
                if (fns.size() == 1 && fns[0]->ispure && fns[0]->generics.empty() && fns[0]->body &&
                    fns[0]->requires_.empty() && fns[0]->ensures_.empty() && fns[0]->rets.size() == 1) {
                    auto sf = fns[0];
                    for (auto &pm : sf->params) if (pm.pat) return false;
                    Node *ret_expr = nullptr;
                    if (sf->body->stmts.empty() && sf->body->tail) ret_expr = sf->body->tail;
                    else if (sf->body->stmts.size() == 1 && !sf->body->tail) {
                        if (auto ret = Is<Return>(sf->body->stmts[0]); ret && ret->vals.size() == 1)
                            ret_expr = ret->vals[0];
                    }
                    if (!ret_expr) return false;
                    map<string, ConstVal> fn_loc;
                    if (cl->args.size() > sf->params.size()) return false;
                    for (size_t i = 0; i < cl->args.size(); i++) {
                        ConstVal av;
                        if (!eval_node(cl->args[i], locals, cur_ns, fidx, depth + 1, sf->params[i].type, av)) return false;
                        if (!type_matches(av, sf->params[i].type, sf->ns, sf->line.fileidx)) return false;
                        fn_loc[string(sf->params[i].name)] = std::move(av);
                    }
                    for (auto &pm : sf->params) {
                        if (fn_loc.count(string(pm.name))) continue;
                        if (!pm.defaultval) return false;
                        ConstVal dv;
                        if (!eval_node(pm.defaultval, {}, sf->ns, sf->line.fileidx, depth + 1, pm.type, dv)) return false;
                        if (!type_matches(dv, pm.type, sf->ns, sf->line.fileidx)) return false;
                        fn_loc[string(pm.name)] = std::move(dv);
                    }
                    if (!eval_node(ret_expr, fn_loc, sf->ns, sf->line.fileidx, depth + 1, sf->rets[0], out)) return false;
                    return type_matches(out, sf->rets[0], sf->ns, sf->line.fileidx) &&
                           type_matches(out, exp_ty, cur_ns, fidx);
                }
                // Tuple/positional struct constructor.
                if (auto st = ast.LookupStruct(nm, ns); st && st->istuple && st->generics.empty() &&
                    (!st->issealed || origin_of(st->line.fileidx) == origin_of(fidx))) {
                    out = { 0, string(st->qname), 0, "", {} };
                    size_t ai = 0;
                    for (auto &f : st->fields) {
                        if (f.ispad) continue;
                        ConstVal fv;
                        if (ai < cl->args.size()) {
                            if (!eval_node(cl->args[ai++], locals, cur_ns, fidx, depth + 1, f.type, fv)) return false;
                        } else if (f.defaultval) {
                            if (!eval_node(f.defaultval, {}, st->ns, st->line.fileidx, depth + 1, f.type, fv)) return false;
                        } else return false;
                        if (fv.kind == 0 || !type_matches(fv, f.type, st->ns, st->line.fileidx)) return false;
                        out.fields.push_back({ string(f.name), fv.kind, fv.ival, std::move(fv.sval) });
                    }
                    return ai == cl->args.size() && type_matches(out, exp_ty, cur_ns, fidx);
                }
            }
            return false;
        };
        for (size_t i = 0; i < cands.size(); i++) {
            Ast tmp;
            tmp.sink = [](const Diagnostic &) {};
            Node *expr = ParseStandaloneExpr(tmp, cands[i].expr);
            if (expr && tmp.errors.empty() &&
                eval_node(expr, {}, cands[i].ns, cands[i].line.fileidx, 0, nullptr, vals[i])) {
                const_ok[i] = 1;
            } else {
                tcc_idxs.push_back(i);
            }
        }
        if (tcc_idxs.empty()) {
            ast.eval_notes.clear();
            ast.eval_note_fields.clear();
            ast.eval_notes.resize(cands.size());
            for (size_t i = 0; i < cands.size(); i++) {
                auto &nv = ast.eval_notes[i];
                nv.owner = cands[i].owner;
                nv.name = cands[i].name;
                nv.line = cands[i].line;
                nv.type_name = vals[i].type_name;
                nv.kind = vals[i].kind;
                nv.ival = vals[i].ival;
                nv.sval = vals[i].sval;
                nv.field_off = (int64_t)ast.eval_note_fields.size();
                nv.field_len = 0;
                for (auto &fv : vals[i].fields) {
                    ast.eval_note_fields.push_back({ (int64_t)i, fv.name, fv.kind, fv.ival, fv.sval });
                    nv.field_len++;
                }
            }
            ast.eval_notes_sig = std::move(sig);
            RecordComptimeTrace(env.stats, env.trace, cat("__ct_eval_notes (", cands.size(), ")"), 0.0, "const-eval");
            return;
        }
    }

    // Collect only file-0 pure decls transitively referenced by candidate note expressions (shared helper).
    string init_chunk;
    for (auto i : tcc_idxs) { init_chunk += cands[i].expr; init_chunk += '\n'; }
    vector<string> chunks;
    string root_decls_txt = DumpSameFilePureDecls(ast, 0, { init_chunk }, {}, &chunks, false);

    string prog = "import std, comptime;\n";
    if (ast.platform.active) prog += ast.platform.imports_src;
    // Keep only root imports referenced by candidate note expressions (directly or via a
    // root namespace alias) so Stage-0 note evaluation never pulls in unrelated runtime
    // or native-C packages (which `#run` cannot load and which aren't parsed yet at Stage 0).
    set<string> kept_mods = { "std", "comptime" };
    {
        auto any_mentions = [&](string_view nm) {
            if (nm.empty()) return false;
            for (auto &ch : chunks) if (MentionsIdent(ch, nm)) return true;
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
                    if (origin_of(al.fileidx) == 0 && al.target == mod_id && any_mentions(al.name)) { needed = true; break; }
            }
            if (needed) {
                Append(prog, line, "\n");
                kept_mods.insert(string(mod_id));
            }
        }
    }
    for (auto &al : ast.nsaliases)
        if (origin_of(al.fileidx) == 0 && kept_mods.count(string(al.target)))
            Append(prog, "namespace ", al.name, " = ", al.target, ";\n");
    prog += root_decls_txt;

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
    for (auto i : tcc_idxs)
        Append(prog, "    __ct_note_emit(", i, ", ", cands[i].expr, ");\n");
    prog += "}\n";

    Ast::ComptimeRequest rq;
    rq.file = ast.sources.empty() ? string("<notes>") : ast.sources[0].first;
    rq.origin = rq.file;
    rq.line = cands[tcc_idxs[0]].line;
    rq.imports = std::move(prog);
    rq.call = "__ct_eval_notes()";
    rq.nth = 9000;
    rq.internal = true;
    string emname;
    string out;
    try {
        out = RunComptime(rq, emname, env);
    } catch (CompileError &e) {
        ast.eval_notes.clear();
        ast.eval_note_fields.clear();
        ast.eval_notes_sig.clear();
        Diagnostic d;
        d.where = LocOf(cands[0].line);
        d.message = e.msg;
        d.text = e.msg;
        ast.Report(d);
        return;
    }
    if (out.empty()) {
        ast.eval_notes.clear();
        ast.eval_note_fields.clear();
        ast.eval_notes_sig.clear();
        return;
    }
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
        auto &nv = ast.eval_notes[i];
        nv.owner = cands[i].owner;
        nv.name = cands[i].name;
        nv.line = cands[i].line;
        if (const_ok[i]) {
            nv.type_name = vals[i].type_name;
            nv.kind = vals[i].kind;
            nv.ival = vals[i].ival;
            nv.sval = vals[i].sval;
            nv.field_off = (int64_t)ast.eval_note_fields.size();
            nv.field_len = 0;
            for (auto &fv : vals[i].fields) {
                ast.eval_note_fields.push_back({ (int64_t)i, fv.name, fv.kind, fv.ival, fv.sval });
                nv.field_len++;
            }
        }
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

void InstallEditorComptime(Ast &ast, const vector<string> &stdlibdirs, const string &exe,
                           map<string, string> *stale_fallback) {
    auto env = make_shared<ComptimeEnv>();
    env->stdlibdirs = stdlibdirs;
    env->exe = exe;
    env->limit = 2.0;
    env->cacheonly = true;
    env->outer = &ast;
    env->stale_fallback = stale_fallback;
    ast.comptime_stale_ok = (stale_fallback != nullptr);
    ast.target.mode = "check";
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

// Computes an alpha-renamed, comment/whitespace/line-stripped transitive semantic closure hash
// for a single pure root function (`@expect` / `#const_check`), so editing unrelated functions,
// comments, or moving lines hits CAS in <0.1 ms without touching TinyCC.
// Returns "" if an uncacheable construct (`B_BAKED`) is encountered (caller bypasses CAS).
inline string HashPureClosureSemantic(Ast &ast, ast_hash::AstSemanticHasher &hasher,
                                      const SFunction *root, bool pure_only = true) {
    if (!root) return "";
    set<const SFunction *> seen_fn;
    vector<const SFunction *> fn_work = { root };
    seen_fn.insert(root);
    set<const VarDecl *> seen_gl;
    vector<const VarDecl *> gl_work;
    set<const SStruct *> seen_st;
    set<const SEnum *> seen_en;
    vector<string> blob_hashes;
    bool uncacheable = false;
    auto add_fn = [&](const SFunction *f) {
        if (f && (!pure_only || f->ispure) && seen_fn.insert(f).second) fn_work.push_back(f);
    };
    auto add_gl = [&](const VarDecl *g) {
        if (g && seen_gl.insert(g).second) gl_work.push_back(g);
    };
    unordered_map<const VarDef *, const VarDecl *> gl_by_def;
    for (auto g : ast.globals)
        if (g) for (auto vd : g->defs) if (vd) gl_by_def[vd] = g;

    function<void(TypeExpr *, string_view)> walk_type;
    function<void(Node *, string_view)> walk_node;

    walk_type = [&](TypeExpr *t, string_view cur_ns) {
        if (!t || uncacheable) return;
        switch (t->kind) {
            case TY_REF: if (t->ref) walk_type(t->ref->sub, cur_ns); break;
            case TY_SLICE: walk_type(t->sub, cur_ns); break;
            case TY_ARRAY:
                if (t->arr) {
                    walk_type(t->arr->sub, cur_ns);
                    if (t->arr->sizeexpr) walk_node(t->arr->sizeexpr, cur_ns);
                }
                break;
            case TY_CONSTVAL:
                if (t->cval && t->cval->val) walk_node(t->cval->val, cur_ns);
                break;
            case TY_STRUCT:
                if (t->struc) {
                    for (auto a : t->struc->args) walk_type(a, cur_ns);
                    if (auto st = t->struc->st; st && seen_st.insert(st).second) {
                        for (auto &fl : st->fields) {
                            walk_type(fl.type, st->ns);
                            if (fl.defaultval) walk_node(fl.defaultval, st->ns);
                        }
                        for (auto inv : st->invariants) walk_node(inv, st->ns);
                    }
                }
                break;
            case TY_ENUM:
                if (t->enu) {
                    for (auto a : t->enu->args) walk_type(a, cur_ns);
                    if (auto en = t->enu->en; en && seen_en.insert(en).second) {
                        for (auto &v : en->variants)
                            for (auto &fl : v.fields) {
                                walk_type(fl.type, en->ns);
                                if (fl.defaultval) walk_node(fl.defaultval, en->ns);
                            }
                    }
                }
                break;
            case TY_FN:
                if (t->fn) {
                    for (auto pt : t->fn->args) walk_type(pt, cur_ns);
                    for (auto rt : t->fn->rets) walk_type(rt, cur_ns);
                }
                break;
            default: break;
        }
    };

    walk_node = [&](Node *n, string_view cur_ns) {
        if (!n || uncacheable) return;
        if (auto c = Is<Call>(n)) {
            if (c->builtin == B_BAKED) { uncacheable = true; return; }
            if (c->shaderblob) blob_hashes.push_back(Blake3::HashHex(string_view((const char *)c->shaderblob->data(), c->shaderblob->size())));
            if (c->spec && c->spec->sf) add_fn(c->spec->sf);
            else if (auto id = Is<Ident>(c->callee)) {
                auto ns = id->ns.empty() ? cur_ns : id->ns;
                for (auto cand : ast.LookupFunctions(id->name, ns)) add_fn(cand);
            } else if (auto d = Is<Dot>(c->callee)) {
                for (auto cand : ast.functions)
                    if (cand && (!pure_only || cand->ispure) && cand->name == d->name) add_fn(cand);
            }
            for (auto ta : c->tyargs) walk_type(ta, cur_ns);
        } else if (auto id = Is<Ident>(n)) {
            if (id->fnref) add_fn(id->fnref);
            auto ns = id->ns.empty() ? cur_ns : id->ns;
            if (id->vdef && id->vdef->isglobal) {
                if (auto it = gl_by_def.find(id->vdef); it != gl_by_def.end()) add_gl(it->second);
            } else if (!id->vdef) {
                // On unspecialized `sf->body`, `vdef`/`fnref` are null: resolve both functions (callbacks) and globals!
                if (auto g = ast.LookupGlobal(id->name, ns)) add_gl(g);
                for (auto cand : ast.LookupFunctions(id->name, ns)) add_fn(cand);
            }
        } else if (auto vd = Is<VarDecl>(n)) {
            if (vd->type) walk_type(vd->type, cur_ns);
        } else if (auto sl = Is<StructLit>(n)) {
            if (sl->type) walk_type(sl->type, cur_ns);
        } else if (auto su = Is<StructUpdate>(n)) {
            if (su->type) walk_type(su->type, cur_ns);
        } else if (auto ac = Is<AsCast>(n)) {
            if (ac->type) walk_type(ac->type, cur_ns);
        } else if (auto fl = Is<ForLoop>(n)) {
            if (fl->vartype) walk_type(fl->vartype, cur_ns);
            if (fl->idxtype) walk_type(fl->idxtype, cur_ns);
        }
        RunChildren(n, [&](Node *ch) { walk_node(ch, cur_ns); });
    };

    // Unified fixpoint drain across both `fn_work` and `gl_work`!
    size_t f_pos = 0, g_pos = 0;
    while (!uncacheable && (f_pos < fn_work.size() || g_pos < gl_work.size())) {
        while (!uncacheable && f_pos < fn_work.size()) {
            auto sf = fn_work[f_pos++];
            for (auto &pm : sf->params) {
                if (pm.type) walk_type(pm.type, sf->ns);
                if (pm.defaultval) walk_node(pm.defaultval, sf->ns);
            }
            for (auto rt : sf->rets) walk_type(rt, sf->ns);
            for (auto ca : sf->const_requires) walk_node(ca, sf->ns);
            for (auto rq : sf->requires_) walk_node(rq, sf->ns);
            for (auto ol : sf->olds) walk_node(ol, sf->ns);
            for (auto en : sf->ensures_) walk_node(en, sf->ns);
            if (sf->body) walk_node(sf->body, sf->ns);
        }
        while (!uncacheable && g_pos < gl_work.size()) {
            auto g = gl_work[g_pos++];
            if (g->type) walk_type(g->type, g->ns);
            for (auto init : g->inits) walk_node(init, g->ns);
        }
    }
    if (uncacheable) return "";
    vector<string> fn_hashes, gl_hashes;
    fn_hashes.reserve(fn_work.size());
    for (auto sf : fn_work) fn_hashes.push_back(cat(sf->qname, "=", hasher.HashFunction(sf)));
    std::sort(fn_hashes.begin(), fn_hashes.end());
    gl_hashes.reserve(gl_work.size());
    for (auto g : gl_work) gl_hashes.push_back(hasher.HashGlobal(g));
    std::sort(gl_hashes.begin(), gl_hashes.end());
    std::sort(blob_hashes.begin(), blob_hashes.end());
    Blake3 h;
    h.Update("pure_closure2\n");
    h.Update(cat("root:", root->qname, "\n"));
    for (auto &fh : fn_hashes) { h.Update(fh); h.UpdateByte('\n'); }
    h.Update("--G--\n");
    for (auto &gh : gl_hashes) { h.Update(gh); h.UpdateByte('\n'); }
    h.Update("--B--\n");
    for (auto &bh : blob_hashes) { h.Update(bh); h.UpdateByte('\n'); }
    return h.Hex();
}

string HashFnClosureForCas(Ast &ast, const SFunction *root, bool pure_only) {
    ast_hash::AstSemanticHasher hasher(ast);
    return HashPureClosureSemantic(ast, hasher, root, pure_only);
}

// Runs all `#const_check pure fn` call sites (and `<ns>::check_segments` for
// `<ns>::from_interpolation`) in one batched, per-site semantic-closure CAS TinyCC JIT pass.
void RunConstChecks(Ast &ast, const ComptimeEnv &env) {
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
        const SFunction *sf;
        string fnname;
        string callexpr;
        RetKind rkind;
        string ok_entry;
        string diag_entry;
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
                    sites.push_back({ c->line, sf, string(sf->qname), cat(sf->qname, "(", args, ")"), rk, "", "" });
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
                                sites.push_back({ c->line, csf, string(csf->qname), cat(csf->qname, "(", arg, ")"), retkind(csf->rets), "", "" });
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

    string env_sig = cat(CompilerSemHash(), '\0', RuntimeVersion(), '\0', steps, '\0',
                         ast.target.os, '\0', ast.target.arch, '\0', ast.target.ptr_bits, '\0',
                         ast.target.debug ? "1" : "0", '\0', ast.target.release ? "1" : "0",
                         '\0', ast.target.mode);
    ast_hash::AstSemanticHasher hasher(ast);
    unordered_map<const SFunction *, string> closure_memo;
    vector<size_t> missed;
    for (size_t i = 0; i < sites.size(); i++) {
        auto &s = sites[i];
        auto it_cm = closure_memo.find(s.sf);
        if (it_cm == closure_memo.end()) it_cm = closure_memo.emplace(s.sf, HashPureClosureSemantic(ast, hasher, s.sf)).first;
        const auto &ch = it_cm->second;
        if (ch.empty()) {
            missed.push_back(i);
            continue;
        }
        auto skey = cas::KeyHex("constcheck1", ComptimeHashHex(cat(env_sig, '\0', ch, '\0', (int)s.rkind, '\0', s.callexpr)));
        s.ok_entry = cas::ObjectPath(skey, "ok");
        s.diag_entry = cas::ObjectPath(skey, "diag");
        if (!FileExists(s.ok_entry)) missed.push_back(i);
    }
    if (missed.empty()) {
        RecordComptimeTrace(env.stats, env.trace, cat("#const_check (", sites.size(), ")"), 0.0, "cached");
        return;
    }
    if (cacheonly) {
        for (auto idx : missed) {
            auto &s = sites[idx];
            string cached;
            if (!s.diag_entry.empty() && LoadFile(s.diag_entry, cached) && !cached.empty()) {
                while (!cached.empty() && (cached.back() == '\n' || cached.back() == '\r')) cached.pop_back();
                report(s.line, cached);
            }
        }
        return;
    }

    string vtext = DumpPureDeclsForJit(ast);
    vtext += "fn main() {\n";
    for (auto idx : missed) {
        auto &s = sites[idx];
        string fesc;
        auto fname = (s.line.fileidx >= 0 && s.line.fileidx < (int)ast.sources.size())
                         ? ast.sources[s.line.fileidx].first : string("<input>");
        EscapeString(fesc, fname, '"');
        if (s.rkind == CC_STR) {
            Append(vtext, "    let __cc", idx, " = ", s.callexpr, ";\n",
                   "    if __cc", idx, ".len > 0 { ::__gs_cc_fail(__cc", idx, ", ", fesc, ", ", s.line.line, "); }\n");
        } else if (s.rkind == CC_BOOL) {
            Append(vtext, "    if !(", s.callexpr, ") { ::__gs_cc_fail(\"#const_check failed: ",
                   s.fnname, "\", ", fesc, ", ", s.line.line, "); }\n");
        } else {
            Append(vtext, "    let _ = ", s.callexpr, ";\n");
        }
    }
    vtext += "}\n";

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
                 [&](const string &p) -> const string * { return p == vpath ? &vtext : nullptr; },
                 env.overlay);
    if (sub.errors.empty()) ResolveTypeNames(sub);
    if (sub.errors.empty()) TypeCheckProgram(sub, false, false, true);
    if (!sub.errors.empty()) {
        report(sites[missed[0]].line, "#const_check program failed to compile");
        return;
    }
    ComptimeRun run;
    run.outer = &ast;
    run.limit = limit;
    run.mem_limit_mb = ResolveComptimeMemLimitMB(env.mem_mb);
    run.trace = env.trace; run.stats = env.stats;
    run.label = "#const_check";
    int code = RunComptimeJit(sub, run, vpath, exe, "", steps, JIT_READ_NONE, nullptr, true);
    if (run.failedat) {
        Diagnostic d;
        d.message = run.failmsg;
        d.text = cat(run.failfile, ":", run.failline, ": error: ", run.failmsg);
        ast.Report(d);
        for (auto idx : missed) {
            auto &s = sites[idx];
            auto fname = (s.line.fileidx >= 0 && s.line.fileidx < (int)ast.sources.size())
                             ? ast.sources[s.line.fileidx].first : string("<input>");
            if (fname == run.failfile && s.line.line == run.failline) {
                if (!s.diag_entry.empty()) WriteFileAtomic(s.diag_entry, cat(run.failmsg, "\n"));
                break;
            }
        }
    } else if (run.mem_exceeded) {
        report(sites[missed[0]].line, cat("#const_check exceeded memory cap of ", run.mem_limit_mb, " MiB (--comptime-mem)"));
    } else if (run.expired) {
        report(sites[missed[0]].line, steps > 0
            ? cat("#const_check exceeded deterministic step budget of ", steps, " steps (--comptime-steps)")
            : cat("#const_check exceeded CPU time limit of ", limit, " s (--comptime-limit)"));
    } else if (code != 0) {
        report(sites[missed[0]].line, run.failure.empty()
            ? cat("#const_check aborted with exit code ", code)
            : cat("#const_check failed: ", run.failure));
    } else {
        for (auto idx : missed)
            if (!sites[idx].ok_entry.empty()) WriteFileAtomic(sites[idx].ok_entry, "ok\n");
    }
}

// Runs all top-level `expect <expr>;` and `@expect pure fn` checks in one batched,
// per-definition semantic-closure CAS TinyCC JIT pass.
int RunExpects(Ast &ast, const ComptimeEnv &env) {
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

    string env_sig = cat(CompilerSemHash(), '\0', RuntimeVersion(), '\0', steps, '\0',
                         ast.target.os, '\0', ast.target.arch, '\0', ast.target.ptr_bits, '\0',
                         ast.target.debug ? "1" : "0", '\0', ast.target.release ? "1" : "0",
                         '\0', ast.target.mode);
    ast_hash::AstSemanticHasher hasher(ast);
    vector<pair<SFunction *, string>> missed;
    for (auto sf : expects) {
        auto ch = HashPureClosureSemantic(ast, hasher, sf);
        if (ch.empty()) {
            missed.push_back({ sf, "" });
            continue;
        }
        bool is_bool = sf->rets.size() == 1 && sf->rets[0]->kind == TY_BOOL;
        auto ekey = cas::KeyHex("expect1", ComptimeHashHex(cat(env_sig, '\0', ch, '\0', is_bool ? "1" : "0")));
        auto entry = cas::ObjectPath(ekey, "ok");
        if (!FileExists(entry)) missed.push_back({ sf, entry });
    }
    if (missed.empty()) {
        RecordComptimeTrace(env.stats, env.trace, cat("@expect (", expects.size(), ")"), 0.0, "cached");
        return (int)expects.size();
    }

    string vtext = DumpPureDeclsForJit(ast);
    vtext += "fn main() {\n";
    for (auto &[sf, _] : missed) {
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
                 [&](const string &p) -> const string * { return p == vpath ? &vtext : nullptr; },
                 env.overlay);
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
    int code = RunComptimeJit(sub, run, vpath, exe, "", steps, JIT_READ_NONE, nullptr, true);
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
        for (auto &[_, entry] : missed)
            if (!entry.empty()) WriteFileAtomic(entry, "ok\n");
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
bool RunCheckDirectives(Ast &ast, const Purity &purity, const ComptimeEnv &env,
                        bool frozen, set<size_t> *mutated_checks) {
    bool need_recheck = false;
    auto find_file_idx = [&](const string &f) -> int {
        for (size_t i = 0; i < ast.sources.size(); i++)
            if (ast.sources[i].first == f) return (int)i;
        return -1;
    };
    ComptimeDecl snap_tables;
    string tables_hash_hex;
    auto get_tables_hash_hex = [&]() -> const string & {
        if (tables_hash_hex.empty()) {
            EnsureDeclTables(ast, snap_tables, &purity, ~1ULL, true);
            Blake3 tb3;
            tb3.Update(snap_tables.text);
            for (size_t ti = 0; ti < DT_COUNT; ti++) tb3.UpdateSep(snap_tables.tab[ti]);
            tables_hash_hex = tb3.Hex();
        }
        return tables_hash_hex;
    };
    auto home_abs = AbsolutePath(GooseHome());
    string target_sig = cat(ast.target.os, '\0', ast.target.arch, '\0',
                            ast.target.ptr_bits, '\0', ast.target.debug ? "1" : "0",
                            '\0', ast.target.release ? "1" : "0", '\0', ast.target.mode);

    string cdef_sig;
    for (auto &cd : env.cdefines) { cdef_sig += cd; cdef_sig.push_back('\0'); }

    auto load_check_cache = [&](const string &centry, const string &abs_dir, const ComptimeInputs &inp,
                                string &out_body, bool &cached_pure, vector<string> &out_reads) -> bool {
        out_reads.clear();
        string raw;
        if (!LoadFile(centry, raw)) return false;
        auto nl = raw.find('\n');
        if (nl == string::npos || raw.compare(0, nl, "goose-check 4") != 0) return false;
        cached_pure = false;
        bool cached_pure_linked = false;
        size_t pos = nl + 1;
        for (;;) {
            auto eol = raw.find('\n', pos);
            if (eol == string::npos) return false;
            auto ln = raw.substr(pos, eol - pos);
            pos = eol + 1;
            if (ln == "---") break;
            if (ln == "@pure") cached_pure = true;
            else if (ln == "@pure_linked") cached_pure_linked = true;
            else if (ln.rfind("@dir ", 0) == 0) {
                if (ln.substr(5) != abs_dir) return false;
            } else if (ln.rfind("@decls ", 0) == 0) {
                EnsureDeclTables(ast, snap_tables, &purity, ~1ULL, true);
                auto want = ComptimeHashHex(cat(snap_tables.text, '\0', HashDeclTableSemantic(snap_tables, ~1ULL)));
                if (ln.substr(7) != want) return false;
            } else if (ln.rfind("@decls_mask ", 0) == 0) {
                auto sp = ln.find(' ', 12);
                if (sp == string::npos) return false;
                uint64_t mask = strtoull(ln.substr(12, sp - 12).c_str(), nullptr, 16);
                if (mask == 0) return false;
                EnsureDeclTables(ast, snap_tables, &purity, mask, false);
                if (ln.substr(sp + 1) != HashDeclTableSemantic(snap_tables, mask)) return false;
            } else if (ln.size() > 65 && ln[64] == ' ') {
                auto rpath = ln.substr(65);
                if (ComptimeFileHash(rpath, &env.overlay) != ln.substr(0, 64)) return false;
                out_reads.push_back(std::move(rpath));
            } else return false;
        }
        if (env.pureonly && !(cached_pure && cached_pure_linked)) return false;
        if (env.strict && !out_reads.empty()) {
            for (auto &raw_p : out_reads) {
                auto cp = CanonicalComptimePath(raw_p);
                bool ok_r = inp.declaredpaths.count(cp) != 0;
                for (auto &ad : inp.alloweddirs)
                    if (!ad.empty() && cp.size() >= ad.size() && cp.compare(0, ad.size(), ad) == 0) ok_r = true;
                if (!ok_r) return false;
            }
        }
        out_body = raw.substr(pos);
        return true;
    };
    auto save_check_cache = [&](const string &centry, const string &abs_dir, const string &body,
                                bool is_pure, bool pure_linked, bool used_decls, bool used_full,
                                uint64_t mask, const vector<string> &reads) {
        string s = "goose-check 4\n";
        if (used_decls) {
            if (!used_full && mask != 0) {
                EnsureDeclTables(ast, snap_tables, &purity, mask, false);
                Append(s, "@decls_mask ", Hex64(mask), " ", HashDeclTableSemantic(snap_tables, mask), "\n");
            } else {
                EnsureDeclTables(ast, snap_tables, &purity, ~1ULL, true);
                Append(s, "@decls ", ComptimeHashHex(cat(snap_tables.text, '\0', HashDeclTableSemantic(snap_tables, ~1ULL))), "\n");
            }
        }
        if (is_pure) s += "@pure\n";
        else Append(s, "@dir ", abs_dir, "\n");
        if (is_pure && pure_linked) s += "@pure_linked\n";
        if (!reads.empty()) {
            set<string> uniq(reads.begin(), reads.end());
            for (auto &r : uniq) {
                auto h = ComptimeFileHash(r, &env.overlay);
                if (h.size() == 64) Append(s, h, " ", r, "\n");
            }
        }
        s += "---\n";
        s += body;
        WriteFileAtomic(centry, s);
    };

    struct CheckItem {
        size_t rqi = 0;
        string dir, vpath, vtext, centry, ch_hex, bin_hex;
        ComptimeInputs inp;
        bool want_native = false;
        double req_limit = 0;
        int64_t req_mem_mb = -1;
        bool skip = false;
        bool have_output = false;
        bool from_cache = false;
        bool is_pure = false;
        string check_out;
        string scoped_imports;
        vector<string> reads;
    };
    vector<CheckItem> items(ast.check_requests.size());
    unordered_map<string, ComptimeModHeader> hdr_cache;
    map<string, vector<size_t>> jit_miss_groups;

    for (size_t rqi = 0; rqi < ast.check_requests.size(); rqi++) {
        auto &rq = ast.check_requests[rqi];
        auto &it = items[rqi];
        it.rqi = rqi;
        if (frozen && mutated_checks && mutated_checks->count(rqi)) { it.skip = true; continue; }
        it.dir = DirOf(rq.origin);
        it.vpath = cat(it.dir, PathStem(rq.file), "#check", rq.nth, ".goose");
        it.inp = ResolveComptimeInputs(rq, it.vpath, false, &env.overlay);
        it.scoped_imports = (rq.internal || (bool)env.overlay)
            ? rq.imports
            : ScopeComptimeImports(rq.imports, rq.call, it.inp.declared,
                                   it.dir, rq.origin, env.stdlibdirs, DirOf(env.exe), &ast, &hdr_cache);
        it.vtext = cat(it.scoped_imports, "\n", it.inp.declared, "fn main() {\n    ", rq.call, ";\n}\n");
        it.want_native = env.native_opt;
        it.req_limit = env.limit;
        it.req_mem_mb = env.mem_mb;
        bool bad_note = false;
        ParseCheckBudgetNotes(rq.notes, it.want_native, it.req_limit, it.req_mem_mb, [&](Line nl, const string &msg) {
            bad_note = true;
            Diagnostic d;
            d.where = LocOf(nl);
            d.message = d.text = cat("error: ", msg);
            ast.Report(d);
        });
        if (bad_note) { it.skip = true; continue; }
        // Enforce `--comptime-strict` / `--comptime-pure` BEFORE any checkcache lookup!
        if (it.want_native && (env.strict || env.pureonly)) {
            Diagnostic d;
            d.where = LocOf(rq.line);
            d.message = d.text = "error: #comptime(native) cannot be combined with --comptime-strict or --comptime-pure";
            ast.Report(d);
            it.skip = true;
            continue;
        }
        string lex_hex;
        bool lex_ok = !env.overlay && HashComptimeSourceGraph(it.vtext, it.vpath, it.dir, env.stdlibdirs, DirOf(env.exe), lex_hex);
        string src_sig;
        if (lex_ok) {
            src_sig = cat("lex:", lex_hex);
        } else {
            Ast sub_h;
            sub_h.target = ast.target;
            sub_h.sink = [](const Diagnostic &) {};
            ParseProgram(sub_h, it.vpath, env.stdlibdirs, DirOf(env.exe),
                         [&](const string &p) -> const string * { return p == it.vpath ? &it.vtext : nullptr; },
                         env.overlay);
            Blake3 sb;
            for (auto &[sp, textp] : sub_h.sources) { sb.Update(sp); sb.UpdateSep(*textp); sb.UpdateByte(0); }
            src_sig = cat("ast:", sb.Hex());
        }
        // Binary hash depends ONLY on checker code & compiler/target/cdefines — NOT `tables_hash_hex`.
        it.bin_hex = ComptimeHashHex(cat("checkbin3\n", CompilerSemHash(), RuntimeVersion(),
                                         target_sig, '\0', cdef_sig, "\n", src_sig));
        // Result key omits `tables_hash_hex`: reflection table dependencies are verified via
        // `@decls_mask` / `@decls` in the cache header (comment & unrelated-table immune!).
        Blake3 cb3;
        for (auto &[_, fh] : it.inp.filehashes) cb3.UpdateSep(fh);
        cb3.UpdateSep(it.want_native ? "check4-native\n" : "check4\n");
        cb3.Update(CompilerSemHash()); cb3.Update(RuntimeVersion());
        cb3.Update(target_sig); cb3.UpdateByte(0);
        if (it.want_native && !cdef_sig.empty()) { cb3.Update(cdef_sig); cb3.UpdateByte(0); }
        cb3.Update(cat(env.steps, '\0', env.stack_depth, "\n", src_sig));
        it.ch_hex = cb3.Hex();
        it.centry = cas::ObjectPath(cas::KeyHex("check", it.ch_hex), "out");
        string abs_dir = ForwardSlashes(AbsolutePath(it.dir.empty() ? "." : it.dir));
        it.from_cache = load_check_cache(it.centry, abs_dir, it.inp, it.check_out, it.is_pure, it.reads);
        it.have_output = it.from_cache;
        if (it.from_cache) {
            RecordComptimeTrace(env.stats, env.trace, rq.call, 0.0, "cached");
        } else if (env.cacheonly) {
            it.skip = true;
        } else if (!it.want_native && env.steps == 0 &&
                   it.req_limit == env.limit && it.req_mem_mb == env.mem_mb) {
            string dirs_k;
            for (auto &ad : it.inp.alloweddirs) Append(dirs_k, ad, '\x1e');
            string gkey = cat(it.dir, "\x1f", it.inp.declared, "\x1f", dirs_k);
            jit_miss_groups[gkey].push_back(rqi);
        }
    }

    // Batch >=2 cache-missed JIT `#check #run` directives sharing context into 1 TinyCC compile!
    vector<string> all_chk_imps(items.size());
    for (size_t i = 0; i < items.size(); i++) all_chk_imps[i] = items[i].scoped_imports;
    for (auto &[gkey, grp] : jit_miss_groups) {
        if (grp.size() < 2) continue;
        auto &it0 = items[grp[0]];
        auto &rq0 = ast.check_requests[grp[0]];
        string bvpath = cat(it0.dir, PathStem(rq0.file), "#checkbatch", rq0.nth, ".goose");
        string batch_imps = UnionImportLines(all_chk_imps, grp);
        string bvtext = cat("import comptime;\n", batch_imps, "\n", it0.inp.declared, "fn main() {\n");
        for (auto idx : grp) {
            Append(bvtext, "    emit(\"\\n__GS_CHK_SEP__", idx, "\\n\");\n    ",
                   ast.check_requests[idx].call, ";\n");
        }
        bvtext += "}\n";
        Ast sub;
        sub.cttick = true;
        sub.ctsteps = env.steps;
        sub.ctstackdepth = env.stack_depth;
        sub.target = ast.target;
        sub.sink = [](const Diagnostic &) {};
        ParseProgram(sub, bvpath, env.stdlibdirs, DirOf(env.exe),
                     [&](const string &p) -> const string * { return p == bvpath ? &bvtext : nullptr; },
                     env.overlay);
        SeedComptimeOverlaidFiles(sub, it0.inp);
        if (sub.errors.empty()) ResolveTypeNames(sub);
        if (sub.errors.empty()) TypeCheckProgram(sub, false, false, true);
        if (!sub.errors.empty()) continue; // Fall back to per-item diagnostics.
        Purity pu(sub);
        pu.comptimeok = true;
        pu.Run();
        bool pureprog = sub.errors.empty();
        if (pureprog) {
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
        if (env.pureonly && !pureprog) continue; // Fall back per-item for accurate error attribution.
        ComptimeRun run;
        run.outer = &ast;
        run.purity = &purity;
        run.shared_tables = &snap_tables;
        run.limit = it0.req_limit;
        run.mem_limit_mb = ResolveComptimeMemLimitMB(it0.req_mem_mb);
        run.trace = env.trace; run.stats = env.stats;
        run.label = cat("#check batch (", grp.size(), ")");
        run.declared = it0.inp.declaredpaths;
        run.allowed_dirs = it0.inp.alloweddirs;
        run.strict = env.strict;
        int code = -1;
        try {
            code = RunComptimeJit(sub, run, bvpath, env.exe, it0.dir, env.steps, JIT_READ_TRACK,
                                  nullptr, env.pureonly);
        } catch (const CompileError &) {
            continue;
        }
        if (code != 0 || run.expired || run.mem_exceeded || run.failedat || !run.refused.empty() || (pureprog && !run.reads.empty()))
            continue; // Fall back to per-item error handling.
        // Split output by `\n__GS_CHK_SEP__<idx>\n`.
        size_t cur_slot = (size_t)-1;
        for (size_t pos = 0; pos < run.out.size(); ) {
            auto nl = run.out.find('\n', pos);
            size_t end = nl == string::npos ? run.out.size() : nl + 1;
            string_view ln(run.out.data() + pos, (nl == string::npos ? run.out.size() : nl) - pos);
            pos = end;
            if (ln.rfind("__GS_CHK_SEP__", 0) == 0) {
                cur_slot = (size_t)strtoull(string(ln.substr(14)).c_str(), nullptr, 10);
                continue;
            }
            if (cur_slot < items.size() && !ln.empty())
                items[cur_slot].check_out.append(ln.data(), ln.size()).push_back('\n');
        }
        string batch_abs_dir = ForwardSlashes(AbsolutePath(it0.dir.empty() ? "." : it0.dir));
        for (auto idx : grp) {
            items[idx].have_output = true;
            items[idx].from_cache = false;
            items[idx].is_pure = pureprog;
            items[idx].reads = run.reads;
            save_check_cache(items[idx].centry, batch_abs_dir, items[idx].check_out, pureprog, env.pureonly,
                             run.usedecls, run.used_full_decls, run.tables_used_mask, run.reads);
        }
    }

    for (size_t rqi = 0; rqi < ast.check_requests.size(); rqi++) {
        auto &rq = ast.check_requests[rqi];
        auto &it = items[rqi];
        if (it.skip) continue;
        if (!it.have_output && it.want_native) {
            // Tier Native (`#comptime(native)` / `--comptime-opt`): compile once with `--release`
            // into `$GOOSE_HOME/cas/<aa>/<bin_hash>` (full `par for`, `cuda_rt`, `io_ring`, `sqlite`),
            // stream live stderr progress, enforce time/RAM caps, and cache verdict output.
            auto bin_cas_key = cas::KeyHex("checkbin", it.bin_hex);
            auto ckpt_dir = cas::CheckpointDir(cas::KeyHex("checkckpt", cat(it.ch_hex, get_tables_hash_hex())));
            auto tmp_work = cas::SubDir("tmp");
            std::error_code ec;
            filesystem::create_directories(tmp_work, ec);
            filesystem::create_directories(ckpt_dir, ec);
            auto uniq = RandomHex16();
            #ifdef _WIN32
                auto bin_path = cas::ObjectPath(bin_cas_key, "exe");
                auto bin_tmp = cas::TempPathFor(bin_path, ".tmp.exe");
            #else
                auto bin_path = cas::ObjectPath(bin_cas_key);
                auto bin_tmp = cas::TempPathFor(bin_path, ".tmp");
            #endif
            auto tbl_path = cat(tmp_work, "/", it.ch_hex, ".", uniq, ".tables");
            auto out_path = cat(tmp_work, "/", it.ch_hex, ".", uniq, ".out.tmp");
            auto fail_path = cat(tmp_work, "/", it.ch_hex, ".", uniq, ".fail.tmp");
            auto mask_path = cat(tmp_work, "/", it.ch_hex, ".", uniq, ".mask.tmp");
            struct TempFilesGuard {
                vector<string> paths;
                ~TempFilesGuard() {
                    std::error_code e;
                    for (auto &p : paths) if (!p.empty()) filesystem::remove(p, e);
                }
            } tmp_guard;
            tmp_guard.paths = { tbl_path, out_path, fail_path, mask_path };
            if (!FileExists(bin_path)) {
                filesystem::create_directories(filesystem::path(bin_path).parent_path(), ec);
                auto vsrc_dir = it.dir.empty() ? tmp_work : AbsolutePath(it.dir);
                auto vsrc = cat(vsrc_dir, "/.goose_ct_", it.bin_hex, "_", uniq, ".goose");
                tmp_guard.paths.push_back(vsrc);
                tmp_guard.paths.push_back(bin_tmp);
                if (!WriteFileAtomic(vsrc, it.vtext)) {
                    vsrc = cat(tmp_work, "/.goose_ct_", it.bin_hex, "_", uniq, ".goose");
                    tmp_guard.paths.push_back(vsrc);
                    if (!WriteFileAtomic(vsrc, it.vtext)) {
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
                for (auto &cd : env.cdefines) {
                    bargv.push_back("-D");
                    bargv.push_back(cd);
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
                if (!cas::PublishFile(bin_tmp, bin_path)) {
                    Diagnostic d;
                    d.where = LocOf(rq.line);
                    d.message = d.text = cat("error: #comptime(native) failed to install binary: ", bin_path);
                    ast.Report(d);
                    continue;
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
                    for (auto it2 = saved.rbegin(); it2 != saved.rend(); ++it2) {
                        if (it2->had) SetEnvVar(it2->k, it2->v);
                        else UnsetEnvVar(it2->k);
                    }
                }
            } env_guard;
            env_guard.Set("GOOSE_CT_TABLES_FILE", tbl_path);
            env_guard.Set("GOOSE_CT_OUT_FILE", out_path);
            env_guard.Set("GOOSE_CT_FAIL_FILE", fail_path);
            env_guard.Set("GOOSE_CT_MASK_FILE", mask_path);
            env_guard.Set("GOOSE_CT_CKPT_DIR", ckpt_dir);
            auto nt0 = chrono::steady_clock::now();
            if (env.trace) {
                fprintf(stderr, "[comptime] start native: %s\n", rq.call.c_str());
                fflush(stderr);
            }
            bool timed_out = false, mem_exceeded = false;
            int64_t eff_mem = ResolveComptimeMemLimitMB(it.req_mem_mb);
            int64_t child_peak_mb = 0;
            int nrc = RunPassthroughBounded({ bin_path }, it.req_limit, eff_mem, timed_out, mem_exceeded,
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
                                         it.req_limit, " s");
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
            LoadFile(out_path, it.check_out);
            bool n_used_decls = true, n_used_full = true;
            uint64_t n_mask = 0;
            if (string mline; LoadFile(mask_path, mline) && !mline.empty()) {
                int ud = 1, uf = 1;
                unsigned long long um = 0;
                if (sscanf(mline.c_str(), "%d %d %llx", &ud, &uf, &um) == 3) {
                    n_used_decls = (ud != 0);
                    n_used_full = (uf != 0);
                    n_mask = (uint64_t)um;
                }
            }
            string n_abs_dir = ForwardSlashes(AbsolutePath(it.dir.empty() ? "." : it.dir));
            save_check_cache(it.centry, n_abs_dir, it.check_out, false, false, n_used_decls, n_used_full, n_mask, {});
            it.have_output = true;
            it.from_cache = false;
            it.is_pure = false;
        }
        if (!it.have_output) {
            Ast sub;
            sub.cttick = true;
            sub.ctsteps = env.steps;
            sub.ctstackdepth = env.stack_depth;
            sub.target = ast.target;
            sub.sink = ast.sink;
            ParseProgram(sub, it.vpath, env.stdlibdirs, DirOf(env.exe),
                         [&](const string &p) -> const string * { return p == it.vpath ? &it.vtext : nullptr; },
                         env.overlay);
            SeedComptimeOverlaidFiles(sub, it.inp);
            if (sub.errors.empty()) ResolveTypeNames(sub);
            if (sub.errors.empty()) TypeCheckProgram(sub, false, false, true);
            if (!sub.errors.empty()) {
                Diagnostic d;
                d.where = LocOf(rq.line);
                d.message = d.text = cat("error: #check #run program failed to compile: ", rq.call);
                ast.Report(d);
                continue;
            }
            Purity pu(sub);
            pu.comptimeok = true;
            pu.Run();
            bool pureprog = sub.errors.empty();
            string impurewhy;
            if (pureprog) {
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
            }
            if (env.pureonly && !pureprog) {
                Diagnostic d;
                d.where = LocOf(rq.line);
                d.message = d.text = cat("error: --comptime-pure: #check #run is not pure: ", impurewhy);
                ast.Report(d);
                continue;
            }
            ComptimeRun run;
            run.outer = &ast;
            run.purity = &purity;
            run.shared_tables = &snap_tables;
            run.limit = it.req_limit;
            run.mem_limit_mb = ResolveComptimeMemLimitMB(it.req_mem_mb);
            run.trace = env.trace; run.stats = env.stats;
            run.label = rq.call;
            run.declared = it.inp.declaredpaths;
            run.allowed_dirs = it.inp.alloweddirs;
            run.strict = env.strict;
            int code = RunComptimeJit(sub, run, it.vpath, env.exe, it.dir, env.steps, JIT_READ_TRACK,
                                      nullptr, env.pureonly);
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
            if (pureprog && !run.reads.empty()) {
                Diagnostic d;
                d.where = LocOf(rq.line);
                d.message = d.text = cat("error: pure #check #run opened ", run.reads[0]);
                ast.Report(d);
                continue;
            }
            it.check_out = std::move(run.out);
            it.have_output = true;
            it.from_cache = false;
            it.is_pure = pureprog;
            it.reads = std::move(run.reads);
            string s_abs_dir = ForwardSlashes(AbsolutePath(it.dir.empty() ? "." : it.dir));
            save_check_cache(it.centry, s_abs_dir, it.check_out, pureprog, env.pureonly,
                             run.usedecls, run.used_full_decls, run.tables_used_mask, it.reads);
        }
        if (!frozen) {
            ast.comptime_tcb.push_back({
                "check", rq.call, rq.file, rq.line.line,
                it.want_native, it.is_pure, it.from_cache, it.reads
            });
        }
        auto &check_out = it.check_out;
        auto find_target_fn = [&](const string &cmd, const string &fname) -> SFunction * {
            for (auto sf : ast.functions)
                if (sf->qname == fname) return sf;
            Diagnostic d;
            d.where = LocOf(rq.line);
            d.message = d.text = cat("error: #check #run: unknown function for ", cmd, ": ", fname);
            ast.Report(d);
            return nullptr;
        };
        auto reject_frozen = [&](const string &cmd) -> bool {
            if (!frozen) return false;
            Diagnostic d;
            d.where = LocOf(rq.line);
            d.message = d.text = cat("error: #check #run emitted ", cmd,
                                     " during frozen verification phase (one-way phase ratchet)");
            ast.Report(d);
            return true;
        };
        // Phase A: apply all AST-mutating directives first (tracking `mutated_checks` & `need_recheck`).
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
            if (env.cacheonly) continue;
            if (cmd == "REQUIRES" || cmd == "ENSURES") {
                if (reject_frozen(cmd)) continue;
                auto t2 = line.find('\t', t1 + 1);
                if (t2 == string::npos) continue;
                auto fname = line.substr(t1 + 1, t2 - t1 - 1);
                auto expr = UnescapeDirectiveField(string_view(line).substr(t2 + 1));
                auto target = find_target_fn(cmd, fname);
                if (!target) continue;
                if (InjectContractClause(ast, target, cmd == "ENSURES", expr, rq.line.fileidx)) {
                    need_recheck = true;
                    if (mutated_checks) mutated_checks->insert(rqi);
                } else {
                    Diagnostic d;
                    d.where = LocOf(rq.line);
                    d.message = d.text = cat("error: #check #run: failed to parse ", cmd, " clause for ", fname, ": ", expr);
                    ast.Report(d);
                }
            } else if (cmd == "SHADOW_CHECK") {
                if (reject_frozen(cmd)) continue;
                auto t2 = line.find('\t', t1 + 1);
                if (t2 == string::npos) continue;
                auto fname = line.substr(t1 + 1, t2 - t1 - 1);
                auto t3 = line.find('\t', t2 + 1);
                auto ref_name = UnescapeDirectiveField(
                    t3 == string::npos ? string_view(line).substr(t2 + 1)
                                       : string_view(line).substr(t2 + 1, t3 - t2 - 1));
                string fallback_name;
                uint64_t sample_every = 64;
                bool bad_sample = ref_name.empty();
                if (t3 != string::npos) {
                    auto t4 = line.find('\t', t3 + 1);
                    fallback_name = UnescapeDirectiveField(
                        t4 == string::npos ? string_view(line).substr(t3 + 1)
                                           : string_view(line).substr(t3 + 1, t4 - t3 - 1));
                    if (t4 != string::npos) {
                        auto sstr = UnescapeDirectiveField(string_view(line).substr(t4 + 1));
                        if (sstr.empty()) bad_sample = true;
                        else {
                            uint64_t v = 0;
                            for (char ch : sstr) {
                                if (ch < '0' || ch > '9' || v > 65536) { bad_sample = true; break; }
                                v = v * 10 + (uint64_t)(ch - '0');
                            }
                            if (v < 1 || v > 65536 || (v & (v - 1)) != 0) bad_sample = true;
                            sample_every = v;
                        }
                    }
                    if (fallback_name.empty()) bad_sample = true;
                }
                auto target = find_target_fn(cmd, fname);
                if (!target) continue;
                auto mark_shadow = [&]() {
                    // Always classify as `shadow_tested` (never `proved`).
                    target->shadow_tested = true;
                    target->shadow_ref = ref_name;
                    if (target->line.fileidx >= 0 && target->line.line >= 1)
                        MergeVerdictBadge(ast.spec_badges[target->line.fileidx], target->line.line,
                                          fallback_name.empty() ? cat("shadow_tested vs ", ref_name)
                                                                : cat("shadow_tested vs ", ref_name, " (fallback ", fallback_name, ")"));
                    if (mutated_checks) mutated_checks->insert(rqi);
                };
                if (!bad_sample && ast.target.release && fallback_name.empty()) {
                    if (target->shadow_wrapped) {
                        Diagnostic d;
                        d.where = LocOf(rq.line);
                        d.message = d.text = cat("error: #check #run: duplicate SHADOW_CHECK for ", fname);
                        ast.Report(d);
                        continue;
                    }
                    target->shadow_wrapped = true;
                    mark_shadow();
                    continue;
                }
                if (!bad_sample && InjectShadowWrapper(ast, target, ref_name, rq.line.fileidx, fallback_name, sample_every)) {
                    mark_shadow();
                    need_recheck = true;
                } else {
                    Diagnostic d;
                    d.where = LocOf(rq.line);
                    d.message = d.text = cat("error: #check #run: failed to inject SHADOW_CHECK for ", fname, " -> ", ref_name);
                    ast.Report(d);
                }
            } else if (cmd == "INSERT_BEFORE" || cmd == "WRAP_FN" || cmd == "REGISTER_MUTANT") {
                if (reject_frozen(cmd)) continue;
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
                    auto t3 = line.find('\t', t2 + 1);
                    auto t4 = t3 == string::npos ? string::npos : line.find('\t', t3 + 1);
                    if (t3 == string::npos || t4 == string::npos) continue;
                    auto guard = UnescapeDirectiveField(string_view(line).substr(t3 + 1, t4 - t3 - 1));
                    auto mstmt = UnescapeDirectiveField(string_view(line).substr(t4 + 1));
                    before_code = cat("if (", guard, ") {\n", mstmt, "\n}");
                }
                if (InstrumentFnBody(ast, target, before_code, after_code, rq.line.fileidx)) {
                    need_recheck = true;
                    if (mutated_checks) mutated_checks->insert(rqi);
                } else {
                    Diagnostic d;
                    d.where = LocOf(rq.line);
                    d.message = d.text = cat("error: #check #run: failed to parse ", cmd, " instrumentation for ", fname);
                    ast.Report(d);
                }
            }
        }
    }

    // Phase B: emit non-mutating diagnostics & badges. When Pass 1 mutated the AST (`need_recheck`),
    // only emit for mutated checks here — non-mutating checks will run cleanly ONCE in Pass 2 (`frozen`)
    // against the freshly re-snapshotted post-edit AST (preventing duplicate WARN/NOTE and stale ERRORs).
    for (size_t rqi = 0; rqi < ast.check_requests.size(); rqi++) {
        auto &rq = ast.check_requests[rqi];
        auto &it = items[rqi];
        if (it.skip || !it.have_output) continue;
        if (!frozen && need_recheck && (!mutated_checks || !mutated_checks->count(rqi))) continue;
        auto &check_out = it.check_out;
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
                auto msg = UnescapeDirectiveField(string_view(line).substr(t3 + 1));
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
                if (IsCompilerOwnedBadge(msg)) {
                    ast.Warn(LocOf(rq.line), cat("ignoring reserved compiler proof badge `", msg, "` from user #check #run"));
                    continue;
                }
                int fidx = find_file_idx(f);
                if (fidx >= 0 && ln >= 1) MergeVerdictBadge(ast.spec_badges[fidx], ln, msg);
            } else if (cmd == "BADGE_SYM") {
                auto t2 = line.find('\t', t1 + 1);
                if (t2 == string::npos) continue;
                auto sym = line.substr(t1 + 1, t2 - t1 - 1);
                auto msg = UnescapeDirectiveField(string_view(line).substr(t2 + 1));
                if (IsCompilerOwnedBadge(msg)) {
                    ast.Warn(LocOf(rq.line), cat("ignoring reserved compiler proof badge `", msg, "` from user #check #run"));
                    continue;
                }
                Line loc {};
                bool found_sym = false;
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
int RunCodemod(Ast &ast, const Purity &purity, const string &codemod_path,
               const ComptimeEnv &env, bool check_only, FILE *msgs) {
    Ast sub;
    sub.cttick = true;
    sub.ctsteps = env.steps;
    sub.ctstackdepth = env.stack_depth;
    sub.sink = ast.sink;
    ParseProgram(sub, codemod_path, env.stdlibdirs, DirOf(env.exe), {}, env.overlay);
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
    int code = RunComptimeJit(sub, run, codemod_path, env.exe, "", env.steps, JIT_READ_STRICT_ONLY,
                              nullptr, env.pureonly);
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
            auto msg = UnescapeDirectiveField(string_view(line).substr(t3 + 1));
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
