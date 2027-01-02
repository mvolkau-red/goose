// Phase 29B: Resident Incremental Dev Compiler (`goose dev`).
// Keeps the compiled Ast, CodeGen, ShardedProgram, and cached libtcc object paths
// in RAM inside `goose dev`. On a 1-file body-only edit (identical lexical interface
// hash and identical callee FnRecord effect summary), re-parses, re-typechecks,
// re-emits, and libtcc-compiles ONLY the edited function/shard (~15-30 ms on 96k LOC),
// falling back cleanly to a full in-process rebuild on any interface or summary change.
#pragma once
#ifdef _WIN32
#include <process.h>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#ifdef near
#undef near
#endif
#ifdef far
#undef far
#endif
#else
#include <errno.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/inotify.h>
#include <poll.h>
#elif defined(__APPLE__)
#include <sys/event.h>
#include <sys/time.h>
#include <fcntl.h>
#endif
#endif

namespace goose {

struct ResidentDevCapture {
    bool active = false;
    bool valid = false;
    unique_ptr<Ast> ast;
    unique_ptr<CodeGen> cg;
    ShardedProgram sharded;
    ResidentLinkInfo link_info;
    string builddir;
    string tcc_libpath;
    bool has_native_pkgs = false;
    unordered_set<FnSpec *> pure_specs;

    void CleanupResObjs() {
        for (auto &o : link_info.shard_objs) {
            if (o.find("/res_shard_") != string::npos) {
                std::error_code rmec;
                filesystem::remove(filesystem::path(o), rmec);
            }
        }
    }

    ~ResidentDevCapture() { CleanupResObjs(); }

    void Clear() {
        CleanupResObjs();
        valid = false;
        cg.reset();
        ast.reset();
        sharded = ShardedProgram {};
        link_info = ResidentLinkInfo {};
        builddir.clear();
        tcc_libpath.clear();
        has_native_pkgs = false;
        pure_specs.clear();
    }
};

static thread_local ResidentDevCapture *g_resident_capture = nullptr;

struct ResidentDevSession {
    string exe;
    string target;
    bool hot_shared = false;
    ResidentDevCapture cap;

    struct TrackedFile {
        int fileidx = -1;
        string path;
        string abs_path;
        string norm_path;
        uint64_t mtime = 0;
        uint64_t fsize = 0;
        string source;
        uint64_t iface_hash = 0;
        vector<FnBodySpan> spans;
        unordered_map<string, vector<SFunction *>> fns_by_name;
    };

    static string NormPath(const string &p) {
        auto s = ForwardSlashes(AbsolutePath(p));
        #ifdef _WIN32
            for (auto &ch : s) ch = (char)tolower((unsigned char)ch);
        #endif
        return s;
    }

    static bool FileStamp(const string &p, uint64_t &mt, uint64_t &sz, bool *is_recent = nullptr) {
        std::error_code ec;
        auto wt = filesystem::last_write_time(p, ec);
        if (ec) return false;
        auto fsz = filesystem::file_size(p, ec);
        if (ec) return false;
        mt = (uint64_t)wt.time_since_epoch().count();
        sz = (uint64_t)fsz;
        if (is_recent) {
            auto now = filesystem::file_time_type::clock::now();
            *is_recent = (wt > now) || (now - wt) <= chrono::seconds(2);
        }
        return true;
    }
    vector<TrackedFile> files;
    deque<unique_ptr<string>> pinned_sources; // Keeps edited source buffers alive for AST string_views.
    unordered_map<string, string> proto_by_cname;
    uint64_t edit_seq = 0;

    static string ExtractCNameFromProto(string_view ln) {
        auto lp = ln.find('(');
        if (lp == string_view::npos || lp == 0) return {};
        size_t ne = lp;
        while (ne > 0 && ln[ne - 1] == ' ') ne--;
        size_t ns = ne;
        while (ns > 0 && (isalnum((unsigned char)ln[ns - 1]) || ln[ns - 1] == '_')) ns--;
        return ns < ne ? string(ln.substr(ns, ne - ns)) : string();
    }

    void IndexSession() {
        files.clear();
        proto_by_cname.clear();
        if (!cap.valid || !cap.ast || !cap.cg) return;
        for (size_t fi = 0; fi < cap.ast->sources.size(); fi++) {
            auto &src_entry = cap.ast->sources[fi];
            if (src_entry.first.empty() || src_entry.first[0] == '<' || !src_entry.second) continue;
            TrackedFile tf;
            tf.fileidx = (int)fi;
            tf.path = src_entry.first;
            tf.abs_path = AbsolutePath(src_entry.first);
            tf.norm_path = NormPath(src_entry.first);
            FileStamp(tf.abs_path, tf.mtime, tf.fsize);
            tf.source = *src_entry.second;
            tf.iface_hash = ScanFileInterface(tf.source, tf.path, tf.spans);
            files.push_back(std::move(tf));
        }
        unordered_map<int, size_t> file_slot;
        for (size_t i = 0; i < files.size(); i++) file_slot[files[i].fileidx] = i;
        for (auto sf : cap.ast->functions) {
            if (!sf || sf->isextern || sf->isnested || !sf->body) continue;
            auto it = file_slot.find(sf->line.fileidx);
            if (it != file_slot.end())
                files[it->second].fns_by_name[string(sf->name)].push_back(sf);
        }
        for (auto &ln : cap.sharded.proto_lines) {
            auto cn = ExtractCNameFromProto(ln);
            if (!cn.empty()) proto_by_cname.emplace(std::move(cn), ln);
        }
    }

    // Run a full in-process `--fast --no-z3` build, capturing Ast/CodeGen/ShardedProgram.
    int FullBuild(const string &out_bin, int (*run_main)(int, char **)) {
        cap.Clear();
        cap.active = !hot_shared;
        vector<string> sargs = { exe, "build", "--fast", "--no-z3", "-O0" };
        if (hot_shared) sargs.push_back("--shared");
        sargs.push_back("-o");
        sargs.push_back(out_bin);
        sargs.push_back(target);
        vector<char *> argv;
        argv.reserve(sargs.size());
        for (auto &s : sargs) argv.push_back(s.data());

        ResidentDevCapture *prev = g_resident_capture;
        g_resident_capture = cap.active ? &cap : nullptr;
        int rc = run_main((int)argv.size(), argv.data());
        g_resident_capture = prev;
        cap.active = false;
        if (rc == 0 && cap.valid) IndexSession();
        return rc;
    }

    // Collect any missing function prototypes referenced by `new_code` that aren't yet in `shard_body`.
    void CollectMissingProtos(string_view new_code, string_view shard_body, string &extra_protos) const {
        if (proto_by_cname.empty()) return;
        set<string> added;
        const char *s = new_code.data();
        size_t i = 0, n = new_code.size();
        while (i < n) {
            unsigned char c = (unsigned char)s[i];
            if (c == '"') {
                i++;
                while (i < n && s[i] != '"') { if (s[i] == '\\' && i + 1 < n) i++; i++; }
                if (i < n) i++;
                continue;
            }
            if (isalpha(c) || c == '_') {
                size_t st = i++;
                while (i < n && (isalnum((unsigned char)s[i]) || s[i] == '_')) i++;
                size_t len = i - st;
                if ((i < n && s[i] == '(') ||
                    (len >= 3 && s[st] == 'g' && s[st + 1] == 's' && s[st + 2] == '_')) {
                    string name(s + st, len);
                    auto it = proto_by_cname.find(name);
                    if (it != proto_by_cname.end() && !added.count(name) &&
                        shard_body.find(it->second) == string_view::npos &&
                        extra_protos.find(it->second) == string::npos) {
                        added.insert(name);
                        extra_protos.append(it->second);
                    }
                }
            } else i++;
        }
    }

    double last_scan_ms = 0, last_ptc_ms = 0, last_cg_ms = 0, last_cc_ms = 0, last_link_ms = 0;

    // Result: 0 = ok (wrote out_bin), 1 = syntax/type error (keep old exe), 2 = unchanged (no rebuild needed), -1 = need full rebuild.
    int TryIncrementalRebuild(const string &out_bin, const string &changed_hint = {}) {
        last_scan_ms = last_ptc_ms = last_cg_ms = last_cc_ms = last_link_ms = 0;
        auto t_start = chrono::steady_clock::now();
        auto ms_since = [](auto t0) {
            return chrono::duration<double, milli>(chrono::steady_clock::now() - t0).count();
        };
        if (hot_shared || !cap.valid || !cap.ast || !cap.cg || !cap.link_info.valid ||
            !cap.ast->gpu_reqs.empty())
            return -1;

        // Detect which tracked file(s) changed on disk (fast-path single hinted file when known,
        // otherwise stat() first so unchanged files are never read from disk).
        int changed_idx = -1;
        string new_src;
        if (!changed_hint.empty()) {
            auto hnorm = NormPath(changed_hint);
            for (size_t i = 0; i < files.size(); i++) {
                if (files[i].norm_path == hnorm) {
                    if (!LoadFile(files[i].abs_path, new_src)) return -1;
                    if (new_src == files[i].source) {
                        FileStamp(files[i].abs_path, files[i].mtime, files[i].fsize);
                        return 2;
                    }
                    changed_idx = (int)i;
                    break;
                }
            }
        }
        if (changed_idx < 0) {
            for (size_t i = 0; i < files.size(); i++) {
                uint64_t mt = 0, sz = 0;
                bool is_recent = false;
                if (FileStamp(files[i].abs_path, mt, sz, &is_recent) &&
                    mt == files[i].mtime && sz == files[i].fsize && !is_recent)
                    continue;
                string cur;
                if (!LoadFile(files[i].abs_path, cur)) return -1;
                if (cur != files[i].source) {
                    if (changed_idx >= 0) return -1;  // >1 file changed -> full rebuild.
                    changed_idx = (int)i;
                    new_src = std::move(cur);
                } else {
                    files[i].mtime = mt;
                    files[i].fsize = sz;
                }
            }
        }
        if (changed_idx < 0) return 2;  // No file content changed.

        auto &tf = files[changed_idx];
        vector<FnBodySpan> new_spans;
        uint64_t new_iface = ScanFileInterface(new_src, tf.path, new_spans);
        if (new_iface == 0 || new_iface != tf.iface_hash || new_spans.size() != tf.spans.size()) return -1;

        // Match changed spans against pre-indexed top-level non-extern functions in `tf.fileidx`.
        const auto &fns_by_name = tf.fns_by_name;

        // Token-level body equality (skips comments and whitespace for comment-immune 0 ms saves),
        // also tracking whether any token shifted line number within the body (catches zero-net-newline shifts).
        auto body_tokens_equal = [](string_view a, string_view b, bool *tok_lines_shifted = nullptr) -> bool {
            if (tok_lines_shifted) *tok_lines_shifted = false;
            if (a == b) return true;
            try {
                string sa(a), sb(b);
                Lexer la("", sa.c_str()), lb("", sb.c_str());
                while (la.tok != T_EOF && lb.tok != T_EOF) {
                    if (la.tok != lb.tok || la.attr != lb.attr) return false;
                    if (tok_lines_shifted && la.line != lb.line) *tok_lines_shifted = true;
                    la.Next();
                    lb.Next();
                }
                return la.tok == T_EOF && lb.tok == T_EOF;
            } catch (const CompileError &) {
                return false;
            }
        };

        // Find which functions changed body tokens (comment & whitespace edits are ignored,
        // EXCEPT when `src_line`, `//#line`, or a trap/abort location in the function's shard shifted lines!).
        auto count_lines_before = [](const string &s, size_t off) -> size_t {
            size_t n = 0;
            for (size_t k = 0; k < off && k < s.size(); k++) if (s[k] == '\n') n++;
            return n;
        };
        auto fn_has_trap_loc = [&](SFunction *sf) -> bool {
            if (!sf || sf->specs.size() != 1 || !sf->specs[0]) return true;
            auto sp = sf->specs[0];
            for (size_t s = 0; s < cap.sharded.shard_specs.size(); s++) {
                for (auto &sr : cap.sharded.shard_specs[s]) {
                    if (sr.sp != sp) continue;
                    const auto &sb = cap.sharded.shards[s].second;
                    if (sr.off + sr.len > sb.size()) return true;
                    string_view fn_c(sb.data() + sr.off, sr.len);
                    return fn_c.find("gs_abort_loc(") != string_view::npos ||
                           fn_c.find("gs_loc") != string_view::npos ||
                           fn_c.find("gs_file") != string_view::npos ||
                           fn_c.find("gs_abort(") != string_view::npos ||
                           fn_c.find("gs_trap") != string_view::npos;
                }
            }
            // Fail closed if spec was merged or inlined into callers (`!sp->live` non-inline is dead).
            return sp->live || sf->isinline || ParseFnHintNotes(sf->notes).inl || sp->cinline;
        };
        // Fail closed to full rebuild whenever `//#line ` directives are present or edited so
        // `cap.ast->linemaps`, `fileidx_refs`, and top-level/body offsets can never go stale.
        if (tf.source.find("//#line ") != string::npos || new_src.find("//#line ") != string::npos)
            return -1;
        vector<pair<size_t, SFunction *>> changed_fns;
        for (size_t i = 0; i < new_spans.size(); i++) {
            auto &os = tf.spans[i];
            auto &ns = new_spans[i];
            string_view ob(tf.source.data() + os.open_off, os.close_off - os.open_off + 1);
            string_view nb(new_src.data() + ns.open_off, ns.close_off - ns.open_off + 1);
            bool tok_shifted = false;
            bool loc_sensitive = ob.find("src_line") != string_view::npos ||
                                 nb.find("src_line") != string_view::npos;
            bool changed = loc_sensitive
                ? (ob != nb || count_lines_before(tf.source, os.open_off) != count_lines_before(new_src, ns.open_off))
                : !body_tokens_equal(ob, nb, &tok_shifted);
            bool lines_shifted = tok_shifted ||
                                 count_lines_before(tf.source, os.open_off) != count_lines_before(new_src, ns.open_off);
            auto it = fns_by_name.find(ns.name);
            if (!changed && lines_shifted) {
                if (it == fns_by_name.end()) return -1;
                if (it->second.size() != 1) {
                    for (auto *ov : it->second) if (fn_has_trap_loc(ov)) return -1;
                } else if (fn_has_trap_loc(it->second[0])) {
                    changed = true;
                }
            }
            if (changed) {
                if (it == fns_by_name.end() || it->second.size() != 1) return -1;
                changed_fns.push_back({ i, it->second[0] });
            }
        }
        if (changed_fns.empty()) {
            // Comment or whitespace-only edit (top-level or inside function bodies)!
            tf.source = std::move(new_src);
            tf.spans = std::move(new_spans);
            FileStamp(tf.abs_path, tf.mtime, tf.fsize);
            last_scan_ms = ms_since(t_start);
            return 2;
        }

        // Stage 38B: Support single- OR multi-function body edits within the SAME shard
        // with full transactional rollback across all edited specs on any error or ABI change.
        struct FnEdit {
            size_t edit_fi = 0;
            SFunction *sf = nullptr;
            FnSpec *sp = nullptr;
            size_t found_p = 0;
            Block *old_body = nullptr;
            vector<VarDef *> old_params;
            FnRecord old_record;
            vector<VarDef *> old_classroots;
            vector<size_t> moved_split;
            vector<pair<size_t, VarDef *>> moved_known;
            bool rechecked = false;
            bool abi_committed = false;
            string fn_c;
            string static_data;
        };
        vector<FnEdit> edits;
        edits.reserve(changed_fns.size());
        size_t found_s = (size_t)-1;
        unordered_set<size_t> seen_p;
        unordered_map<FnSpec *, size_t> edit_by_spec;
        for (auto &[edit_fi, sf] : changed_fns) {
            if (sf->IsGeneric() || sf->isnested || sf->iscoro || sf->coro || sf->isthread ||
                sf->issimd || sf->isextern || sf->isinline || ParseFnHintNotes(sf->notes).inl ||
                sf->specs.size() != 1 || Ast::IsGpuKernel(sf))
                return -1;
            // Sound non-comptime `pure fn` incremental recheck: fall back if any comptime/auto-bake
            // or top-level const assert could depend on `sf`.
            if (sf->ispure && (HasNote(sf->notes, "const_check") || HasNote(sf->notes, "expect") ||
                               !cap.ast->comptime_tcb.empty() || cap.ast->nbakes > 0 ||
                               !cap.ast->runsites.empty() || !cap.ast->whole_program_inserts.empty() ||
                               !cap.ast->top_const_asserts.empty()))
                return -1;
            auto sp = sf->specs[0];
            if (!sp || !sp->live || sp->inprogress || sp->incycle || sp->failed ||
                sp->cinline || cap.cg->merged_reps.count(sp))
                return -1;
            size_t s_idx = (size_t)-1, p_idx = (size_t)-1;
            for (size_t si = 0; si < cap.sharded.shard_specs.size() && s_idx == (size_t)-1; si++) {
                if (cap.sharded.shard_fileidx[si] != tf.fileidx) continue;
                for (size_t pi = 0; pi < cap.sharded.shard_specs[si].size(); pi++) {
                    if (cap.sharded.shard_specs[si][pi].sp == sp) {
                        s_idx = si; p_idx = pi; break;
                    }
                }
            }
            if (s_idx == (size_t)-1) return -1;
            if (found_s == (size_t)-1) found_s = s_idx;
            else if (s_idx != found_s) return -1; // Cross-shard multi-fn edit -> full rebuild.
            if (!seen_p.insert(p_idx).second) return -1;
            edit_by_spec[sp] = edits.size();
            edits.push_back({ edit_fi, sf, sp, p_idx, sp->body, sp->params, sp->record, sp->classroots, {}, {}, false, false, {}, {} });
        }

        last_scan_ms = ms_since(t_start);
        auto t_ptc = chrono::steady_clock::now();
        auto err_before = cap.ast->errors.size();
        auto rollback_all = [&]() {
            for (size_t ei = edits.size(); ei-- > 0;) {
                auto &ed = edits[ei];
                if (ed.abi_committed) {
                    for (size_t pi : ed.moved_split) {
                        cap.cg->splitroots.erase(ed.sp->params[pi]);
                        cap.cg->splitroots.insert(ed.old_params[pi]);
                    }
                    for (auto &[pi, owner] : ed.moved_known) {
                        cap.cg->knownrootparams.erase(ed.sp->params[pi]);
                        cap.cg->knownrootparams[ed.old_params[pi]] = owner;
                    }
                }
                if (ed.rechecked) {
                    ed.sp->body = ed.old_body;
                    ed.sp->params = std::move(ed.old_params);
                    ed.sp->record = std::move(ed.old_record);
                    ed.sp->classroots = std::move(ed.old_classroots);
                }
            }
            cap.ast->errors.resize(err_before);
        };

        // Pass 1: Parse & re-typecheck every edited function body in this shard.
        for (auto &ed : edits) {
            auto &ns = new_spans[ed.edit_fi];
            int start_line = 1;
            for (size_t ci = 0; ci < ns.open_off; ci++) if (new_src[ci] == '\n') start_line++;
            pinned_sources.push_back(make_unique<string>(new_src.substr(ns.open_off, ns.close_off - ns.open_off + 1)));
            Block *new_body = ParseFnBodyAt(*cap.ast, tf.path, *pinned_sources.back(), tf.fileidx, start_line, ed.sf);
            if (!new_body) {
                rollback_all();
                return 1;
            }
            auto st = RecheckSingleFnSpec(*cap.ast, ed.sp, new_body);
            if (st != RECHECK_OK) {
                rollback_all();
                return st == RECHECK_ERROR ? 1 : -1;
            }
            ed.rechecked = true;
            // Verify edited `pure fn` bodies remain strictly pure via canonical `Purity` rules;
            // fall back on any violation so full `Purity::Run()` emits the exact diagnostic.
            if (ed.sf->ispure && !Purity::CheckSingleSpecStillPure(*cap.ast, ed.sp, cap.pure_specs)) {
                rollback_all();
                return -1;
            }
            if (ed.sp->params.size() != ed.old_params.size()) {
                rollback_all();
                return -1;
            }
            for (size_t pi = 0; pi < ed.old_params.size(); pi++) {
                if (cap.cg->splitroots.count(ed.old_params[pi])) {
                    if (ed.sp->params[pi]->captured || ed.sp->params[pi]->isvar) { rollback_all(); return -1; }
                    ed.moved_split.push_back(pi);
                }
                if (auto kit = cap.cg->knownrootparams.find(ed.old_params[pi]); kit != cap.cg->knownrootparams.end()) {
                    if (ed.sp->params[pi]->captured || ed.sp->params[pi]->isvar) { rollback_all(); return -1; }
                    ed.moved_known.push_back({ pi, kit->second });
                }
            }
        }

        // Pass 2: Re-verify whole-program `splitroots` / `knownrootparams` invariants for every edited spec.
        if (!cap.cg->splitroots.empty() || !cap.cg->knownrootparams.empty()) {
            vector<unordered_set<size_t>> split_sets(edits.size());
            vector<unordered_map<size_t, VarDef *>> known_maps(edits.size());
            for (size_t ei = 0; ei < edits.size(); ei++) {
                for (size_t pi : edits[ei].moved_split) split_sets[ei].insert(pi);
                for (auto &[pi, ow] : edits[ei].moved_known) known_maps[ei][pi] = ow;
            }
            for (size_t ei = 0; ei < edits.size(); ei++) {
                auto &ed = edits[ei];
                if (!ed.sp->body) continue;
                bool param_abi_ok = true;
                unordered_set<const VarDef *> split_aliases;
                for (size_t pi : ed.moved_split) split_aliases.insert(ed.sp->params[pi]);
                unordered_map<const VarDef *, VarDef *> known_owner;
                for (auto &[pi, owner] : ed.moved_known) known_owner[ed.sp->params[pi]] = owner;
                set<const Node *> handled;
                auto is_root_ref = [&](const VarDef *v) {
                    return v && v->type && v->type->kind == TY_REF && !v->type->ref->optional &&
                           v->type->ref->sub && !v->isvar && !v->captured && cap.cg->IsRoot(v->type->ref->sub);
                };
                auto is_alias = [&](Node *x) -> bool {
                    auto id = Is<Ident>(x);
                    return id && id->vdef && split_aliases.count(id->vdef) != 0;
                };
                auto resolve_known = [&](Node *x) -> VarDef * {
                    if (!x) return nullptr;
                    if (auto un = Is<Unary>(x); un && un->op == T_BITAND) x = un->child;
                    auto id = Is<Ident>(x);
                    if (!id || !id->vdef) return nullptr;
                    if (id->vdef->isglobal && id->vdef->type && cap.cg->IsRoot(id->vdef->type))
                        return id->vdef;
                    auto it = known_owner.find(id->vdef);
                    return it != known_owner.end() ? it->second : nullptr;
                };
                auto has_split_or_known = [&](FnSpec *k) -> bool {
                    if (!k) return false;
                    if (auto it = edit_by_spec.find(k); it != edit_by_spec.end())
                        return !edits[it->second].moved_split.empty() || !edits[it->second].moved_known.empty();
                    for (auto p : k->params)
                        if (cap.cg->splitroots.count(p) || cap.cg->knownrootparams.count(p)) return true;
                    return false;
                };
                auto bind_alias = [&](VarDef *d, Node *init) {
                    if (is_alias(init) && is_root_ref(d) && cap.cg->TEq(d->type, init->exprtype)) {
                        split_aliases.insert(d);
                        handled.insert(init);
                    }
                    if (is_root_ref(d)) {
                        if (auto ow = resolve_known(init)) known_owner[d] = ow;
                    }
                };
                function<void(Node *)> walk = [&](Node *n) {
                    if (!n || !param_abi_ok) return;
                    if (auto vd = Is<VarDecl>(n); vd && vd->defs.size() == vd->inits.size())
                        for (size_t i = 0; i < vd->defs.size(); i++) bind_alias(vd->defs[i], vd->inits[i]);
                    if (auto c = Is<Call>(n)) {
                        if (c->fvbody)
                            for (size_t i = 0; i < c->fvparams.size() && i < c->args.size(); i++)
                                bind_alias(c->fvparams[i], c->args[i]);
                        if (c->spec && c->builtin < 0 && c->dispatch.empty()) {
                            auto an = cap.cg->CallArgNodes(c, c->spec->params.size());
                            auto eit_k = edit_by_spec.find(c->spec);
                            for (size_t i = 0; i < an.size(); i++) {
                                if (is_alias(an[i])) {
                                    bool callee_split = (eit_k != edit_by_spec.end())
                                        ? (split_sets[eit_k->second].count(i) != 0)
                                        : (cap.cg->splitroots.count(c->spec->params[i]) != 0);
                                    if (callee_split) handled.insert(an[i]);
                                    else { param_abi_ok = false; return; }
                                }
                                VarDef *want_owner = nullptr;
                                if (eit_k != edit_by_spec.end()) {
                                    auto &km = known_maps[eit_k->second];
                                    if (auto mit = km.find(i); mit != km.end()) want_owner = mit->second;
                                } else if (auto kit = cap.cg->knownrootparams.find(c->spec->params[i]);
                                           kit != cap.cg->knownrootparams.end()) {
                                    want_owner = kit->second;
                                }
                                if (want_owner && resolve_known(an[i]) != want_owner) {
                                    param_abi_ok = false;
                                    return;
                                }
                            }
                        } else if (has_split_or_known(c->spec)) {
                            param_abi_ok = false;
                            return;
                        }
                        for (auto k : c->dispatch)
                            if (has_split_or_known(k)) { param_abi_ok = false; return; }
                        for (auto &[t, k] : c->fmtspecs)
                            if (has_split_or_known(k)) { param_abi_ok = false; return; }
                        for (auto &[fv, v] : c->fvremap)
                            if (split_aliases.count(v)) { param_abi_ok = false; return; }
                    }
                    if (auto d = Is<Dot>(n); d && d->IsField() && d->fieldidx >= 0 && is_alias(d->obj))
                        handled.insert(d->obj);
                    if (is_alias(n) && !handled.count(n)) { param_abi_ok = false; return; }
                    RunChildren(n, walk);
                };
                walk(ed.sp->body);
                if (!param_abi_ok) { rollback_all(); return -1; }
            }
        }
        for (auto &ed : edits) {
            for (size_t pi : ed.moved_split) {
                cap.cg->splitroots.erase(ed.old_params[pi]);
                cap.cg->splitroots.insert(ed.sp->params[pi]);
            }
            for (auto &[pi, owner] : ed.moved_known) {
                cap.cg->knownrootparams.erase(ed.old_params[pi]);
                cap.cg->knownrootparams[ed.sp->params[pi]] = owner;
            }
            ed.abi_committed = true;
        }

        last_ptc_ms = ms_since(t_ptc);
        auto t_cg = chrono::steady_clock::now();
        // Pass 3: Re-emit all edited specs before mutating shard text (transactional rollback on failure).
        for (auto &ed : edits) {
            if (!cap.cg->EmitSingleSpec(ed.sp, ed.fn_c, ed.static_data)) {
                rollback_all();
                return -1;
            }
        }
        auto &sbody = cap.sharded.shards[found_s].second;
        auto &sranges = cap.sharded.shard_specs[found_s];
        string saved_sbody = sbody;
        auto saved_sranges = sranges;
        auto rollback_shard = [&](const string &bad_obj) {
            sbody = std::move(saved_sbody);
            sranges = std::move(saved_sranges);
            rollback_all();
            if (!bad_obj.empty()) {
                std::error_code rmec;
                filesystem::remove(filesystem::path(bad_obj), rmec);
                filesystem::remove(filesystem::path(cat(bad_obj, ".pdb")), rmec);
            }
        };
        string prefix;
        for (auto &ed : edits) {
            CollectMissingProtos(ed.fn_c, sbody, prefix);
            if (!ed.static_data.empty()) prefix.append(ed.static_data);
        }
        // Splice in descending `found_p` order so earlier offsets remain untouched while replacing.
        sort(edits.begin(), edits.end(), [](const FnEdit &a, const FnEdit &b) { return a.found_p > b.found_p; });
        for (auto &ed : edits) {
            auto &sr = sranges[ed.found_p];
            int64_t delta = (int64_t)ed.fn_c.size() - (int64_t)sr.len;
            sbody.replace(sr.off, sr.len, ed.fn_c);
            sr.len = ed.fn_c.size();
            for (size_t pi = ed.found_p + 1; pi < sranges.size(); pi++)
                sranges[pi].off = (size_t)((int64_t)sranges[pi].off + delta);
        }
        if (!prefix.empty()) {
            sbody.insert(0, prefix);
            for (auto &r : sranges) r.off += prefix.size();
        }

        last_cg_ms = ms_since(t_cg);
        auto t_cc = chrono::steady_clock::now();
        // Recompile ONLY the dirty shard (libtcc in-process when available, else system CC) and relink.
        edit_seq++;
        #ifdef _WIN32
            unsigned long dev_pid = (unsigned long)_getpid();
        #else
            unsigned long dev_pid = (unsigned long)getpid();
        #endif
        string obj_ext = (!cap.link_info.use_tcc_obj && cap.link_info.tc.style == "msvc") ? "obj" : "o";
        string obj_path = cat(cap.builddir, "/res_shard_", dev_pid, "_", found_s, "_", edit_seq, ".", obj_ext);
        if (cap.link_info.use_tcc_obj) {
            string csrc;
            csrc.reserve(cap.sharded.common_h.size() + sbody.size() + 4);
            csrc.append(cap.sharded.common_h);
            csrc.push_back('\n');
            csrc.append(sbody);
            string err;
            if (!CompileJitObject(csrc, cap.tcc_libpath, obj_path, false, cap.builddir, err, true)) {
                rollback_shard(obj_path);
                fprintf(stderr, "goose dev: incremental libtcc compile failed (%s), falling back to full rebuild\n",
                        err.c_str());
                return -1;
            }
        } else {
            string cpath = cat(cap.builddir, "/res_shard_", dev_pid, "_", found_s, "_", edit_seq, ".c");
            string csrc = cat("#include \"gs_shard_common.h\"\n", sbody);
            if (!WriteFileAtomic(cpath, csrc)) { rollback_shard(obj_path); return -1; }
            Builder b { cap.link_info.tc, cap.link_info.opts, stderr };
            string log = cat(cap.builddir, "/dev_cc.log");
            if (!b.CompileObject(cpath, obj_path, "compiling dirty shard", log, {}, "", false)) {
                std::error_code rmec;
                filesystem::remove(filesystem::path(cpath), rmec);
                rollback_shard(obj_path);
                return -1;
            }
            std::error_code rmec;
            filesystem::remove(filesystem::path(cpath), rmec);
        }

        last_cc_ms = ms_since(t_cc);
        auto t_link = chrono::steady_clock::now();
        vector<string> objects;
        objects.reserve(cap.link_info.shard_objs.size() + 3);
        objects.push_back(cap.link_info.main_obj);
        for (size_t si = 0; si < cap.link_info.shard_objs.size(); si++)
            objects.push_back(si == found_s ? obj_path : cap.link_info.shard_objs[si]);
        objects.push_back(cap.link_info.runtime_obj);
        if (!cap.link_info.tcc_support_lib.empty()) objects.push_back(cap.link_info.tcc_support_lib);

        if (!cap.link_info.use_sys_linker && cap.link_info.nativersps.empty()) {
            string link_err;
            if (!CompileJitExecutable("", objects, cap.tcc_libpath, out_bin, false, cap.builddir, link_err)) {
                rollback_shard(obj_path);
                fprintf(stderr, "goose dev: incremental libtcc link failed (%s), falling back to full rebuild\n",
                        link_err.c_str());
                return -1;
            }
        } else {
            Builder b { cap.link_info.tc, cap.link_info.opts, stderr };
            if (!b.Link("", objects, cap.link_info.nativersps, out_bin, cap.builddir,
                        cat(cap.builddir, "/dev_link.log"))) {
                rollback_shard(obj_path);
                return -1;
            }
        }
        last_link_ms = ms_since(t_link);

        auto &old_obj = cap.link_info.shard_objs[found_s];
        if (old_obj.find("/res_shard_") != string::npos) {
            std::error_code rmec;
            filesystem::remove(filesystem::path(old_obj), rmec);
            filesystem::remove(filesystem::path(cat(old_obj, ".pdb")), rmec);
        }
        old_obj = std::move(obj_path);

        tf.source = std::move(new_src);
        tf.spans = std::move(new_spans);
        FileStamp(tf.abs_path, tf.mtime, tf.fsize);
        return 0;
    }

    int Rebuild(const string &out_bin, int (*run_main)(int, char **), bool &was_incremental, double &ms_out,
                const string &changed_hint = {}) {
        auto t0 = chrono::steady_clock::now();
        was_incremental = false;
        if (cap.valid) {
            int irc = TryIncrementalRebuild(out_bin, changed_hint);
            if (irc == 0) {
                was_incremental = true;
                ms_out = chrono::duration<double, milli>(chrono::steady_clock::now() - t0).count();
                return 0;
            }
            if (irc == 1 || irc == 2) {
                ms_out = chrono::duration<double, milli>(chrono::steady_clock::now() - t0).count();
                return irc;
            }
        }
        int rc = FullBuild(out_bin, run_main);
        ms_out = chrono::duration<double, milli>(chrono::steady_clock::now() - t0).count();
        return rc;
    }
};

// Stage 53C (`53C-MATH-NOERRNO`): Cross-OS `DevDirWatcher` for `goose dev`.
// Delivers instant change wakeups + single-file `changed_hint` directly to `ResidentDevSession`:
//   - Windows: `ReadDirectoryChangesW` (overlapped recursive watch)
//   - Linux:   `inotify` (`IN_CLOSE_WRITE | IN_MOVED_TO | ...`, 512 watch cap -> `W_FAILED` fallback)
//   - macOS:   `kqueue` (`EVFILT_VNODE` on dirs + `.goose` files, 512 fd cap -> `W_FAILED` fallback)
struct DevDirWatcher {
    enum WaitResult { W_TIMEOUT = 0, W_CHANGED = 1, W_FAILED = -1 };
    static constexpr size_t kMaxPosixWatches = 512;

    static bool IsIgnoredSubdir(const string &name) {
        return name == ".git" || name.rfind("build", 0) == 0;
    }
    static bool IsGooseFile(const string &p) {
        return p.size() > 6 && p.compare(p.size() - 6, 6, ".goose") == 0;
    }

#ifdef _WIN32
    HANDLE dir = INVALID_HANDLE_VALUE;
    HANDLE evt = NULL;
    OVERLAPPED ov {};
    alignas(DWORD) uint8_t buf[16384];
    string root_dir;
    bool pending = false;

    const char *BackendName() const { return "ReadDirectoryChangesW"; }

    bool Init(const string &watch_dir) {
        Close();
        root_dir = ForwardSlashes(AbsolutePath(watch_dir));
        int wlen = MultiByteToWideChar(CP_UTF8, 0, root_dir.c_str(), -1, NULL, 0);
        if (wlen <= 0) return false;
        wstring wdir((size_t)wlen, L'\0');
        MultiByteToWideChar(CP_UTF8, 0, root_dir.c_str(), -1, wdir.data(), wlen);
        dir = CreateFileW(wdir.c_str(), FILE_LIST_DIRECTORY,
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                          NULL, OPEN_EXISTING,
                          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
        if (dir == INVALID_HANDLE_VALUE) return false;
        evt = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!evt) { Close(); return false; }
        if (!Arm()) { Close(); return false; }
        return true;
    }

    bool Arm() {
        if (dir == INVALID_HANDLE_VALUE || !evt) return false;
        ResetEvent(evt);
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = evt;
        DWORD bytes = 0;
        BOOL ok = ReadDirectoryChangesW(
            dir, buf, (DWORD)sizeof(buf), TRUE,
            FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_SIZE,
            &bytes, &ov, NULL);
        if (!ok && GetLastError() != ERROR_IO_PENDING) return false;
        pending = true;
        return true;
    }

    WaitResult Wait(int timeout_ms, string &hint_out) {
        hint_out.clear();
        if (!pending && !Arm()) return W_FAILED;
        DWORD w = WaitForSingleObject(evt, (DWORD)(timeout_ms < 0 ? 0 : timeout_ms));
        if (w == WAIT_TIMEOUT) return W_TIMEOUT;
        if (w != WAIT_OBJECT_0) return W_FAILED;
        DWORD got = 0;
        pending = false;
        bool saw_any = false;
        string single_hint;
        int goose_cnt = 0;
        if (GetOverlappedResult(dir, &ov, &got, FALSE)) {
            if (got == 0 || got > sizeof(buf)) {
                saw_any = true;
            } else {
                const DWORD hdr_sz = (DWORD)offsetof(FILE_NOTIFY_INFORMATION, FileName);
                DWORD off = 0;
                while (off <= got && got - off >= hdr_sz) {
                    auto *fni = (const FILE_NOTIFY_INFORMATION *)(buf + off);
                    DWORD avail = got - off - hdr_sz;
                    DWORD fn_bytes = fni->FileNameLength;
                    if (fn_bytes > 0 && fn_bytes <= avail) {
                        int nchars = (int)(fn_bytes / sizeof(WCHAR));
                        if (nchars > 0) {
                            int ulen = WideCharToMultiByte(CP_UTF8, 0, fni->FileName, nchars, NULL, 0, NULL, NULL);
                            if (ulen > 0) {
                                string rel((size_t)ulen, '\0');
                                WideCharToMultiByte(CP_UTF8, 0, fni->FileName, nchars, rel.data(), ulen, NULL, NULL);
                                auto nrel = ForwardSlashes(rel);
                                bool is_ignored_dir = nrel.rfind(".git/", 0) == 0 ||
                                    (nrel.rfind("build", 0) == 0 && nrel.find('/') != string::npos);
                                if (!is_ignored_dir) {
                                    saw_any = true;
                                    if (IsGooseFile(nrel)) {
                                        string full = cat(root_dir, "/", nrel);
                                        if (goose_cnt == 0) single_hint = full;
                                        else if (single_hint != full) single_hint.clear();
                                        goose_cnt++;
                                    } else {
                                        single_hint.clear();
                                        goose_cnt = 2;
                                    }
                                }
                            }
                        }
                    }
                    if (fni->NextEntryOffset == 0 || fni->NextEntryOffset > got - off) break;
                    off += fni->NextEntryOffset;
                }
            }
        } else {
            return W_FAILED;
        }
        if (!Arm()) return W_FAILED;
        if (saw_any) {
            hint_out = single_hint;
            return W_CHANGED;
        }
        return W_TIMEOUT;
    }

    void Close() {
        if (dir != INVALID_HANDLE_VALUE) {
            if (pending) {
                CancelIoEx(dir, &ov);
                DWORD dummy = 0;
                (void)GetOverlappedResult(dir, &ov, &dummy, TRUE);
                pending = false;
            }
            CloseHandle(dir);
            dir = INVALID_HANDLE_VALUE;
        }
        if (evt) { CloseHandle(evt); evt = NULL; }
        pending = false;
    }
#elif defined(__linux__)
    int ifd = -1;
    string root_dir;
    unordered_map<int, string> wd_to_dir;

    const char *BackendName() const { return "inotify"; }

    bool AddDirWatch(const string &dir_path) {
        if (ifd < 0 || wd_to_dir.size() >= kMaxPosixWatches) return false;
        int wd = inotify_add_watch(ifd, dir_path.c_str(),
                                   IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_DELETE |
                                   IN_DELETE_SELF | IN_MOVE_SELF);
        if (wd < 0) return false;
        wd_to_dir[wd] = dir_path;
        return true;
    }

    bool Init(const string &watch_dir) {
        Close();
        root_dir = ForwardSlashes(AbsolutePath(watch_dir));
        ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        if (ifd < 0) return false;
        if (!AddDirWatch(root_dir)) { Close(); return false; }
        std::error_code ec;
        for (auto it = filesystem::recursive_directory_iterator(filesystem::path(root_dir), ec);
             !ec && it != filesystem::recursive_directory_iterator(); it.increment(ec)) {
            std::error_code lec;
            if (!it->is_directory(lec) || lec) continue;
            auto bn = it->path().filename().string();
            if (IsIgnoredSubdir(bn)) { it.disable_recursion_pending(); continue; }
            if (!AddDirWatch(ForwardSlashes(it->path().string()))) { Close(); return false; }
        }
        return true;
    }

    WaitResult Wait(int timeout_ms, string &hint_out) {
        hint_out.clear();
        if (ifd < 0) return W_FAILED;
        struct pollfd pfd {};
        pfd.fd = ifd;
        pfd.events = POLLIN;
        int pr = poll(&pfd, 1, timeout_ms < 0 ? 0 : timeout_ms);
        if (pr == 0) return W_TIMEOUT;
        if (pr < 0) return (errno == EINTR) ? W_TIMEOUT : W_FAILED;
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) return W_FAILED;

        alignas(struct inotify_event) uint8_t buf[16384];
        bool saw_any = false;
        string single_hint;
        int goose_cnt = 0;
        for (;;) {
            ssize_t n = read(ifd, buf, sizeof(buf));
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                if (errno == EINTR) continue;
                return W_FAILED;
            }
            if (n == 0) break;
            ssize_t off = 0;
            while (off + (ssize_t)sizeof(struct inotify_event) <= n) {
                const auto *ev = (const struct inotify_event *)(buf + off);
                ssize_t step = (ssize_t)sizeof(struct inotify_event) + (ssize_t)ev->len;
                if (step <= 0 || off + step > n) break;
                off += step;
                if (ev->mask & IN_Q_OVERFLOW) {
                    saw_any = true;
                    single_hint.clear();
                    goose_cnt = 2;
                    continue;
                }
                if (ev->mask & (IN_DELETE_SELF | IN_MOVE_SELF)) {
                    wd_to_dir.erase(ev->wd);
                    saw_any = true;
                    single_hint.clear();
                    goose_cnt = 2;
                    continue;
                }
                auto dit = wd_to_dir.find(ev->wd);
                if (dit == wd_to_dir.end()) continue;
                string name;
                if (ev->len > 0) name.assign(ev->name, strnlen(ev->name, ev->len));
                if (name.empty() || IsIgnoredSubdir(name)) continue;
                string full = cat(dit->second, "/", name);
                if ((ev->mask & IN_ISDIR) && (ev->mask & (IN_CREATE | IN_MOVED_TO))) {
                    if (!AddDirWatch(full)) return W_FAILED;
                    saw_any = true;
                    single_hint.clear();
                    goose_cnt = 2;
                    continue;
                }
                if (ev->mask & (IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_DELETE)) {
                    saw_any = true;
                    if (IsGooseFile(name)) {
                        if (goose_cnt == 0) single_hint = full;
                        else if (single_hint != full) single_hint.clear();
                        goose_cnt++;
                    } else {
                        single_hint.clear();
                        goose_cnt = 2;
                    }
                }
            }
        }
        if (saw_any) {
            hint_out = single_hint;
            return W_CHANGED;
        }
        return W_TIMEOUT;
    }

    void Close() {
        if (ifd >= 0) { close(ifd); ifd = -1; }
        wd_to_dir.clear();
    }
#elif defined(__APPLE__)
    int kq = -1;
    string root_dir;
    struct WatchEntry { string path; bool is_dir = false; };
    unordered_map<int, WatchEntry> fd_map;

    const char *BackendName() const { return "kqueue"; }

    bool AddVnodeWatch(const string &p, bool is_dir) {
        if (kq < 0 || fd_map.size() >= kMaxPosixWatches) return false;
        int fd = open(p.c_str(), O_EVTONLY | O_CLOEXEC);
        if (fd < 0) return false;
        struct kevent kev {};
        EV_SET(&kev, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR,
               NOTE_WRITE | NOTE_RENAME | NOTE_DELETE | NOTE_EXTEND | NOTE_ATTRIB, 0, nullptr);
        if (kevent(kq, &kev, 1, nullptr, 0, nullptr) < 0) { close(fd); return false; }
        fd_map[fd] = { p, is_dir };
        return true;
    }

    bool Init(const string &watch_dir) {
        Close();
        root_dir = ForwardSlashes(AbsolutePath(watch_dir));
        kq = kqueue();
        if (kq < 0) return false;
        if (!AddVnodeWatch(root_dir, true)) { Close(); return false; }
        std::error_code ec;
        for (auto it = filesystem::recursive_directory_iterator(filesystem::path(root_dir), ec);
             !ec && it != filesystem::recursive_directory_iterator(); it.increment(ec)) {
            std::error_code lec;
            auto bn = it->path().filename().string();
            if (it->is_directory(lec)) {
                if (IsIgnoredSubdir(bn)) { it.disable_recursion_pending(); continue; }
                if (!AddVnodeWatch(ForwardSlashes(it->path().string()), true)) { Close(); return false; }
            } else if (it->is_regular_file(lec) && IsGooseFile(bn)) {
                if (!AddVnodeWatch(ForwardSlashes(it->path().string()), false)) { Close(); return false; }
            }
        }
        return true;
    }

    WaitResult Wait(int timeout_ms, string &hint_out) {
        hint_out.clear();
        if (kq < 0) return W_FAILED;
        struct kevent evs[32];
        struct timespec ts {};
        int t = timeout_ms < 0 ? 0 : timeout_ms;
        ts.tv_sec = t / 1000;
        ts.tv_nsec = (long)(t % 1000) * 1000000L;
        int n = kevent(kq, nullptr, 0, evs, 32, &ts);
        if (n == 0) return W_TIMEOUT;
        if (n < 0) return (errno == EINTR) ? W_TIMEOUT : W_FAILED;
        bool saw_any = false;
        bool need_resync = false;
        string single_hint;
        int goose_cnt = 0;
        for (int i = 0; i < n; i++) {
            int fd = (int)evs[i].ident;
            auto it = fd_map.find(fd);
            if (it == fd_map.end()) continue;
            saw_any = true;
            if (it->second.is_dir || (evs[i].fflags & (NOTE_DELETE | NOTE_RENAME)))
                need_resync = true;
            if (!it->second.is_dir && IsGooseFile(it->second.path) &&
                !(evs[i].fflags & (NOTE_DELETE | NOTE_RENAME))) {
                if (goose_cnt == 0) single_hint = it->second.path;
                else if (single_hint != it->second.path) single_hint.clear();
                goose_cnt++;
            } else {
                single_hint.clear();
                goose_cnt = 2;
            }
        }
        if (need_resync && !Init(root_dir)) return W_FAILED;
        if (saw_any) {
            hint_out = single_hint;
            return W_CHANGED;
        }
        return W_TIMEOUT;
    }

    void Close() {
        for (auto &[fd, _] : fd_map) close(fd);
        fd_map.clear();
        if (kq >= 0) { close(kq); kq = -1; }
    }
#else
    const char *BackendName() const { return "poll"; }
    bool Init(const string &) { return false; }
    WaitResult Wait(int, string &) { return W_FAILED; }
    void Close() {}
#endif

    DevDirWatcher() = default;
    DevDirWatcher(const DevDirWatcher &) = delete;
    DevDirWatcher &operator=(const DevDirWatcher &) = delete;
    DevDirWatcher(DevDirWatcher &&) = delete;
    DevDirWatcher &operator=(DevDirWatcher &&) = delete;
    ~DevDirWatcher() { Close(); }
};

}  // namespace goose
