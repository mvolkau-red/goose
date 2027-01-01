// --audit: every `extern fn` and `trusted fn` the program reaches, by source
// file, on the checked trees before the optimizer inlines anything (the walk
// is the optimizer's Reach, which runs on the trees as they are then). Any
// module may declare an extern, so this is the list of where a program leaves
// the checked language: C behind a signature, or an ownership obligation met
// without a check (docs/design/ownership.md).

#pragma once
#include "json.h"

namespace goose {

inline void AuditCollect(Ast &ast, set<SFunction *> &found, set<FnSpec *> *reached_specs = nullptr,
                         map<FnSpec *, FnSpec *> *parent_out = nullptr) {
    set<FnSpec *> seen;
    vector<FnSpec *> q;
    auto enqueue = [&](FnSpec *sp, FnSpec *caller) {
        if (!sp || !seen.insert(sp).second) return;
        if (reached_specs) reached_specs->insert(sp);
        if (parent_out) (*parent_out)[sp] = caller;
        if (sp->sf->isextern || sp->sf->trusted) found.insert(sp->sf);
        q.push_back(sp);
    };
    function<void(Node *, FnSpec *)> collect_node_calls = [&](Node *root, FnSpec *caller) {
        function<void(Node *)> walk = [&](Node *n) {
            if (!n) return;
            if (auto c = Is<Call>(n)) {
                enqueue(c->spec, caller);
                for (auto &fs : c->fmtspecs) enqueue(fs.second, caller);
                for (auto d : c->dispatch) enqueue(d, caller);
                if (c->fvbody) collect_node_calls(c->fvbody, caller);
                if (c->defaultinit) collect_node_calls(c->defaultinit, caller);
            }
            if (auto ib = Is<InlineBlock>(n)) {
                enqueue(ib->spec, caller);
                if (ib->body) collect_node_calls(ib->body, ib->spec ? ib->spec : caller);
                return;
            }
            RunChildren(n, walk);
        };
        walk(root);
    };
    auto mainsf = ast.MainFunction();
    if (mainsf)
        for (auto sp : mainsf->specs) enqueue(sp, nullptr);
    for (auto sf : ast.functions)
        if (sf && (sf->isthread || sf->isexport))
            for (auto sp : sf->specs) enqueue(sp, nullptr);
    for (auto &rq : ast.gpu_reqs) enqueue(rq.spec, nullptr);
    ast.ForEachRootTree([&](Node *n) { collect_node_calls(n, nullptr); });
    for (size_t qi = 0; qi < q.size(); qi++) {
        auto sp = q[qi];
        if (sp->body) collect_node_calls(sp->body, sp);
    }
}

// `53C-VERIF-P999-SOUNDS` (EXP-WD0): Capture pre-opt module-level global initializer callees & direct builtin effects
// so `--audit-policy` `deny-effect` cannot be bypassed by running side-effectful calls in a global initializer.
inline void AuditCollectGlobals(Ast &ast, vector<AuditSnapshot::GlobalSnap> &out) {
    out.clear();
    for (auto g : ast.globals) {
        if (!g || g->inits.empty()) continue;
        int fidx = g->line.fileidx;
        if (fidx < 0 || fidx >= (int)ast.sources.size()) continue;
        AuditSnapshot::GlobalSnap gs;
        gs.fileidx = fidx;
        gs.line = g->line.line;
        gs.col = g->line.col;
        gs.name = (!g->defs.empty() && g->defs[0]) ? string(g->defs[0]->name) : string("<global>");
        function<void(Node *)> walk = [&](Node *n) {
            if (!n) return;
            if (auto c = Is<Call>(n)) {
                if (c->spec) gs.callees.insert(c->spec);
                for (auto &fs : c->fmtspecs) if (fs.second) gs.callees.insert(fs.second);
                for (auto d : c->dispatch) if (d) gs.callees.insert(d);
                if (c->builtin >= 0) {
                    if (Purity::BuiltinAllocates(c->builtin)) gs.direct_mask |= EF_ALLOC;
                    if (Purity::BuiltinBlocking(c->builtin)) gs.direct_mask |= EF_BLOCKING;
                    if (Purity::BuiltinThread(c->builtin)) gs.direct_mask |= EF_THREAD;
                    if (c->builtin == B_RESUME) gs.direct_mask |= EF_SUSPEND;
                    if (c->builtin == B_ABORT || c->builtin == B_EXIT || (c->builtin == B_ASSERT && !c->nobc))
                        gs.direct_mask |= EF_ABORT;
                    if (!Purity::BuiltinOk(c->builtin) && !Purity::BuiltinAllocates(c->builtin))
                        gs.direct_mask |= EF_IMPURE;
                }
                if (c->fvbody) walk(c->fvbody);
                if (c->defaultinit) walk(c->defaultinit);
            } else if (auto ac = Is<AsCast>(n); ac && ac->unchecked && !ac->implicit) {
                gs.direct_mask |= EF_AS_NARROW;
            } else if (Is<Yield>(n)) {
                gs.direct_mask |= EF_SUSPEND;
            } else if (auto ib = Is<InlineBlock>(n)) {
                if (ib->spec) gs.callees.insert(ib->spec);
                if (ib->body) walk(ib->body);
                return;
            }
            RunChildren(n, walk);
        };
        for (auto in : g->inits) walk(in);
        if (!gs.callees.empty() || gs.direct_mask != 0) out.push_back(std::move(gs));
    }
}

inline string AuditFormatCallChain(const map<FnSpec *, FnSpec *> &parent, FnSpec *target) {
    if (!target || parent.empty()) return "";
    vector<string> hops;
    set<FnSpec *> vis;
    for (FnSpec *cur = target; cur && vis.insert(cur).second && hops.size() < 16;) {
        if (cur->sf) hops.push_back(string(cur->sf->qname));
        auto it = parent.find(cur);
        cur = (it != parent.end()) ? it->second : nullptr;
    }
    if (hops.size() < 2) return "";
    std::reverse(hops.begin(), hops.end());
    string out = " [via ";
    for (size_t i = 0; i < hops.size(); i++) {
        if (i > 0) out += " -> ";
        out += hops[i];
    }
    out += "]";
    return out;
}

inline string AuditReportJson(Ast &ast) {
    set<SFunction *> found;
    AuditCollect(ast, found);

    map<string, vector<SFunction *>> bymodule;
    auto externs = 0, trusteds = 0;
    for (auto sf : found) {
        (sf->isextern ? externs : trusteds)++;
        bymodule[ast.sources[sf->line.fileidx].first].push_back(sf);
    }
    string jout;
    Append(jout, "{\"extern_count\":", externs, ",\"trusted_count\":", trusteds, ",\"files\":[");
    bool first_file = true;
    for (auto &[file, fns] : bymodule) {
        std::sort(fns.begin(), fns.end(), [](SFunction *a, SFunction *b) { return a->line.line < b->line.line; });
        auto fileidx = fns[0]->line.fileidx;
        const char *scope = ast.StdlibFile(fileidx) ? "stdlib" : ast.FetchedOrBuiltinFile(fileidx) ? "package" : "program";
        Append(jout, first_file ? "" : ",", "{\"file\":", JsonQ(file), ",\"scope\":\"", scope, "\",\"entries\":[");
        first_file = false;
        for (size_t i = 0; i < fns.size(); i++) {
            auto sf = fns[i];
            Append(jout, i ? "," : "", "{\"kind\":\"", sf->isextern ? "extern" : "trusted",
                   "\",\"line\":", sf->line.line, ",\"name\":", JsonQ(sf->qname));
            if (sf->isextern) {
                Append(jout, ",\"cname\":", JsonQ(sf->cname));
                if (!sf->dylib.empty()) Append(jout, ",\"dylib\":", JsonQ(sf->dylib));
            }
            jout += '}';
        }
        jout += "]}";
    }
    // Only list native packages actually reached by the program (matching NativePackagesUsed).
    set<int> used_pkgs;
    if (!ast.packages.empty() && ast.packages[0].HasNative()) used_pkgs.insert(0);
    for (auto sf : found) {
        if (!sf->isextern || !sf->dylib.empty()) continue;
        if (sf->line.fileidx < 0 || sf->line.fileidx >= (int)ast.filepkg.size()) continue;
        auto pidx = ast.filepkg[sf->line.fileidx];
        if (pidx >= 0 && pidx < (int)ast.packages.size() && ast.packages[pidx].HasNative())
            used_pkgs.insert(pidx);
    }
    vector<int> q(used_pkgs.begin(), used_pkgs.end());
    for (size_t qi = 0; qi < q.size(); qi++) {
        for (auto req : ast.packages[q[qi]].required) {
            if (req >= 0 && req < (int)ast.packages.size() && ast.packages[req].HasNative() &&
                used_pkgs.insert(req).second)
                q.push_back(req);
        }
    }
    auto rel_norm = [](const string &root, const string &p) {
        std::error_code ec;
        auto abs_r = filesystem::absolute(filesystem::path(root.empty() ? "." : root), ec);
        string r = ec ? root : abs_r.lexically_normal().generic_string();
        string s = p;
        for (auto &c : r) if (c == '\\') c = '/';
        for (auto &c : s) if (c == '\\') c = '/';
        while (!r.empty() && r.back() == '/') r.pop_back();
        if (!r.empty() && s.size() > r.size() + 1 && s.compare(0, r.size(), r) == 0 && s[r.size()] == '/')
            return s.substr(r.size() + 1);
        return s;
    };
    auto hash_file_list = [&](const string &root, const vector<string> &paths, string &hash_in,
                              vector<string> *out_rel, bool &ok_all) {
        vector<pair<string, string>> items;
        items.reserve(paths.size());
        for (auto &p : paths) items.push_back({ rel_norm(root, p), p });
        std::sort(items.begin(), items.end());
        for (auto &[rel, full] : items) {
            if (out_rel) out_rel->push_back(rel);
            Append(hash_in, rel, "\n");
            string body;
            if (!LoadFile(full, body)) {
                // `53B-SEC-SUPPLY-HARDEN`: fail closed instead of silently hashing empty bytes!
                ok_all = false;
                Diagnostic d;
                d.message = d.text = cat("error: --audit: cannot read native source file for c_hash: ", full);
                ast.Report(d);
                continue;
            }
            for (char c : body) if (c != '\r') hash_in += c;
            hash_in += '\n';
        }
    };
    auto hash_str_list = [](const char *tag, const vector<string> &vals, string &hash_in) {
        if (vals.empty()) return;
        vector<string> sorted = vals;
        std::sort(sorted.begin(), sorted.end());
        Append(hash_in, tag, "\n");
        for (auto &v : sorted) Append(hash_in, v, "\n");
    };
    jout += "],\"native_packages\":[";
    bool first_pkg = true;
    bool any_hash_err = false;
    for (int pidx : used_pkgs) {
        auto &pkg = ast.packages[pidx];
        vector<string> rel_cs, rel_ch;
        bool hash_ok = true;
        string hash_in = cat(pkg.name, "\n", pkg.cmake_target, "\n");
        hash_file_list(pkg.root, pkg.csources, hash_in, &rel_cs, hash_ok);
        hash_file_list(pkg.root, pkg.cheaders, hash_in, &rel_ch, hash_ok);
        hash_str_list("@clibs", pkg.clibs, hash_in);
        hash_str_list("@cflags_cc", pkg.cflags_cc, hash_in);
        hash_str_list("@cflags_msvc", pkg.cflags_msvc, hash_in);
        hash_str_list("@cdefines", pkg.cdefines, hash_in);
        hash_str_list("@cmake_options", pkg.cmake_options, hash_in);
        if (!pkg.dylibs.empty()) {
            vector<string> dstrs;
            for (auto &dy : pkg.dylibs)
                dstrs.push_back(cat(dy.name, "=", dy.any, "|", dy.onwindows, "|", dy.onlinux, "|", dy.onmacos));
            hash_str_list("@dylibs", dstrs, hash_in);
        }
        if (!hash_ok) any_hash_err = true;
        string c_hash = hash_ok ? Blake3::HashHex(hash_in) : string("ERROR_UNREADABLE_SOURCE");
        Append(jout, first_pkg ? "" : ",", "{\"name\":", JsonQ(pkg.name), ",\"root\":", JsonQ(pkg.root),
               ",\"cache_key\":", JsonQ(pkg.cachekey), ",\"cmake_target\":", JsonQ(pkg.cmake_target),
               ",\"c_hash\":\"", c_hash, "\",\"c_sources\":[");
        first_pkg = false;
        for (size_t i = 0; i < rel_cs.size(); i++)
            Append(jout, i ? "," : "", JsonQ(rel_cs[i]));
        jout += "],\"c_headers\":[";
        for (size_t i = 0; i < rel_ch.size(); i++)
            Append(jout, i ? "," : "", JsonQ(rel_ch[i]));
        jout += "]}";
    }
    jout += "],\"comptime_tcb\":[";
    for (size_t i = 0; i < ast.comptime_tcb.size(); i++) {
        auto &ct = ast.comptime_tcb[i];
        Append(jout, i ? "," : "", "{\"kind\":", JsonQ(ct.kind), ",\"call\":", JsonQ(ct.call),
               ",\"file\":", JsonQ(ct.file), ",\"line\":", ct.line,
               ",\"native\":", ct.native ? "true" : "false",
               ",\"pure\":", ct.pure ? "true" : "false",
               ",\"cached\":", ct.cached ? "true" : "false", ",\"reads\":[");
        for (size_t ri = 0; ri < ct.reads.size(); ri++)
            Append(jout, ri ? "," : "", JsonQ(ct.reads[ri]));
        jout += "]}";
    }
    auto audit_hash = cas::KeyHex("audit", jout);
    Append(jout, "],\"audit_hash\":\"", audit_hash, "\"}");
    if (!any_hash_err) cas::Put(audit_hash, cat(jout, "\n"), "audit");
    return jout;
}

inline void AuditReport(Ast &ast, FILE *out, const string &format = "text") {
    if (format == "json") {
        auto jout = AuditReportJson(ast);
        jout += '\n';
        fwrite(jout.data(), 1, jout.size(), out);
        return;
    }
    set<SFunction *> found;
    AuditCollect(ast, found);

    map<string, vector<SFunction *>> bymodule;
    auto externs = 0, trusteds = 0;
    for (auto sf : found) {
        (sf->isextern ? externs : trusteds)++;
        bymodule[ast.sources[sf->line.fileidx].first].push_back(sf);
    }
    fprintf(out, "audit: %d extern fn, %d trusted fn reached, in %d file(s)\n", externs, trusteds,
            (int)bymodule.size());
    for (auto &[file, fns] : bymodule) {
        std::sort(fns.begin(), fns.end(), [](SFunction *a, SFunction *b) { return a->line.line < b->line.line; });
        auto fileidx = fns[0]->line.fileidx;
        fprintf(out, "%s (%s)\n", file.c_str(),
                ast.StdlibFile(fileidx) ? "stdlib" : ast.FetchedOrBuiltinFile(fileidx) ? "package" : "program");
        for (auto sf : fns) {
            if (sf->isextern) {
                fprintf(out, "  %d: extern fn %s = \"%s\"", sf->line.line, string(sf->qname).c_str(), sf->cname.c_str());
                if (!sf->dylib.empty()) fprintf(out, " from \"%s\"", sf->dylib.c_str());
            } else fprintf(out, "  %d: trusted fn %s", sf->line.line, string(sf->qname).c_str());
            fputc('\n', out);
        }
    }
    if (!ast.comptime_tcb.empty()) {
        fprintf(out, "comptime TCB: %d directive(s)\n", (int)ast.comptime_tcb.size());
        for (auto &ct : ast.comptime_tcb) {
            fprintf(out, "  %s:%d: [%s%s%s%s] %s",
                    ct.file.c_str(), ct.line, ct.kind.c_str(),
                    ct.native ? " native" : "", ct.pure ? " pure" : " impure",
                    ct.cached ? " cached" : "", ct.call.c_str());
            if (!ct.reads.empty()) fprintf(out, " (reads %d file(s))", (int)ct.reads.size());
            fputc('\n', out);
        }
    }
}

// --audit-policy <file>: enforces which modules may reach `extern fn`, `trusted fn`,
// or transitive Axiom A3 effects (`allow-effect` / `deny-effect`).
// Policy file lines:
//   allow-extern  <stdlib|package|path-substring>
//   allow-trusted <stdlib|package|path-substring>
//   deny-extern   <stdlib|package|path-substring>
//   deny-trusted  <stdlib|package|path-substring>
//   allow-effect  <EffectName> <stdlib|package|*|path-substring>
//   deny-effect   <EffectName> <stdlib|package|*|path-substring>
inline void AuditCheckPolicy(Ast &ast, const string &policy_path, const Purity *purity = nullptr,
                             const AuditSnapshot *snap = nullptr) {
    auto report_err = [&](string msg) {
        Diagnostic d;
        d.message = d.text = std::move(msg);
        ast.Report(d);
    };
    string text;
    if (!LoadFile(policy_path, text)) {
        report_err(cat("error: --audit-policy: cannot read policy file ", policy_path));
        return;
    }
    struct Rule { bool is_ext; bool is_allow; string pat; };
    struct EffRule { uint32_t bit; string eff_name; bool is_allow; string pat; };
    vector<Rule> rules;
    vector<EffRule> eff_rules;
    bool deny_ct_impure = false;
    bool deny_ct_native = false;
    vector<string> allow_ct_dirs;
    auto canon_path = [](const string &p) -> string {
        std::error_code ec;
        auto abs = filesystem::absolute(filesystem::path(p), ec);
        if (ec) return filesystem::path(p).lexically_normal().generic_string();
        auto wc = filesystem::weakly_canonical(abs, ec);
        return (ec ? abs.lexically_normal() : wc).generic_string();
    };
    auto trim = [](string s) {
        auto a = s.find_first_not_of(" \t\r\n");
        if (a == string::npos) return string();
        return s.substr(a, s.find_last_not_of(" \t\r\n") - a + 1);
    };
    int lineno = 0;
    for (size_t pos = 0; pos < text.size(); ) {
        lineno++;
        auto nl = text.find('\n', pos);
        if (nl == string::npos) nl = text.size();
        auto line = trim(text.substr(pos, nl - pos));
        pos = nl + 1;
        if (line.empty() || line[0] == '#') continue;
        if (line == "deny-comptime-impure") { deny_ct_impure = true; continue; }
        if (line == "deny-comptime-native") { deny_ct_native = true; continue; }
        auto sp = line.find_first_of(" \t");
        if (sp == string::npos) {
            report_err(cat("audit-policy: ", policy_path, ":", lineno,
                           ": malformed rule (expected '<verb> <pattern>'): ", line));
            continue;
        }
        auto verb = line.substr(0, sp);
        auto rest = trim(line.substr(sp + 1));
        if (rest.empty()) {
            report_err(cat("audit-policy: ", policy_path, ":", lineno, ": missing pattern after ", verb));
            continue;
        }
        if (verb == "allow-extern") rules.push_back({ true, true, rest });
        else if (verb == "allow-trusted") rules.push_back({ false, true, rest });
        else if (verb == "deny-extern") rules.push_back({ true, false, rest });
        else if (verb == "deny-trusted") rules.push_back({ false, false, rest });
        else if (verb == "allow-effect" || verb == "deny-effect") {
            auto sp2 = rest.find_first_of(" \t");
            if (sp2 == string::npos) {
                report_err(cat("audit-policy: ", policy_path, ":", lineno,
                               ": expected '", verb, " <EffectName> <pattern>'"));
                continue;
            }
            auto ename = rest.substr(0, sp2);
            auto pat = trim(rest.substr(sp2 + 1));
            uint32_t bit = ParseEffectBit(ename);
            if (!bit || bit == EF_PURE_SENTINEL || pat.empty()) {
                report_err(cat("audit-policy: ", policy_path, ":", lineno,
                               ": invalid effect name or pattern '", rest, "'"));
                continue;
            }
            eff_rules.push_back({ bit, ename, verb == "allow-effect", pat });
        }
        else if (verb == "allow-comptime-dir") {
            if (rest == "*") allow_ct_dirs.push_back("*");
            else {
                auto pfx = canon_path(rest);
                if (!pfx.empty() && pfx.back() != '/') pfx += '/';
                allow_ct_dirs.push_back(std::move(pfx));
            }
        }
        else report_err(cat("audit-policy: ", policy_path, ":", lineno, ": unknown directive '", verb, "'"));
    }
    // `53B-SEC-SUPPLY-HARDEN`: canonical path-segment / prefix matching (never raw substring `norm.find`).
    auto norm_seg_path = [](const string &raw, bool &has_dotdot) -> string {
        has_dotdot = false;
        string s = raw;
        for (auto &c : s) if (c == '\\') c = '/';
        auto lp = filesystem::path(s).lexically_normal().generic_string();
        while (lp.rfind("./", 0) == 0) lp.erase(0, 2);
        while (lp.size() > 1 && lp.back() == '/') lp.pop_back();
        for (size_t sp = 0; sp < lp.size();) {
            auto sl = lp.find('/', sp);
            if (sl == string::npos) sl = lp.size();
            if (lp.compare(sp, sl - sp, "..") == 0) { has_dotdot = true; break; }
            sp = sl + 1;
        }
        #ifdef _WIN32
            for (auto &c : lp) c = (char)tolower((unsigned char)c);
        #endif
        return lp;
    };
    auto match_pat = [&](int fileidx, const string &norm, const string &p) -> bool {
        if (p == "*") return true;
        if (p == "stdlib") return ast.StdlibFile(fileidx);
        if (p == "package") return ast.FetchedOrBuiltinFile(fileidx);
        bool p_dd = false, n_dd = false;
        string np = norm_seg_path(p, p_dd);
        if (np.empty() || np == "." || p_dd) return false;
        string nn = norm_seg_path(norm, n_dd);
        if (nn == np) return true;
        if (nn.size() > np.size() && nn.compare(0, np.size(), np) == 0 && nn[np.size()] == '/') return true;
        if (nn.size() > np.size() && nn.compare(nn.size() - np.size(), np.size(), np) == 0 &&
            nn[nn.size() - np.size() - 1] == '/') return true;
        if (nn.find(cat("/", np, "/")) != string::npos) return true;
        return false;
    };
    set<SFunction *> found_local;
    set<FnSpec *> reached_local;
    map<FnSpec *, FnSpec *> parent_local;
    if (!snap) AuditCollect(ast, found_local, &reached_local, &parent_local);
    const auto &found = snap ? snap->found : found_local;
    const auto &reached_specs = snap ? snap->reached_specs : reached_local;
    const auto &call_parent = snap ? snap->call_parent : parent_local;
    auto shortest_chain_for_sf = [&](SFunction *sf) -> string {
        if (!sf) return "";
        string best;
        for (auto sp : sf->specs) {
            if (!call_parent.count(sp)) continue;
            auto ch = AuditFormatCallChain(call_parent, sp);
            if (!ch.empty() && (best.empty() || ch.size() < best.size())) best = std::move(ch);
        }
        return best;
    };
    for (auto sf : found) {
        auto fidx = sf->line.fileidx;
        const auto &file = ast.sources[fidx].first;
        auto norm = file;
        for (auto &c : norm) if (c == '\\') c = '/';
        // Explicit `deny` ALWAYS beats `allow`, regardless of rule order (`53B-SEC-SUPPLY-HARDEN`).
        bool has_allow = false, matched_allow = false, matched_deny = false;
        for (auto &r : rules) {
            if (r.is_ext != sf->isextern) continue;
            if (r.is_allow) has_allow = true;
            if (match_pat(fidx, norm, r.pat)) {
                if (r.is_allow) matched_allow = true;
                else matched_deny = true;
            }
        }
        bool ok = !matched_deny && (!has_allow || matched_allow);
        if (!ok) {
            Diagnostic d;
            d.where = { fidx, sf->line.line, sf->line.col, sf->line.line, sf->line.col };
            d.message = cat("--audit-policy: ", sf->isextern ? "extern fn " : "trusted fn ",
                            sf->qname, " in ", file, " is disallowed by ", policy_path,
                            shortest_chain_for_sf(sf));
            d.text = RenderDiagnostic(d, file, *ast.sources[fidx].second);
            ast.Report(d);
        }
    }
    if (!eff_rules.empty() && purity) {
        // Collect unique effect bits referenced by rules.
        vector<uint32_t> bits;
        for (auto &er : eff_rules)
            if (find(bits.begin(), bits.end(), er.bit) == bits.end()) bits.push_back(er.bit);
        auto check_eff_allowed = [&](int fidx, const string &norm, uint32_t bit, string &ename_out) -> bool {
            bool has_allow = false, matched_allow = false, matched_deny = false;
            ename_out.clear();
            for (auto &er : eff_rules) {
                if (er.bit != bit) continue;
                if (ename_out.empty()) ename_out = er.eff_name;
                if (er.is_allow) has_allow = true;
                if (match_pat(fidx, norm, er.pat)) {
                    if (er.is_allow) matched_allow = true;
                    else matched_deny = true;
                }
            }
            return !matched_deny && (!has_allow || matched_allow);
        };
        set<pair<SFunction *, uint32_t>> reported;
        for (auto sp : reached_specs) {
            if (!sp || sp->isfunval || !sp->sf) continue;
            auto sf = sp->sf;
            int fidx = sf->line.fileidx;
            if (fidx < 0 || fidx >= (int)ast.sources.size()) continue;
            uint32_t mask = purity->EffectsOf(sp);
            const auto &file = ast.sources[fidx].first;
            auto norm = file;
            for (auto &c : norm) if (c == '\\') c = '/';
            for (uint32_t bit : bits) {
                if ((mask & bit) == 0) continue;
                string ename;
                if (!check_eff_allowed(fidx, norm, bit, ename) && reported.insert({ sf, bit }).second) {
                    Diagnostic d;
                    d.where = { fidx, sf->line.line, sf->line.col, sf->line.line, sf->line.col };
                    auto blame = purity->DescribeEffect(sp, bit);
                    d.message = cat("--audit-policy: fn ", sf->qname, " in ", file,
                                    " has disallowed transitive effect ", ename,
                                    blame.empty() ? "" : cat(" (", blame, ")"),
                                    AuditFormatCallChain(call_parent, sp));
                    d.text = RenderDiagnostic(d, file, *ast.sources[fidx].second);
                    ast.Report(d);
                }
            }
        }
        // `53C-VERIF-P999-SOUNDS` (EXP-WD0): Enforce `eff_rules` on module-level global initializers
        // attributed to the global's declaring file (closing the global-init `deny-effect` bypass).
        vector<AuditSnapshot::GlobalSnap> local_gs;
        const auto &gsnaps = snap ? snap->global_snaps : (AuditCollectGlobals(ast, local_gs), local_gs);
        for (auto &gs : gsnaps) {
            if (gs.fileidx < 0 || gs.fileidx >= (int)ast.sources.size()) continue;
            uint32_t gmask = gs.direct_mask;
            for (auto cal : gs.callees) if (cal) gmask |= purity->EffectsOf(cal);
            if (!gmask) continue;
            const auto &file = ast.sources[gs.fileidx].first;
            auto norm = file;
            for (auto &c : norm) if (c == '\\') c = '/';
            for (uint32_t bit : bits) {
                if ((gmask & bit) == 0) continue;
                string ename;
                if (!check_eff_allowed(gs.fileidx, norm, bit, ename)) {
                    string blame;
                    for (auto cal : gs.callees) {
                        if (cal && (purity->EffectsOf(cal) & bit)) {
                            blame = purity->DescribeEffect(cal, bit);
                            if (blame.empty() && cal->sf) blame = string(cal->sf->qname);
                            break;
                        }
                    }
                    Diagnostic d;
                    d.where = { gs.fileidx, gs.line, gs.col, gs.line, gs.col };
                    d.message = cat("--audit-policy: global ", gs.name, " in ", file,
                                    " has disallowed transitive effect ", ename,
                                    blame.empty() ? "" : cat(" (", blame, ")"));
                    d.text = RenderDiagnostic(d, file, *ast.sources[gs.fileidx].second);
                    ast.Report(d);
                }
            }
        }
    }
    if (deny_ct_impure || deny_ct_native || !allow_ct_dirs.empty()) {
        auto report_ct = [&](const Ast::ComptimeTcbEntry &ct, string msg) {
            int fidx = -1;
            for (size_t i = 0; i < ast.sources.size(); i++) {
                if (ast.sources[i].first == ct.file) { fidx = (int)i; break; }
            }
            if (fidx >= 0 && ast.sources[fidx].second) {
                Diagnostic d;
                d.where = { fidx, ct.line, 1, ct.line, 1 };
                d.message = std::move(msg);
                d.text = RenderDiagnostic(d, ast.sources[fidx].first, *ast.sources[fidx].second);
                ast.Report(d);
            } else {
                report_err(std::move(msg));
            }
        };
        for (auto &ct : ast.comptime_tcb) {
            if (deny_ct_impure && !ct.pure) {
                report_ct(ct, cat("--audit-policy: impure comptime #", ct.kind, " (", ct.call, ") in ",
                                  ct.file, ":", ct.line, " is disallowed by ", policy_path));
            }
            if (deny_ct_native && ct.native) {
                report_ct(ct, cat("--audit-policy: native comptime #", ct.kind, " (", ct.call, ") in ",
                                  ct.file, ":", ct.line, " is disallowed by ", policy_path));
            }
            if (!allow_ct_dirs.empty()) {
                for (auto &rd : ct.reads) {
                    auto crd = canon_path(rd);
                    bool ok_dir = false;
                    for (auto &pfx : allow_ct_dirs) {
                        if (pfx == "*" || (crd.size() >= pfx.size() && crd.compare(0, pfx.size(), pfx) == 0)) {
                            ok_dir = true;
                            break;
                        }
                    }
                    if (!ok_dir) {
                        report_ct(ct, cat("--audit-policy: comptime #", ct.kind, " (", ct.call, ") read ",
                                          crd, " outside allow-comptime-dir in ", policy_path));
                    }
                }
            }
        }
    }
}

}  // namespace goose
