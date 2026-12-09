// --audit: every `extern fn` and `trusted fn` the program reaches, by source
// file, on the checked trees before the optimizer inlines anything (the walk
// is the optimizer's Reach, which runs on the trees as they are then). Any
// module may declare an extern, so this is the list of where a program leaves
// the checked language: C behind a signature, or an ownership obligation met
// without a check (docs/design/ownership.md).

#pragma once

namespace goose {

inline void AuditCollect(Ast &ast, set<SFunction *> &found) {
    set<FnSpec *> seen;
    function<void(Node *)> walk;
    function<void(FnSpec *)> reach = [&](FnSpec *sp) {
        if (!sp || !seen.insert(sp).second) return;
        if (sp->sf->isextern || sp->sf->trusted) found.insert(sp->sf);
        if (sp->body) walk(sp->body);
    };
    walk = [&](Node *n) {
        if (!n) return;
        if (auto c = Is<Call>(n)) {
            reach(c->spec);
            for (auto &fs : c->fmtspecs) reach(fs.second);
            for (auto d : c->dispatch) reach(d);
        }
        RunChildren(n, walk);
    };
    auto mainsf = ast.MainFunction();
    if (mainsf && !mainsf->specs.empty()) reach(mainsf->specs[0]);
    for (auto sf : ast.functions)
        if ((sf->isthread || sf->isexport) && !sf->specs.empty()) reach(sf->specs[0]);
    ast.ForEachRootTree([&](Node *n) { walk(n); });
}

inline void AuditReport(Ast &ast, FILE *out) {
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
}

// --audit-policy <file>: enforces which modules may reach `extern fn` or `trusted fn`.
// Policy file lines:
//   allow-extern  <stdlib|package|path-substring>
//   allow-trusted <stdlib|package|path-substring>
//   deny-extern   <stdlib|package|path-substring>
//   deny-trusted  <stdlib|package|path-substring>
inline void AuditCheckPolicy(Ast &ast, const string &policy_path) {
    string text;
    if (!LoadFile(policy_path, text)) {
        Diagnostic d;
        d.message = d.text = cat("error: --audit-policy: cannot read policy file ", policy_path);
        ast.Report(d);
        return;
    }
    struct Rule { bool is_ext; bool is_allow; string pat; };
    vector<Rule> rules;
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
        auto sp = line.find_first_of(" \t");
        if (sp == string::npos) {
            Diagnostic d;
            d.message = d.text = cat("audit-policy: ", policy_path, ":", lineno,
                                     ": malformed rule (expected '<verb> <pattern>'): ", line);
            ast.Report(d);
            continue;
        }
        auto verb = line.substr(0, sp);
        auto pat = trim(line.substr(sp + 1));
        if (pat.empty()) {
            Diagnostic d;
            d.message = d.text = cat("audit-policy: ", policy_path, ":", lineno,
                                     ": missing pattern after ", verb);
            ast.Report(d);
            continue;
        }
        if (verb == "allow-extern") rules.push_back({ true, true, pat });
        else if (verb == "allow-trusted") rules.push_back({ false, true, pat });
        else if (verb == "deny-extern") rules.push_back({ true, false, pat });
        else if (verb == "deny-trusted") rules.push_back({ false, false, pat });
        else {
            Diagnostic d;
            d.message = d.text = cat("audit-policy: ", policy_path, ":", lineno,
                                     ": unknown directive '", verb, "'");
            ast.Report(d);
        }
    }
    auto match_pat = [&](int fileidx, const string &norm, const string &p) -> bool {
        if (p == "*") return true;
        if (p == "stdlib" && ast.StdlibFile(fileidx)) return true;
        if (p == "package" && ast.FetchedOrBuiltinFile(fileidx)) return true;
        return norm.find(p) != string::npos;
    };
    set<SFunction *> found;
    AuditCollect(ast, found);
    for (auto sf : found) {
        auto fidx = sf->line.fileidx;
        const auto &file = ast.sources[fidx].first;
        auto norm = file;
        for (auto &c : norm) if (c == '\\') c = '/';
        bool has_allow = false, decided = false, ok = true;
        for (auto &r : rules) {
            if (r.is_ext != sf->isextern) continue;
            if (r.is_allow) has_allow = true;
            if (!decided && match_pat(fidx, norm, r.pat)) {
                ok = r.is_allow;
                decided = true;
            }
        }
        if (!decided && has_allow) ok = false;
        if (!ok) {
            Diagnostic d;
            d.where = { fidx, sf->line.line, sf->line.col, sf->line.line, sf->line.col };
            d.message = cat("--audit-policy: ", sf->isextern ? "extern fn " : "trusted fn ",
                            sf->qname, " in ", file, " is disallowed by ", policy_path);
            d.text = RenderDiagnostic(d, file, *ast.sources[fidx].second);
            ast.Report(d);
        }
    }
}

}  // namespace goose
