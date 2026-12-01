// --audit: every `extern fn` and `trusted fn` the program reaches, by source
// file, on the checked trees before the optimizer inlines anything (the walk
// is the optimizer's Reach, which runs on the trees as they are then). Any
// module may declare an extern, so this is the list of where a program leaves
// the checked language: C behind a signature, or an ownership obligation met
// without a check (docs/design/ownership.md).

#pragma once

namespace goose {

inline void AuditReport(Ast &ast, FILE *out) {
    set<FnSpec *> seen;
    set<SFunction *> found;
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

}  // namespace goose
