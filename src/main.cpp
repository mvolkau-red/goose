// Goose compiler — driver. Includes establish the project-wide header order.

#include "tu_common.h"
#include "build_paths.h"
#include "type_queries.h"
#include "purity.h"
#include "propgen.h"
#include "codegen.h"
#include "gpu_emit.h"
#include "runtime_inline.h"
#include "process.h"
#include "jit.h"
#include "progress.h"
#include "buildfile.h"
#include "json.h"
#include "blake3.h"
#include "toolchain.h"
#include "builtin.h"
#include "build.h"
#include "packages.h"
#include "native.h"
#include "dev_daemon.h"
#include "comptime_iface.h"
#ifndef _WIN32
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#ifdef GOOSE_UNITY
#include "tu_ast.cpp"
#include "tu_parser.cpp"
#include "tu_tc_types.cpp"
#include "tu_tc_exprs.cpp"
#include "tu_tc_flow.cpp"
#include "tu_tc_calls.cpp"
#include "tu_tc_builtins.cpp"
#include "tu_optimize.cpp"
#include "tu_bce.cpp"
#include "tu_z3.cpp"
#include "tu_cg_values.cpp"
#include "tu_cg_stmts.cpp"
#include "tu_cg_nodes.cpp"
#include "tu_cg_emit.cpp"
#include "tu_lsp.cpp"
#endif

namespace goose {

// In version.cpp: the compiler's version, as the build found it.
const char *CompilerVersion();

string DirOf(const string &path) {
    auto pos = path.find_last_of("/\\");
    return pos == string::npos ? "" : path.substr(0, pos + 1);
}

string ExePath(const char *argv0);
void SetBinaryStdio();

bool FileExists(const string &path) {
    auto f = fopen(path.c_str(), "rb");
    if (f) fclose(f);
    return f != nullptr;
}

string JitLibPath(const string &exedir) {
    if (auto env = getenv("GOOSE_TCCLIB")) return env;
    #ifdef GOOSE_TCC_LIB_PATH
        auto staged = string(GOOSE_TCC_LIB_PATH);
    #else
        auto staged = string();
    #endif
    auto beside = cat(exedir, "tcclib");
    if (auto f = fopen(cat(beside, "/include/tccdefs.h").c_str(), "rb")) {
        fclose(f);
        return beside;
    }
    #ifdef GOOSE_INSTALL_TCC_LIB_PATH
        auto installed = (filesystem::path(exedir) / GOOSE_INSTALL_TCC_LIB_PATH).generic_string();
        if (auto f = fopen(cat(installed, "/include/tccdefs.h").c_str(), "rb")) {
            fclose(f);
            return installed;
        }
    #endif
    return staged;
}

// A path split on either separator, with "." and cancelled "x/.." dropped. A
// path with a leading separator keeps a leading empty component ("/a" ->
// {"", "a"}), so two rooted paths share it and a rooted and a relative one
// never do; "" and "./" are the relative {}.
static vector<string> PathParts(const string &path) {
    vector<string> parts;
    string cur;
    for (size_t i = 0; i <= path.size(); i++) {
        auto c = i < path.size() ? path[i] : '/';
        if (c != '/' && c != '\\') { cur += c; continue; }
        if (i == 0 && i < path.size()) parts.push_back(cur);
        else if (cur == "." || cur.empty()) {}
        else if (cur == ".." && !parts.empty() && parts.back() != "..") parts.pop_back();
        else parts.push_back(cur);
        cur.clear();
    }
    return parts;
}

// `path` as reached from `dir`. Returns it unchanged where no relative path
// exists or one cannot be computed by name alone: an absolute path against a
// relative directory or the other way round, two absolute paths under
// different Windows drives, or a leftover ".." that only the filesystem could
// resolve.
string RelativeTo(const string &path, const string &dir) {
    auto p = PathParts(path), d = PathParts(dir);
    if (p.empty()) return path;
    auto updir = [](const vector<string> &parts) {
        for (auto &part : parts) if (part == "..") return true;
        return false;
    };
    if (updir(p) || updir(d)) return path;
    // A leading "" (rooted) or "C:" (drive) both sit in the first component.
    auto rooted = [](const vector<string> &parts) {
        return !parts.empty() && (parts[0].empty() || parts[0].back() == ':');
    };
    if (rooted(p) != rooted(d)) return path;
    if (rooted(p) && p[0] != d[0]) return path;
    // The last component of `path` is the file itself, never a shared directory.
    size_t i = 0;
    while (i + 1 < p.size() && i < d.size() && p[i] == d[i]) i++;
    string rel;
    for (size_t up = i; up < d.size(); up++) rel += "../";
    for (; i < p.size(); i++) {
        rel += p[i];
        if (i + 1 < p.size()) rel += '/';
    }
    return rel;
}

// Where the standard library lives (§11.1): an explicit --stdlib or
// GOOSE_STDLIB, else a `stdlib/` directory found by walking up from the
// executable (a release's, or the source tree's for a build inside it), else
// the one CMake was configured with (GOOSE_STDLIB_PATH: the source tree's, or
// a package's install location). A directory more than one of those name is
// in the list once, as the first named it. The list ends at the first that
// holds std.goose: that is a whole standard library, and its modules import
// one another, so taking one from another library would load that one too.
vector<string> StdlibDirs(const string &stdlibdir, const string &exe) {
    vector<string> cands;
    if (!stdlibdir.empty()) cands.push_back(cat(stdlibdir, "/"));
    if (auto env = getenv("GOOSE_STDLIB")) cands.push_back(cat(env, "/"));
    auto exedir = DirOf(exe);
    cands.push_back(cat(exedir, "stdlib/"));
    cands.push_back(cat(exedir, "../stdlib/"));
    cands.push_back(cat(exedir, "../../stdlib/"));
    cands.push_back(cat(exedir, "../../../stdlib/"));
    #ifdef GOOSE_INSTALL_STDLIB_PATH
        cands.push_back(cat((filesystem::path(exedir) / GOOSE_INSTALL_STDLIB_PATH).generic_string(), "/"));
    #endif
    #ifdef GOOSE_STDLIB_PATH
        if (*GOOSE_STDLIB_PATH) cands.push_back(cat(GOOSE_STDLIB_PATH, "/"));
    #endif
    cands.push_back("stdlib/");
    vector<string> dirs;
    set<string> seen;
    for (auto &dir : cands) {
        std::error_code ec;
        auto canon = filesystem::weakly_canonical(filesystem::path(dir), ec);
        // Normalized: its files' paths are what diagnostics and runtime errors print.
        if (seen.insert(ec ? dir : canon.string()).second)
            dirs.push_back(filesystem::path(dir).lexically_normal().generic_string());
        if (filesystem::exists(cat(dir, "std.goose"), ec)) break;
    }
    return dirs;
}

// A package the root file declared with `import name from "source";`
// (spec §11.1).
struct DeclaredPackage {
    PackageSource source;
    int pkg = 0;             // Its index in Ast::packages.
    int line = 0;            // Where the root declared it.
};

// An error at an import in the file named `file`: over the whole `import ...;`.
static Diagnostic ImportDiagnostic(const string &file, const Import &imp, const string &msg) {
    Diagnostic d;
    d.where = LocOf(imp.line);
    if (imp.end.line > 0) {
        d.where.endline = imp.end.line;
        d.where.endcol = imp.end.col;
    }
    d.message = msg;
    d.text = RenderDiagnostic(d, file, {});
    return d;
}

[[noreturn]] static void ImportError(const string &file, const Import &imp, const string &msg) {
    auto d = ImportDiagnostic(file, imp, msg);
    throw CompileError { d.text, { d } };
}

// Parses a root file and, transitively, everything it imports (each file once).
// `import a.b;` resolves relative to the importing file's package root (§11.1):
// the root file's directory for the program's own files, a library's
// directory for its modules; then as a module of a package the root
// declared; then in the standard library. `import .a.b;` resolves relative to
// the importing file's directory. `import name from "source";` declares a
// package in the root file and is a requirement anywhere else, which the
// root's declaration must satisfy (spec §11.1). A file's
// text comes from `sources` where that has it (SourceProvider, utils.h),
// else from disk. `exedir` is the compiler's directory, where a release
// keeps the packages compiled into it. An import that fails is reported
// at the import (Ast::Report), and the program goes on without what it
// would have loaded: the names it would have declared are unknown where
// they are used.
void ParseProgram(Ast &ast, const string &rootpath, const vector<string> &stdlibdirs,
                  const string &exedir, const SourceProvider &sources = {},
                  const SourceProvider &overlay = {}) {
    auto available = [&](const string &path) {
        return (sources && sources(path)) || (overlay && overlay(path)) || FileExists(path);
    };
    // The program is package 0; a standard library directory becomes a
    // package the first time a module in it is reached.
    // CP-162 (GI-14): canonicalize entry-file rootdir via weakly_canonical so relative CLI paths
    // (`examples/foo/main.goose`) match transitive `import pkg from "..."` roots identically.
    auto rootdir = sources ? DirOf(rootpath) : PackageDir(DirOf(rootpath));
    bool is_root_stdlib = false;
    for (auto &sd : stdlibdirs) {
        if (!sd.empty() && (rootdir == sd || (!sources && PackageDir(sd) == rootdir))) {
            is_root_stdlib = true;
            break;
        }
    }
    ast.packages.push_back(Package { PathStem(rootpath), rootdir, is_root_stdlib });
    LoadSidecar(ast.packages[0], true, ast.target.os);

    auto stdlibpkg = [&](const string &dir) {
        for (size_t i = 0; i < ast.packages.size(); i++)
            if (ast.packages[i].stdlib && ast.packages[i].root == dir) return (int)i;
        ast.packages.push_back(Package { "stdlib", dir, true });
        return (int)ast.packages.size() - 1;
    };
    map<string, DeclaredPackage> declared;
    // Probe `#platform` hook existence via Lexer (ignoring comments/strings/nested blocks)
    // in `<rootdir>/platform/<name>.goose`, a declared package `<name>`, or `<stdlibdir>/platform/<name>.goose`.
    map<string, set<string>> platform_hooks_cache;
    struct ClearPlatformProbe {
        Ast &a;
        ~ClearPlatformProbe() { a.platform_has_hook = nullptr; }
    } clear_platform_probe { ast };
    ast.platform_has_hook = [&](string_view pname, string_view hook) -> bool {
        string key(pname);
        auto it = platform_hooks_cache.find(key);
        if (it == platform_hooks_cache.end()) {
            string body;
            auto load_if = [&](const string &cand) -> bool {
                if (!available(cand)) return false;
                if (auto text = sources ? sources(cand) : nullptr) body = *text;
                else if (auto otext = overlay ? overlay(cand) : nullptr) body = *otext;
                else LoadSource(cand, body);
                return !body.empty();
            };
            if (!load_if(cat(rootdir, "platform/", pname, ".goose"))) {
                bool found = false;
                if (auto dit = declared.find(key); dit != declared.end())
                    found = load_if(cat(ast.packages[dit->second.pkg].root, pname, ".goose"));
                if (!found) {
                    for (auto &dir : stdlibdirs)
                        if (load_if(cat(dir, "platform/", pname, ".goose"))) break;
                }
            }
            set<string> hooks;
            if (!body.empty()) {
                try {
                    Lexer lx(key, body.c_str(), 0, body.c_str() + body.size());
                    int depth = 0;
                    while (lx.tok != T_EOF) {
                        if (lx.tok == T_LCURLY) { depth++; lx.Next(); continue; }
                        if (lx.tok == T_RCURLY) { if (depth > 0) depth--; lx.Next(); continue; }
                        if (depth == 0 && lx.tok == T_FN) {
                            lx.Next();
                            if (lx.tok == T_IDENT) {
                                string first_id(lx.attr);
                                lx.Next();
                                if (lx.tok == T_COLONCOLON) {
                                    lx.Next();
                                    if (lx.tok == T_IDENT && first_id == pname) {
                                        string hname(lx.attr);
                                        lx.Next();
                                        if (lx.tok == T_LPAREN) hooks.insert(std::move(hname));
                                    }
                                } else if (lx.tok == T_LPAREN) {
                                    hooks.insert(std::move(first_id));
                                }
                            }
                            continue;
                        }
                        lx.Next();
                    }
                } catch (...) {}
                it = platform_hooks_cache.emplace(key, std::move(hooks)).first;
                return it->second.count(string(hook)) != 0;
            }
            return false;
        }
        return it->second.count(string(hook)) != 0;
    };
    // A package is its directory: every .goose file under its root is its
    // own, and its native part is built in a directory named by that root.
    // Two packages cannot share one; the program can share its root with one.
    auto checkroot = [&](const string &name, const string &root) {
        for (size_t i = 1; i < ast.packages.size(); i++)
            if (!ast.packages[i].stdlib && ast.packages[i].root == root)
                throw CompileError { cat("the packages ", ast.packages[i].name, " and ", name,
                                         " have the same root, ", root,
                                         ": each package needs a directory of its own") };
    };
    // Loads a blessed package (§4.5) once, under its package name among the
    // declared ones: from where the compiler's build put it, or a release
    // beside the compiler, when it is compiled in, else from its source as a
    // declared package would be (a path in the table is relative to the
    // source tree the standard library is found in).
    auto loadblessed = [&](const BlessedEntry &be) -> int {
        auto it = declared.find(be.package);
        if (it != declared.end()) return it->second.pkg;
        auto builtin = BuiltinLookup(be.package);
        auto builtindir = builtin ? BuiltinSrcDir(*builtin, exedir) : string();
        PackageSource src;
        src.text = be.source;
        string root;
        if (builtin && PathExists(cat(builtindir, be.package, ".goose"))) {
            src.ispath = true;
            src.dir = root = builtindir;
        } else if (IsPathSource(be.source)) {
            auto rel = be.source.rfind("./", 0) == 0 ? be.source.substr(2) : be.source;
            for (auto &dir : stdlibdirs) {
                auto cand = cat(dir, "../", rel);
                if (PathExists(cat(cand, "/", be.package, ".goose"))) {
                    src.ispath = true;
                    src.dir = PackageDir(cand);
                    break;
                }
            }
            if (src.dir.empty())
                throw CompileError { cat("cannot find the blessed package ", be.package,
                                         " at ", be.source, " of the source tree") };
            root = PackageRoot(src, be.package);
        } else {
            src = ParsePackageSource(cat(be.source, "@", be.ref), "");
            root = PackageRoot(src, be.package);
        }
        checkroot(be.package, root);
        ast.packages.push_back(Package { be.package, root, false });
        auto &p = ast.packages.back();
        if (!src.ispath) {
            p.cachekey = GitCacheKey(src);
            p.source_ref = src.ref;
        }
        p.source_sha256 = src.sha256;
        if (builtin && root == builtindir) p.builtin = BuiltinIndex(builtin);
        LoadSidecar(p, false, ast.target.os);
        declared.emplace(be.package, DeclaredPackage { src, (int)ast.packages.size() - 1, 0 });
        return (int)ast.packages.size() - 1;
    };
    vector<pair<string, int>> queue = { { rootpath, 0 } };   // (path, its package).
    // Keep the first spelling for diagnostics and for every edge to the file.
    map<string, string> loaded = { { PathKey(rootpath), rootpath } };
    map<string, int> fileof;                 // Resolved path -> index in ast.sources.
    vector<vector<string>> importsof;        // Per source, the paths it imports.
    // An imported file's first import, where an error opening it is.
    map<string, pair<string, Import>> importedat;
    // The packages whose declaration, or blessed load, failed: what imports
    // them again was reported at that import.
    set<string> failedpkgs;
    auto enqueue_imports = [&](const string &filename, const string &path, int fileidx, int pkg,
                               const vector<Import> &imports) {
        // The root's package declarations are visible throughout the file.
        map<const Import *, string> declarationerrors;
        bool is_root_file = (fileidx == 0);
        if (!is_root_file && ast.runsites.count(fileidx)) {
            int orig_fi = fileidx;
            for (int hops = 0; hops < 64; hops++) {
                auto rit = ast.runsites.find(orig_fi);
                if (rit == ast.runsites.end()) break;
                orig_fi = rit->second.fileidx;
            }
            if (orig_fi == 0) is_root_file = true;
        }
        if (is_root_file) {
            for (auto &imp : imports) {
                if (imp.comptimeonly || imp.source.empty() || failedpkgs.count(imp.path)) continue;
                try {
                    auto src = ParsePackageSource(imp.source, rootdir);
                    auto it = declared.find(imp.path);
                    if (it != declared.end()) {
                        if (!SameSource(it->second.source, src))
                            throw CompileError { cat("the package ", imp.path, " is declared twice") };
                        continue;
                    }
                    auto root = PackageRoot(src, imp.path);
                    checkroot(imp.path, root);
                    ast.packages.push_back(Package { imp.path, root, false });
                    if (!src.ispath) {
                        ast.packages.back().cachekey = GitCacheKey(src);
                        ast.packages.back().source_ref = src.ref;
                    }
                    ast.packages.back().source_sha256 = src.sha256;
                    LoadSidecar(ast.packages.back(), false, ast.target.os);
                    declared.emplace(imp.path, DeclaredPackage { src, (int)ast.packages.size() - 1,
                                                                 imp.line.line });
                } catch (CompileError &e) {
                    declarationerrors.emplace(&imp, e.msg);
                    if (!declared.count(imp.path)) failedpkgs.insert(imp.path);
                }
            }
        }
        for (auto &imp : imports) {
            // `#import`: the module belongs to the #run programs' side (Parser::ParseImport).
            if (imp.comptimeonly) continue;
            // The package this import declares or loads, where it does.
            string pkgname;
            try {
                auto imppkg = pkg;
                string imppath;
                if (!imp.source.empty()) {
                    if (auto problem = declarationerrors.find(&imp); problem != declarationerrors.end())
                        ImportError(filename, imp, problem->second);
                    if (failedpkgs.count(imp.path)) continue;
                    pkgname = imp.path;
                    auto it = declared.find(imp.path);
                    if (is_root_file) {
                        imppkg = it->second.pkg;
                    } else {
                        auto src = ParsePackageSource(imp.source, DirOf(path));
                        // A requirement may also be satisfied by the blessed table.
                        if (it == declared.end())
                            if (auto be = BlessedLookup(imp.path); be && be->package == imp.path) {
                                loadblessed(*be);
                                it = declared.find(imp.path);
                            }
                        if (it == declared.end()) {
                            // A requirement the root does not satisfy: the error is
                            // the line to add there.
                            ImportError(filename, imp,
                                        cat(ast.packages[pkg].name, " needs the package ", imp.path,
                                            ": add\n    import ", imp.path, " from \"",
                                            SourceForRoot(src, rootdir), "\";\nto ", rootpath,
                                            " (packages are declared by the root file only)"));
                        } else if (!SameSource(it->second.source, src)) {
                            ImportError(filename, imp,
                                        cat(ast.packages[pkg].name, " needs the package ", imp.path,
                                            " from ", src.text, ", which ", rootpath, ":",
                                            it->second.line, " declared from a different source, ",
                                            it->second.source.text,
                                            FormatPackageConflictWitness(ast.packages, pkg)));
                        } else if (it->second.source.ref != src.ref) {
                            ast.Warn(LocOf(imp.line),
                                     cat(ast.packages[pkg].name, " needs the package ", imp.path,
                                         " at ", src.ref, ", which ", rootpath, ":", it->second.line,
                                         " declares at ", it->second.source.ref));
                        }
                        imppkg = it->second.pkg;
                        // What a package requires links after it (§5.5).
                        if (pkg != imppkg) {
                            auto &req = ast.packages[pkg].required;
                            if (std::find(req.begin(), req.end(), imppkg) == req.end())
                                req.push_back(imppkg);
                        }
                    }
                    imppath = cat(ast.packages[imppkg].root, imp.path, ".goose");
                } else if (imp.relative) {
                    imppath = cat(DirOf(path), imp.path, ".goose");
                } else {
                    // A file under this package's root; a module of a package the
                    // root declared (`import pkg;` is its entry, `import pkg.sub;`
                    // its sub.goose); a blessed name, its package loaded as if
                    // the root had declared it (§4.5); the standard library.
                    // `#platform name;` checks `<rootdir>/platform/<name>.goose`, then a declared
                    // package `<name>`, then `<stdlibdir>/platform/<name>.goose`.
                    auto first = imp.is_platform ? ast.platform.name : imp.path.substr(0, imp.path.find('/'));
                    auto rest = imp.is_platform ? ast.platform.name
                                                : (imp.path.size() > first.size() ? imp.path.substr(first.size() + 1)
                                                                                  : first);
                    auto local = cat(ast.packages[pkg].root, imp.path, ".goose");
                    auto it = (imp.is_platform && available(local)) ? declared.end() : declared.find(first);
                    // A package's own name, from inside it, is its own file.
                    if (it != declared.end() && it->second.pkg == pkg) it = declared.end();
                    if (it == declared.end() && failedpkgs.count(first)) continue;
                    auto blessed = it == declared.end() && !available(local) ? BlessedLookup(first)
                                                                               : nullptr;
                    if (blessed && failedpkgs.count(blessed->package)) continue;
                    if (blessed) pkgname = blessed->package;
                    if (it != declared.end()) {
                        if (available(local))
                            ImportError(filename, imp,
                                        cat(imp.path, " is both a file of this package (", local,
                                            ") and the declared package ", first, "'s module"));
                        imppkg = it->second.pkg;
                        imppath = cat(ast.packages[imppkg].root, rest, ".goose");
                    } else if (blessed) {
                        try {
                            imppkg = loadblessed(*blessed);
                        } catch (CompileError &e) {
                            ImportError(filename, imp, e.msg);
                        }
                        imppath = cat(ast.packages[imppkg].root, rest, ".goose");
                    } else {
                        // A root file importing a stdlib module with its own stem (e.g. `./build.goose`
                        // with `#platform build;` emitting `import build;`) must not resolve to itself.
                        bool self_import = ((fileidx == 0 || ast.runsites.count(fileidx)) && pkg == 0 && !imp.relative &&
                                            ForwardSlashes(AbsolutePath(local)) == ForwardSlashes(AbsolutePath(rootpath)));
                        imppath = local;
                        if (self_import || !available(local)) {
                            for (auto &dir : stdlibdirs) {
                                auto cand = cat(dir, imp.path, ".goose");
                                if (available(cand)) {
                                    imppath = cand;
                                    imppkg = stdlibpkg(dir);
                                    break;
                                }
                            }
                            // Not found: where it was looked for, the standard
                            // library being the directories that hold std.goose.
                            if (imppath == local) {
                                auto name = imp.path;
                                for (auto &c : name) if (c == '/') c = '.';
                                auto msg = cat("cannot find the module ", name,
                                               ", looked for\n    ",
                                               ForwardSlashes(AbsolutePath(local)));
                                auto havestd = false;
                                for (auto &dir : stdlibdirs)
                                    if (FileExists(cat(dir, "std.goose"))) {
                                        havestd = true;
                                        auto cand = cat(dir, imp.path, ".goose");
                                        Append(msg, "\n    ", ForwardSlashes(AbsolutePath(cand)));
                                    }
                                if (!havestd) {
                                    Append(msg, "\nand found no standard library, looking in");
                                    for (auto &dir : stdlibdirs)
                                        Append(msg, "\n    ", ForwardSlashes(AbsolutePath(dir)));
                                    Append(msg, "\nset --stdlib or GOOSE_STDLIB to its directory");
                                }
                                ImportError(filename, imp, msg);
                            }
                        }
                    }
                }
                auto [entry, first] = loaded.try_emplace(PathKey(imppath), imppath);
                importsof[fileidx].push_back(entry->second);
                ast.imports.push_back({ imp.line, imp.end, entry->second });
                if (first) {
                    queue.push_back({ imppath, imppkg });
                    importedat.emplace(imppath, make_pair(filename, imp));
                }
            } catch (CompileError &e) {
                if (e.diags.empty()) ast.Report(ImportDiagnostic(filename, imp, e.msg));
                for (auto &d : e.diags) ast.Report(d);
                if (!pkgname.empty() && !declared.count(pkgname)) failedpkgs.insert(pkgname);
            }
        }
    };
    // Deferred `#platform` hooks: run `entry`/`entry_test`/`entry_sim` AFTER all imported modules
    // have been parsed (so `comptime::decls()` / `decl_fns()` / `decl_notes()` see the whole
    // program), and enqueue any imports emitted by `entry` back into the worklist.
    bool ran_platform_entry = false;
    auto can_parallel_parse = [&](string_view src) -> bool {
        // Comment- and string-aware scan (`53B-COMP-PERF`): allows `#inline`/`#doc`/`#secret`/`#gpu`
        // notes and `#` inside comments/strings to parse in parallel, rejecting only truly sequential
        // directives (`#insert`, `#run`, `#platform`, `#include`, `#if`, `#import*`, `#check`,
        // `#const_check`, `#native`, `#link`, `#"`, `${`, `expect`, `extern`, or non-type `const`).
        size_t i = 0, n = src.size();
        while (i < n) {
            char c = src[i];
            if (c == '/' && i + 1 < n && src[i + 1] == '/') {
                i += 2;
                while (i < n && src[i] != '\n') i++;
                continue;
            }
            if (c == '/' && i + 1 < n && src[i + 1] == '*') {
                i += 2;
                int d = 1;
                while (i + 1 < n && d > 0) {
                    if (src[i] == '/' && src[i + 1] == '*') { d++; i += 2; }
                    else if (src[i] == '*' && src[i + 1] == '/') { d--; i += 2; }
                    else i++;
                }
                continue;
            }
            if (c == '"') {
                if (i + 2 < n && src[i + 1] == '"' && src[i + 2] == '"') {
                    i += 3;
                    while (i + 2 < n && !(src[i] == '"' && src[i + 1] == '"' && src[i + 2] == '"')) {
                        if (src[i] == '$' && i + 1 < n && src[i + 1] == '{') return false;
                        i++;
                    }
                    i = (i + 2 < n) ? i + 3 : n;
                    continue;
                }
                i++;
                while (i < n && src[i] != '"') {
                    if (src[i] == '\\' && i + 1 < n) { i += 2; continue; }
                    if (src[i] == '$' && i + 1 < n && src[i + 1] == '{') return false;
                    i++;
                }
                if (i < n) i++;
                continue;
            }
            if (c == '\'') {
                i++;
                while (i < n && src[i] != '\'' && src[i] != '\n') {
                    if (src[i] == '\\' && i + 1 < n) { i += 2; continue; }
                    i++;
                }
                if (i < n && src[i] == '\'') i++;
                continue;
            }
            if (c == '#') {
                size_t j = i + 1;
                while (j < n && (src[j] == ' ' || src[j] == '\t')) j++;
                size_t kw_s = j;
                while (j < n && (isalnum((unsigned char)src[j]) || src[j] == '_')) j++;
                string_view kw = src.substr(kw_s, j - kw_s);
                if (kw == "insert" || kw == "run" || kw == "platform" || kw == "include" ||
                    kw == "import" || kw == "import_file" || kw == "import_dir" ||
                    kw == "check" || kw == "const_check" || kw == "native" || kw == "link")
                    return false;
                if (j < n && src[j] == '"') return false; // Tagged string `#tag"..."`
                i = j;
                continue;
            }
            if (isalpha((unsigned char)c) || c == '_') {
                size_t s = i;
                while (i < n && (isalnum((unsigned char)src[i]) || src[i] == '_')) i++;
                string_view w = src.substr(s, i - s);
                if (w == "expect") return false;
                continue;
            }
            i++;
        }
        return true;
    };
    auto merge_sub_ast = [&](unique_ptr<Ast> &sub, bool warned) -> bool {
        if (!sub || warned || !sub->errors.empty() || !sub->anon_structs.empty() ||
            !sub->shaders.empty() || !sub->top_locals.empty() || sub->has_platform ||
            sub->nbakes != 0 || sub->needs_serial_bake || !sub->sources.empty() || !sub->unknowntypes.empty() ||
            !sub->corostates.empty() || !sub->vardefs.empty() ||
            !sub->top_const_asserts.empty() || !sub->check_requests.empty() ||
            !sub->whole_program_inserts.empty())
            return false;
        // Inline `struct { ... }` types use Ast::structs.size() for `__anon_t<N>`; bail to serial.
        for (auto st : sub->structs) if (st->isanon) return false;
        // Pre-check all same-kind and cross-kind symbol collisions before mutating `ast`
        // so any duplicate falls back to serial ParseFileTop with exact original diagnostics.
        for (auto &[nsname, sns] : sub->namespaces) {
            auto it = ast.namespaces.find(nsname);
            if (it == ast.namespaces.end()) continue;
            auto &dns = it->second;
            auto type_exists = [&](const auto &ns, string_view k) {
                return ns.structmap.count(k) || ns.enummap.count(k) || ns.aliasmap.count(k);
            };
            for (auto &[k, _] : sns.structmap)
                if (type_exists(dns, k) || dns.functionmap.count(k)) return false;
            for (auto &[k, _] : sns.enummap)
                if (type_exists(dns, k) || dns.functionmap.count(k)) return false;
            for (auto &[k, _] : sns.aliasmap)
                if (type_exists(dns, k) || dns.functionmap.count(k)) return false;
            for (auto &[k, _] : sns.globalmap)
                if (dns.globalmap.count(k)) return false;
            for (auto &[k, _] : sns.functionmap)
                if (type_exists(dns, k)) return false;
        }
        // Commit: transfer ownership of decl lists and keep `sub` alive for arena/string_views.
        ast.alltypes.insert(ast.alltypes.end(), sub->alltypes.begin(), sub->alltypes.end());
        sub->alltypes.clear();
        ast.functions.insert(ast.functions.end(), sub->functions.begin(), sub->functions.end());
        sub->functions.clear();
        ast.structs.insert(ast.structs.end(), sub->structs.begin(), sub->structs.end());
        sub->structs.clear();
        ast.enums.insert(ast.enums.end(), sub->enums.begin(), sub->enums.end());
        sub->enums.clear();
        ast.aliases.insert(ast.aliases.end(), sub->aliases.begin(), sub->aliases.end());
        sub->aliases.clear();
        ast.globals.insert(ast.globals.end(), sub->globals.begin(), sub->globals.end());
        sub->globals.clear();
        ast.topdecls.insert(ast.topdecls.end(), sub->topdecls.begin(), sub->topdecls.end());
        sub->topdecls.clear();
        ast.nsaliases.insert(ast.nsaliases.end(), sub->nsaliases.begin(), sub->nsaliases.end());
        for (auto &imf : sub->import_files) ast.import_files.push_back(std::move(imf));
        for (auto &n : sub->standalone_notes) ast.standalone_notes.push_back(std::move(n));
        for (auto &[nsname, sns] : sub->namespaces) {
            auto &dns = ast.NS(nsname);
            for (auto &[k, v] : sns.structmap) dns.structmap[k] = v;
            for (auto &[k, v] : sns.enummap) dns.enummap[k] = v;
            for (auto &[k, v] : sns.aliasmap) dns.aliasmap[k] = v;
            for (auto &[k, v] : sns.globalmap) dns.globalmap[k] = v;
            for (auto &[k, v] : sns.functionmap) {
                auto &df = dns.functionmap[k];
                df.insert(df.end(), v.begin(), v.end());
            }
        }
        ast.parsed_subs.push_back(std::move(sub));
        return true;
    };
    auto make_addsource = [&](int pkg) {
        return [&, pkg](const string &name, string text, Line site) {
            auto idx = (int)ast.sources.size();
            ast.sources.emplace_back(name, make_unique<string>(std::move(text)));
            ast.filepkg.push_back(pkg);
            importsof.emplace_back();
            ast.runsites[idx] = site;
            ast.ReadLineMap(idx);
            return idx;
        };
    };
    auto drain_queue = [&]() {
        while (!queue.empty()) {
            // Parallel per-file batch parse when >= 2 independent imported files are queued.
            // shortcut: drains queued wave BFS-style rather than LIFO DFS; global init order is
            // still topological via post-order rank sort below, so runtime semantics are identical.
            if (queue.size() >= 2 && !sources && !getenv("GOOSE_SERIAL_PARSE")) {
                struct BatchItem {
                    string path;
                    int pkg = 0;
                    int fileidx = -1;
                    shared_ptr<const string> contents;
                    shared_ptr<const CachedStdlibFile> cached_std;
                    bool loaded_ok = false;
                    bool parallel_ok = false;
                    bool warned = false;
                    unique_ptr<Ast> sub;
                    vector<Import> imports;
                };
                vector<BatchItem> batch;
                batch.reserve(queue.size());
                while (!queue.empty()) {
                    auto [p, pk] = queue.back();
                    queue.pop_back();
                    BatchItem bi;
                    bi.path = std::move(p);
                    bi.pkg = pk;
                    batch.push_back(std::move(bi));
                }
                // Load files from disk in parallel first (overlay wins over immutable stdlib cache & disk).
                auto load_one = [&](size_t i) {
                    if (auto otext = overlay ? overlay(batch[i].path) : nullptr) {
                        auto c = make_shared<string>(*otext);
                        StripBom(*c);
                        batch[i].loaded_ok = true;
                        batch[i].parallel_ok = can_parallel_parse(*c);
                        batch[i].contents = std::move(c);
                        return;
                    }
                    if (batch[i].pkg >= 0 && batch[i].pkg < (int)ast.packages.size() &&
                        ast.packages[batch[i].pkg].stdlib) {
                        if (auto ce = StdlibFileCache::Instance().Get(batch[i].path, true)) {
                            batch[i].loaded_ok = true;
                            batch[i].parallel_ok = can_parallel_parse(*ce->bytes);
                            batch[i].contents = ce->bytes;
                            batch[i].cached_std = std::move(ce);
                            return;
                        }
                    }
                    auto c = make_shared<string>();
                    if (LoadSource(batch[i].path, *c)) {
                        batch[i].loaded_ok = true;
                        batch[i].parallel_ok = can_parallel_parse(*c);
                        batch[i].contents = std::move(c);
                    }
                };
                unsigned nthreads = EffectiveCompilerJobs(batch.size(), 8u);
                if (nthreads > 1) {
                    atomic<size_t> li { 0 };
                    vector<std::thread> lpool;
                    lpool.reserve(nthreads);
                    for (unsigned t = 0; t < nthreads; t++)
                        lpool.emplace_back([&] {
                            for (;;) {
                                auto i = li.fetch_add(1, std::memory_order_relaxed);
                                if (i >= batch.size()) break;
                                load_one(i);
                            }
                        });
                    for (auto &th : lpool) th.join();
                } else {
                    for (size_t i = 0; i < batch.size(); i++) load_one(i);
                }
                // Assign deterministic fileidx in exact serial pop order before parsing.
                size_t npar = 0;
                for (auto &bi : batch) {
                    if (!bi.loaded_ok) continue;
                    bi.fileidx = (int)ast.sources.size();
                    ast.sources.emplace_back(bi.path, std::move(bi.contents));
                    ast.filepkg.push_back(bi.pkg);
                    fileof[bi.path] = bi.fileidx;
                    importsof.emplace_back();
                    ast.ReadLineMap(bi.fileidx);
                    if (bi.parallel_ok && bi.fileidx > 0) npar++;
                }
                if (npar >= 2 && nthreads > 1) {
                    atomic<size_t> pi { 0 };
                    vector<std::thread> ppool;
                    ppool.reserve(std::min<size_t>(nthreads, npar));
                    for (unsigned t = 0; t < std::min<size_t>(nthreads, npar); t++)
                        ppool.emplace_back([&] {
                            for (;;) {
                                auto i = pi.fetch_add(1, std::memory_order_relaxed);
                                if (i >= batch.size()) break;
                                auto &bi = batch[i];
                                if (!bi.loaded_ok || !bi.parallel_ok || bi.fileidx <= 0) continue;
                                auto sub = make_unique<Ast>(Ast::ParallelSubTag {}, ast);
                                sub->sink = [&bi](const Diagnostic &) { bi.warned = true; };
                                auto &[fn, src] = ast.sources[bi.fileidx];
                                try {
                                    const auto *ct = bi.cached_std ? bi.cached_std->tokens.get() : nullptr;
                                    const auto *cs = bi.cached_std ? bi.cached_std->svals.get() : nullptr;
                                    bi.imports = ParseFileTop(*sub, fn, *src, bi.fileidx, {}, {}, nullptr, false, ct, cs);
                                    bi.sub = std::move(sub);
                                } catch (...) {
                                    bi.sub.reset();
                                }
                            }
                        });
                    for (auto &th : ppool) th.join();
                }
                // Serial deterministic commit & import enqueue.
                for (auto &bi : batch) {
                    if (!bi.loaded_ok) {
                        auto it = importedat.find(bi.path);
                        if (it == importedat.end()) throw CompileError { cat("cannot open file: ", bi.path) };
                        ast.Report(ImportDiagnostic(it->second.first, it->second.second,
                                                    cat("cannot open file: ", bi.path)));
                        continue;
                    }
                    // Copy filename & bind heap-stable source ref before ParseFileTop so
                    // `#insert #run` / `${...}` reallocating `ast.sources` never dangles.
                    string filename = ast.sources[bi.fileidx].first;
                    const string &source = *ast.sources[bi.fileidx].second;
                    if (bi.sub && merge_sub_ast(bi.sub, bi.warned)) {
                        enqueue_imports(filename, bi.path, bi.fileidx, bi.pkg, bi.imports);
                    } else {
                        bi.sub.reset();
                        const auto *ct = bi.cached_std ? bi.cached_std->tokens.get() : nullptr;
                        const auto *cs = bi.cached_std ? bi.cached_std->svals.get() : nullptr;
                        auto imports = ParseFileTop(ast, filename, source, bi.fileidx,
                                                    make_addsource(bi.pkg), {}, nullptr, false, ct, cs);
                        enqueue_imports(filename, bi.path, bi.fileidx, bi.pkg, imports);
                    }
                }
                continue;
            }
            auto [path, pkg] = queue.back();
            queue.pop_back();
            shared_ptr<const string> contents;
            shared_ptr<const CachedStdlibFile> cached_std;
            if (auto text = sources ? sources(path) : nullptr) {
                auto owned = make_shared<string>(*text);
                StripBom(*owned);
                contents = std::move(owned);
            } else if (auto otext = overlay ? overlay(path) : nullptr) {
                auto owned = make_shared<string>(*otext);
                StripBom(*owned);
                contents = std::move(owned);
            } else if (pkg >= 0 && pkg < (int)ast.packages.size() && ast.packages[pkg].stdlib) {
                cached_std = StdlibFileCache::Instance().Get(path, true);
                if (cached_std) contents = cached_std->bytes;
            }
            if (!contents) {
                auto owned = make_shared<string>();
                if (!LoadSource(path, *owned)) {
                    auto it = importedat.find(path);
                    if (it == importedat.end()) throw CompileError { cat("cannot open file: ", path) };
                    ast.Report(ImportDiagnostic(it->second.first, it->second.second,
                                                cat("cannot open file: ", path)));
                    continue;
                }
                contents = std::move(owned);
            }
            auto fileidx = (int)ast.sources.size();
            ast.sources.emplace_back(path, std::move(contents));
            ast.filepkg.push_back(pkg);
            fileof[path] = fileidx;
            importsof.emplace_back();
            ast.ReadLineMap(fileidx);
            string filename = ast.sources.back().first;
            const string &source = *ast.sources.back().second;
            const auto *ct = cached_std ? cached_std->tokens.get() : nullptr;
            const auto *cs = cached_std ? cached_std->svals.get() : nullptr;
            // The text a `#insert #run` makes is a file of this package, which
            // nothing imports and which imports nothing of its own.
            auto imports = ParseFileTop(ast, filename, source, fileidx, make_addsource(pkg),
                                        {}, nullptr, false, ct, cs);
            enqueue_imports(filename, path, fileidx, pkg, imports);
        }
    };
    auto propagate_emitted_imports = [&](int emitted_idx) {
        int orig = emitted_idx;
        for (auto it = ast.runsites.find(orig); it != ast.runsites.end(); it = ast.runsites.find(orig))
            orig = it->second.fileidx;
        if (orig != emitted_idx && orig >= 0 && orig < (int)importsof.size()) {
            importsof[orig].insert(importsof[orig].end(), importsof[emitted_idx].begin(), importsof[emitted_idx].end());
        }
    };
    drain_queue();
    // Stage-1.5 `#insert(whole_program[, produce|assemble]) #run`: runs post-parse, pre-TC once
    // all imported modules have populated Stage-1 reflection tables. Phase 0 (`produce`) drains to
    // fixpoint before Phase 1 (`assemble`), giving deterministic plugin composition without order bugs.
    vector<bool> wp_done;
    auto drain_whole_program = [&]() {
        while ((ast.errors.empty() || ast.comptime_stale_ok) && ast.comptime) {
            if (wp_done.size() < ast.whole_program_inserts.size())
                wp_done.resize(ast.whole_program_inserts.size(), false);
            size_t pick = (size_t)-1;
            for (int ph = 0; ph <= 1 && pick == (size_t)-1; ph++) {
                for (size_t i = 0; i < ast.whole_program_inserts.size(); i++) {
                    if (!wp_done[i] && ast.whole_program_inserts[i].phase == ph) { pick = i; break; }
                }
            }
            if (pick == (size_t)-1) break;
            wp_done[pick] = true;
            auto di = ast.whole_program_inserts[pick];
            int depth = 0;
            for (auto f = di.rq.line.fileidx; ast.runsites.count(f); f = ast.runsites[f].fileidx) depth++;
            if (depth >= 8) {
                Diagnostic d;
                d.where = LocOf(di.rq.line);
                d.message = "#insert(whole_program) #run nests too deep";
                ast.Report(d);
                break;
            }
            string emname = cat(di.rq.file, "#run", di.rq.nth);
            string text;
            try {
                text = ast.comptime(di.rq, emname);
            } catch (CompileError &e) {
                if (!e.diags.empty() && e.diags[0].where.fileidx < 0) {
                    for (auto &d : e.diags) ast.Report(d);
                } else {
                    Diagnostic d;
                    d.where = LocOf(di.rq.line);
                    d.message = e.msg;
                    ast.Report(d);
                }
                continue;
            }
            if (text.empty() || (!ast.errors.empty() && !ast.comptime_stale_ok)) continue;
            auto idx = make_addsource(di.pkg)(emname, std::move(text), di.rq.line);
            string emfile = ast.sources[idx].first;
            const string &emsrc = *ast.sources[idx].second;
            auto emimps = ParseFileTop(ast, emfile, emsrc, idx, make_addsource(di.pkg),
                                       di.filens, &di.nsaliases, true);
            enqueue_imports(emfile, di.rq.origin, idx, di.pkg, emimps);
            propagate_emitted_imports(idx);
            drain_queue();
        }
    };
    drain_whole_program();
    if (!ran_platform_entry && ast.platform.active && (ast.errors.empty() || ast.comptime_stale_ok) && ast.comptime) {
        ran_platform_entry = true;
        const auto &pname = ast.platform.name;
        string hook;
        if (ast.platform_mode == "test" && ast.platform_has_hook(pname, "entry_test"))
            hook = "entry_test";
        else if (ast.platform_mode == "sim" && ast.platform_has_hook(pname, "entry_sim"))
            hook = "entry_sim";
        else if (ast.platform_has_hook(pname, "entry"))
            hook = "entry";
        if (!hook.empty()) {
            Ast::ComptimeRequest rq;
            rq.file = rootpath;
            rq.origin = rootpath;
            rq.line = ast.platform.line;
            rq.imports = ast.platform.imports_src;
            rq.call = cat(pname, "::", hook, "(", ast.platform.params_src, ")");
            rq.nth = 9001;
            string emname = cat(rq.file, "#run", rq.nth);
            string text;
            try {
                text = ast.comptime(rq, emname);
            } catch (CompileError &e) {
                Diagnostic d;
                d.where = LocOf(ast.platform.line);
                d.message = e.msg;
                ast.Report(d);
            }
            if (!text.empty() && (ast.errors.empty() || ast.comptime_stale_ok)) {
                auto idx = make_addsource(0)(emname, std::move(text), ast.platform.line);
                string emfile = ast.sources[idx].first;
                const string &emsrc = *ast.sources[idx].second;
                auto emimps = ParseFileTop(ast, emfile, emsrc, idx, make_addsource(0));
                enqueue_imports(emfile, rootpath, idx, 0, emimps);
                propagate_emitted_imports(idx);
                drain_queue();
                drain_whole_program();
            }
        }
        if (ast.platform_has_hook(pname, "check")) {
            Ast::ComptimeRequest crq;
            crq.file = rootpath;
            crq.origin = rootpath;
            crq.line = ast.platform.line;
            crq.imports = ast.platform.imports_src;
            crq.call = cat(pname, "::check(", ast.platform.params_src, ")");
            crq.nth = 9002;
            ast.check_requests.push_back(std::move(crq));
        }
    }
    // Prune stale `<stem>.run<K>.goose` files left behind in `comptime-generated/` for stems compiled this run.
    if (ast.errors.empty() && !ast.ct_written_stems.empty()) {
        for (auto &[ddir, stems] : ast.ct_written_stems) {
            std::error_code dir_ec;
            if (!filesystem::is_directory(ddir, dir_ec) || dir_ec) continue;
            auto &keep = ast.ct_written_gen[ddir];
            for (auto &ent : filesystem::directory_iterator(ddir, dir_ec)) {
                if (dir_ec) break;
                std::error_code ent_ec;
                if (!ent.is_regular_file(ent_ec) || ent_ec) continue;
                string fn = ent.path().filename().string();
                if (keep.count(fn)) continue;
                auto rpos = fn.rfind(".run");
                if (rpos == string::npos || fn.size() <= rpos + 10) continue;
                if (fn.compare(fn.size() - 6, 6, ".goose") != 0) continue;
                bool all_dig = true;
                for (size_t k = rpos + 4; k < fn.size() - 6; k++)
                    if (!isdigit((unsigned char)fn[k])) { all_dig = false; break; }
                if (!all_dig) continue;
                string stem = fn.substr(0, rpos);
                if (stems.count(stem)) filesystem::remove(ent.path(), ent_ec);
            }
        }
    }
    // `54A-ASM-CT-MEM-EXTERN`: Compute shortest dependency depth (`Package::dep_depth`) via BFS
    // from root package `0` over non-stdlib package import edges (`importsof` + `Package::required`).
    if (ast.packages.size() > 1) {
        size_t np = ast.packages.size();
        vector<vector<int>> padj(np);
        auto add_pedge = [&](int u, int v) {
            if (u < 0 || v <= 0 || u == v || (size_t)u >= np || (size_t)v >= np) return;
            if (ast.packages[u].stdlib || ast.packages[v].stdlib) return;
            auto &adj = padj[u];
            if (std::find(adj.begin(), adj.end(), v) == adj.end()) adj.push_back(v);
        };
        for (size_t fi = 0; fi < importsof.size() && fi < ast.filepkg.size(); fi++) {
            int up = ast.filepkg[fi];
            for (const auto &ip : importsof[fi]) {
                auto it = fileof.find(ip);
                if (it != fileof.end() && it->second < (int)ast.filepkg.size())
                    add_pedge(up, ast.filepkg[it->second]);
            }
        }
        for (size_t u = 0; u < np; u++)
            for (int v : ast.packages[u].required) add_pedge((int)u, v);
        vector<int> depth(np, -1);
        depth[0] = 0;
        vector<int> bq = { 0 };
        for (size_t qi = 0; qi < bq.size(); qi++) {
            int u = bq[qi];
            for (int v : padj[u]) {
                if (depth[v] < 0) {
                    depth[v] = depth[u] + 1;
                    bq.push_back(v);
                }
            }
        }
        for (size_t u = 0; u < np; u++)
            ast.packages[u].dep_depth = ast.packages[u].stdlib ? 0 : (depth[u] >= 0 ? depth[u] : 0);
    }
    // A namespace alias's target must be a namespace some file declares,
    // which only now are all known. Where an error came first, a file that
    // would have declared it may be the one that failed to load or parse,
    // so the target is not reported as well. An alias may take the name of
    // a namespace: it holds in its own file alone, which then reaches that
    // namespace only through an alias of another name.
    if (ast.errors.empty())
        for (auto &a : ast.nsaliases) {
            if (ast.FindNS(a.target)) continue;
            Diagnostic d;
            d.where = LocOf(a.targetline);
            d.where.endline = a.targetline.line;
            d.where.endcol = a.targetline.col + (int)a.target.size();
            d.message = cat("unknown namespace ", a.target, " in namespace alias ", a.name);
            ast.Report(d);
        }
    // CP-162 (GI-12): Materialize `#import_file "path" as name;` as immutable runtime `.rodata`
    // `let name: const u8[:] = <bytes>;` globals (zero `#insert #run` boilerplate for `.gfm`/`.bin` blobs).
    if (ast.errors.empty() && !ast.import_files.empty()) {
        for (auto &imf : ast.import_files) {
            auto ns_sv = ast.Intern(imf.filens);
            auto nm_sv = ast.Intern(imf.name);
            auto &ns = ast.NS(ns_sv);
            if (ns.globalmap.count(nm_sv)) continue;
            if (imf.path.empty()) {
                if (!sources) {
                    Diagnostic d;
                    d.where = LocOf(imf.line);
                    d.message = "#import_file: empty path";
                    ast.Report(d);
                }
                continue;
            }
            string origin = (imf.line.fileidx >= 0 && imf.line.fileidx < (int)ast.sources.size())
                            ? ast.sources[imf.line.fileidx].first : rootpath;
            auto imf_p = filesystem::path(imf.path);
            string resolved = (imf_p.is_absolute() ? imf_p : (filesystem::path(DirOf(origin)) / imf_p)).lexically_normal().generic_string();
            string bytes;
            if (auto otext = overlay ? overlay(resolved) : nullptr) {
                bytes = *otext;
            } else if (!LoadFile(resolved, bytes)) {
                if (!sources) {
                    Diagnostic d;
                    d.where = LocOf(imf.line);
                    d.message = cat("#import_file: cannot open ", resolved);
                    ast.Report(d);
                }
                continue;
            }
            if (ast.embeddedinputs) ast.embeddedinputs->insert(resolved);
            auto vd = ast.New<VarDecl>(imf.line, false);
            vd->isglobal = true;
            vd->ns = ns_sv;
            vd->names.push_back(nm_sv);
            vd->type = ast.WithQuals(ast.SliceOf(ast.inttypes[IS_U8], imf.line), true, false);
            vd->inits.push_back(ast.New<StrLit>(imf.line, std::move(bytes)));
            ns.globalmap[nm_sv] = vd;
            ast.globals.push_back(vd);
        }
    }
    // Globals initialize in import order: everything a file imports runs before
    // the file's own, so a global initializer may name an imported global
    // (`let IDENT = Xf { ..., t: float3_0 }`). Files parse in worklist order,
    // which is not that, so rank them by a post-order walk of the import graph
    // and stable-sort the initialization list by rank. A file in an import
    // cycle is visited once, and its rank is then whatever the walk reached
    // first, which is all that order can mean there.
    vector<int> rank(ast.sources.size(), 0);
    vector<char> state(ast.sources.size(), 0);   // 0 unvisited, 1 on the stack, 2 ranked.
    auto next = 0;
    std::function<void(int)> visit = [&](int f) {
        if (state[f]) return;
        state[f] = 1;
        for (auto &p : importsof[f]) {
            auto it = fileof.find(p);
            if (it != fileof.end()) visit(it->second);
        }
        state[f] = 2;
        rank[f] = next++;
    };
    for (size_t i = 0; i < ast.sources.size(); i++) visit((int)i);
    // Globals emitted by `#insert` inherit their `#insert` site's file rank so
    // stable_sort keeps them in exact source order within the including file.
    auto origin_file = [&](int f) {
        for (;;) {
            auto it = ast.runsites.find(f);
            if (it == ast.runsites.end() || it->second.fileidx == f) return f;
            f = it->second.fileidx;
        }
    };
    std::stable_sort(ast.globals.begin(), ast.globals.end(),
                     [&](VarDecl *a, VarDecl *b) {
                         return rank[origin_file(a->line.fileidx)] < rank[origin_file(b->line.fileidx)];
                     });
    // A sidecar's dylibs entry names a library some extern block declares
    // (§7.10): the program's, one in its own files or any package it uses;
    // a package's, one of its own. A package's blocks are those of all its
    // files, including optional modules, even when its entry is checked
    // as the root file. Scan only for a name no parsed block has.
    vector<set<string>> scanned(ast.packages.size());
    vector<bool> isscanned(ast.packages.size());
    auto scannedlibs = [&](size_t p) -> const set<string> & {
        if (!isscanned[p]) {
            PackageExternNames(ast, (int)p, &scanned[p], p == 0);
            isscanned[p] = true;
        }
        return scanned[p];
    };
    for (size_t p = 0; p < ast.packages.size(); p++) {
        auto &pkg = ast.packages[p];
        for (auto &d : pkg.dylibs) {
            auto found = false;
            for (auto sf : ast.functions)
                if (sf->dylib == d.name && (p == 0 || ast.filepkg[sf->line.fileidx] == (int)p))
                    found = true;
            for (size_t q = 1; q < ast.packages.size() && !found; q++)
                if ((p == 0 || q == p) && !ast.packages[q].stdlib && ast.packages[q].builtin < 0 &&
                    !ast.packages[q].root.empty() && scannedlibs(q).count(d.name))
                    found = true;
            // An entry checked as the root has the same optional modules
            // as when its package is imported. This is validation only;
            // the program's native symbol table still uses parsed files.
            if (!found && p == 0 && scannedlibs(0).count(d.name))
                found = true;
            if (!found)
                throw CompileError { cat(pkg.sidecar, ": dylibs maps ", d.name, ", which no "
                                         "extern block ", p == 0 ? "in the program" : "of the package",
                                         " names") };
        }
    }
}

// Parses a program's dump as a program of its own and requires that dumping
// that gives back the same text: what `goose --dump` of the dump written to a
// file would print. `path` is where the dump's diagnostics say they are.
void CheckRoundtrip(const string &dumped, const string &path,
                    const vector<string> &stdlibdirs, const string &exedir,
                    const SourceProvider &overlay = {}) {
    Ast again;
    again.sink = [](const Diagnostic &) {};
    try {
        ParseProgram(again, path, stdlibdirs, exedir,
                     [&](const string &p) -> const string * { return p == path ? &dumped : nullptr; },
                     overlay);
        if (!again.errors.empty()) throw CompileError { again.errors.front().text };
    } catch (CompileError &e) {
        throw CompileError { cat("the dump does not parse again:\n", e.msg) };
    }
    string redumped;
    again.Dump(redumped);
    if (redumped == dumped) return;
    // The first line that differs, which is where the two parses part.
    size_t pos = 0, line = 1;
    while (pos < dumped.size() && pos < redumped.size() && dumped[pos] == redumped[pos]) {
        if (dumped[pos] == '\n') line++;
        pos++;
    }
    auto lineat = [&](const string &s) {
        auto start = pos ? s.rfind('\n', pos - 1) : string::npos;
        start = start == string::npos ? 0 : start + 1;
        auto end = s.find('\n', pos);
        return s.substr(start, end == string::npos ? string::npos : end - start);
    };
    throw CompileError { cat("the dump does not roundtrip: its line ", line, " reads\n    ",
                             lineat(dumped), "\nand dumps again as\n    ", lineat(redumped)) };
}

// One word of a GCC-style dependency rule. Do not silently interpret a
// filename as a pattern, another rule, a recipe, or an order-only prerequisite.
static string DepWord(const string &path) {
    auto p = filesystem::path(path);
    auto name = p.generic_string();
    auto drive = p.root_name().generic_string();
    string s;
    for (size_t i = 0; i < name.size(); i++) {
        auto c = name[i];
        if (c == '$') s += '$';
        else if (c == ' ' || c == '#' || (c == ':' && i >= drive.size())) s += '\\';
        else if ((unsigned char)c < ' ' || strchr("\\*?[]%;|=", c))
            throw CompileError { cat("--depfile cannot represent this path: ", path) };
        s += c;
    }
    return s;
}

// New outputs need not exist yet. Resolve their existing prefix, and
// also use equivalent below to catch hard links between existing files.
static string FileKey(const string &path) {
    std::error_code ec;
    auto abs = filesystem::absolute(path, ec);
    auto resolved = filesystem::weakly_canonical(abs, ec);
    auto name = ec ? AbsolutePath(path) : resolved.generic_string();
    #ifdef _WIN32
        for (auto &c : name) c = (char)tolower((unsigned char)c);
    #endif
    return name;
}

static void CheckOutputs(const Ast &ast, const vector<string> &includes,
                         const vector<pair<string, string>> &outputs) {
    vector<string> prior;
    for (auto &[what, dest] : outputs) {
        if (dest.empty()) continue;
        auto key = FileKey(dest);
        auto exists = PathExists(dest);
        auto distinct = [&](const string &path) {
            if (path.empty()) return;
            std::error_code ec;
            if (FileKey(path) == key || (exists && filesystem::equivalent(path, dest, ec)))
                throw CompileError { cat(what, " would overwrite ", path) };
        };
        for (auto &path : prior) distinct(path);
        prior.push_back(dest);
        for (auto &source : ast.sources) distinct(source.first);
        if (ast.embeddedinputs) for (auto &path : *ast.embeddedinputs) distinct(path);
        for (auto &path : includes) distinct(path);
        for (auto &pkg : ast.packages) {
            if (pkg.hassidecar) distinct(pkg.sidecar);
            for (auto &path : pkg.csources) distinct(path);
            for (auto &path : pkg.cheaders) distinct(path);
        }
    }
}

// Only the sources the compiler read, never everything under a package
// directory. The C compiler tracks the headers included by the generated C.
static string DependencyRule(const Ast &ast, const string &output) {
    map<string, string> paths;
    auto add = [&](const string &path) { paths.emplace(FileKey(path), path); };
    for (auto &source : ast.sources) add(source.first);
    for (auto &pkg : ast.packages) if (pkg.hassidecar) add(pkg.sidecar);
    for (auto &path : *ast.embeddedinputs) add(path);
    auto rule = cat(DepWord(output), ":");
    for (auto &entry : paths) Append(rule, " ", DepWord(entry.second));
    rule += "\n";
    for (auto &entry : paths)
        if (entry.second != ast.sources[0].first)
            Append(rule, DepWord(entry.second), ":\n");
    return rule;
}

void DumpTokens(const string &path) {
    string contents;
    if (!LoadSource(path, contents)) throw CompileError { cat("cannot open file: ", path) };
    Lexer lex(path, contents);
    string s;
    while (lex.tok != T_EOF) {
        Append(s, TName(lex.tok));
        switch (lex.tok) {
            case T_IDENT:  Append(s, " ", lex.attr); break;
            case T_INTLIT: Append(s, " ", (uint64_t)lex.ival, " (", lex.attr, ")"); break;
            case T_FLTLIT: Append(s, " ", lex.fval); break;
            case T_STRLIT: s += " "; EscapeString(s, lex.sval, '"'); break;
            case T_TAGSTR: Append(s, " ", lex.stag, " "); EscapeString(s, lex.sval, '"'); break;
            default: break;
        }
        s += "\n";
        lex.Next();
    }
    fputs(s.c_str(), stdout);
}

// The runtime C sources embedded into the compiler (runtime_inline.h), in the
// order a standalone program holds them (runtime.h has how they divide), and
// goose.h, the header native parts compile against (native.h).
static const char *runtimefiles[] = { "runtime.h", "runtime_impl.h", "runtime_threads.h",
                                      "runtime_ext.h", "runtime_os.h", "goose.h", "jit_c.h" };

static string RuntimeSections(std::initializer_list<const char *> names) {
    string s;
    for (auto name : names) {
        auto txt = RuntimeFileText(name);
        if (!txt.empty()) Append(s, "/* ==== ", name, " ==== */\n", txt, "\n");
    }
    return s;
}

// The lane layer's intrinsics (runtime_lanes.h) for a program whose C is
// `code`: the sections of the units its lowered loops have, each of which
// names GS_VW(<unit>) in its head, and the others cut, which spares the C
// compiler their definitions.
static string LanesFor(const string &code) {
    auto text = RuntimeSections({ "runtime_lanes.h" });
    string defs = "#define GS_LANES_UNITS 1\n";
    for (int u : { 8, 16, 32, 64 }) {
        if (code.find(cat("GS_VW(", u, ")")) != string::npos) {
            Append(defs, "#define GS_LANES_U", u, " 1\n");
            continue;
        }
        auto open = cat("#if GS_LANES_U", u, "\n"), close = cat("#endif /* GS_LANES_U", u, " */\n");
        for (size_t b; (b = text.find(open)) != string::npos;) {
            auto e = text.find(close, b);
            if (e == string::npos) break;
            text.erase(b, e + close.size() - b);
        }
    }
    return defs + text;
}

// What a separately built program and its runtime object must agree on: a
// hash of the runtime's text, which names the runtime's entry point.
string RuntimeVersion() {
    uint64_t h = 14695981039346656037ull;
    auto mix = [&](string_view text) {
        for (size_t i = 0; i < text.size(); i += 8) {
            uint64_t word = 0;
            memcpy(&word, text.data() + i, min(text.size() - i, (size_t)8));
            h = (h ^ word) * 1099511628211ull;
            h ^= h >> 32;
        }
    };
    for (auto &rf : RuntimeFiles()) mix(rf.text);
    mix(runtime_lanes_text);
    char buf[17];
    snprintf(buf, sizeof(buf), "%012llx", (unsigned long long)(h >> 16));
    return buf;
}

// The runtime object's C (goose --emit-runtime): the runtime that programs
// written with -o declare extern, for any program this compiler writes.
string RuntimeObjectSource() {
    return cat("/* The Goose runtime, written by `goose --emit-runtime`. Do not edit.\n"
               "   Compile it once, with the C compiler and flags of the programs it is\n"
               "   for, and link the object with every program `goose -o` writes (all\n"
               "   but --standalone ones). It needs no -D: a program hands the runtime\n"
               "   its configuration as it starts. A program from another version of\n"
               "   the compiler fails to link against it, missing gs_rt_start_<version>. */\n\n"
               "#define GS_SEPARATE_RUNTIME 1\n#define GS_RUNTIME_OBJECT 1\n"
               "#define GS_NEED_THREADS 1\n#define GS_RUNTIME_VERSION ", RuntimeVersion(),
               "\n\n", RuntimeSections({ "runtime.h", "runtime_impl.h", "runtime_threads.h",
                                          "runtime_ext.h", "runtime_os.h" }));
}

// Locates the src/runtime/ directory (only needed by --gen-runtime-header):
// an explicit env override, next to the executable, or relative to it in the
// source tree layout.
string FindRuntimeDir(const char *exe) {
    vector<string> cands;
    if (auto env = getenv("GOOSE_RUNTIME")) cands.push_back(cat(env, "/"));
    auto exedir = DirOf(exe);
    cands.push_back(cat(exedir, "runtime/"));
    cands.push_back(cat(exedir, "../../src/runtime/"));
    cands.push_back(cat(exedir, "../src/runtime/"));
    cands.push_back("src/runtime/");
    for (auto &dir : cands) {
        string probe;
        if (LoadFile(cat(dir, runtimefiles[0]), probe)) return dir;
    }
    throw CompileError { "cannot locate the runtime sources (src/runtime); "
                         "set GOOSE_RUNTIME" };
}

// Regenerates src/runtime_inline.cpp from src/runtime/, so the compiler binary
// is self-contained. Anyone editing the runtime re-runs this and rebuilds.
void GenRuntimeHeader(const char *exe) {
    auto dir = FindRuntimeDir(exe);
    auto append_raw_chunks = [](string &out, const string &src) {
        // Blank-line boundaries keep chunks stable when earlier text changes.
        // Older MSVC caps single literals at ~16K, so long paragraphs also split.
        size_t pos = 0;
        while (pos < src.size()) {
            auto end = std::min(pos + 8000, src.size());
            for (auto line = pos; line < end;) {
                auto nl = src.find('\n', line);
                if (nl == string::npos || nl >= end) break;
                if (src.find_first_not_of(" \t\r", line) >= nl) {
                    end = nl + 1;
                    break;
                }
                line = nl + 1;
            }
            if (end < src.size() && src[end - 1] != '\n') {
                auto nl = src.rfind('\n', end - 1);
                if (nl != string::npos && nl >= pos) end = nl + 1;
            }
            Append(out, "R\"GSRT(", string_view(src).substr(pos, end - pos), ")GSRT\"\n");
            pos = end;
        }
        if (src.empty()) out += "\"\"\n";
    };
    string out = "// Generated by `goose --gen-runtime-header` from src/runtime/. "
                 "Do not edit.\n#include \"includes.h\"\n#include \"runtime_inline.h\"\n\n"
                 "namespace goose {\n\nconst RuntimeFile runtime_files[] = {\n";
    for (auto rf : runtimefiles) {
        string src;
        if (!LoadFile(cat(dir, rf), src))
            throw CompileError { cat("cannot read runtime file: ", dir, rf) };
        if (src.find(")GSRT\"") != string::npos)
            throw CompileError { cat(rf, " contains the raw-string delimiter )GSRT\"") };
        Append(out, "    { \"", rf, "\", string_view(\n");
        append_raw_chunks(out, src);
        out += "    ) },\n";
    }
    out += "};\n\nconst size_t runtime_files_count = sizeof(runtime_files) / sizeof(runtime_files[0]);\n\n"
           "}  // namespace goose\n";
    auto path = cat(dir, "../runtime_inline.cpp");
    string prev_out;
    if (!LoadFile(path, prev_out) || prev_out != out) {
        if (!WriteFileChecked(path, out)) throw CompileError { cat("cannot write ", path) };
    }
    // Isolate 51k-line runtime_lanes.h in its own TU (never in PCH, only rewritten on change).
    string lanes_src;
    if (!LoadFile(cat(dir, "runtime_lanes.h"), lanes_src))
        throw CompileError { cat("cannot read runtime file: ", dir, "runtime_lanes.h") };
    if (lanes_src.find(")GSRT\"") != string::npos)
        throw CompileError { "runtime_lanes.h contains the raw-string delimiter )GSRT\"" };
    string lanes_out = "// Generated by `goose --gen-runtime-header` from src/runtime/runtime_lanes.h. "
                       "Do not edit.\n#include \"includes.h\"\n#include \"runtime_inline.h\"\n\n"
                       "namespace goose {\n\nconst string_view runtime_lanes_text(\n";
    append_raw_chunks(lanes_out, lanes_src);
    lanes_out += ");\n\n}  // namespace goose\n";
    auto lanes_path = cat(dir, "../tu_runtime_lanes.cpp");
    string prev_lanes;
    if (!LoadFile(lanes_path, prev_lanes) || prev_lanes != lanes_out) {
        if (!WriteFileChecked(lanes_path, lanes_out))
            throw CompileError { cat("cannot write ", lanes_path) };
    }
    printf("wrote %s (%d bytes) and %s (%d bytes)\n",
           path.c_str(), (int)out.size(), lanes_path.c_str(), (int)lanes_out.size());
}

// The C of a program: the compiler's feature defines, the embedded runtime, then the
// generated code. A program built with a separate runtime holds what runtime.h has of
// it and the extern support's declarations; a standalone one holds all of it; an
// embedded one is what the JIT compiles.
static void AppendCDefines(string &out, const vector<string> &cdefines) {
    // -D goes into the source rather than onto a backend's command line, so both backends compile the same text.
    for (auto &d : cdefines) {
        auto eq = d.find('=');
        Append(out, "#define ", eq == string::npos ? d : d.substr(0, eq), " ",
               eq == string::npos ? string("1") : d.substr(eq + 1), "\n");
    }
}

static const string &CachedJitCH() {
    static const string s = StripCCommentsAndBlankLines(RuntimeSections({ "jit_c.h" }));
    return s;
}

static const string &CachedSlimRuntimeH(bool need_threads, bool debug) {
    static const string tbl[4] = {
        SlimRuntimeForJit(RuntimeSections({ "runtime.h" }), false, false),
        SlimRuntimeForJit(RuntimeSections({ "runtime.h" }), false, true),
        SlimRuntimeForJit(RuntimeSections({ "runtime.h" }), true,  false),
        SlimRuntimeForJit(RuntimeSections({ "runtime.h" }), true,  true),
    };
    return tbl[(need_threads ? 2 : 0) + (debug ? 1 : 0)];
}

static const string &CachedStrippedRuntimeH() {
    static const string s = StripCCommentsAndBlankLines(RuntimeSections({ "runtime.h" }));
    return s;
}

string AssembleC(CodeGen &cg, const string &filename, const vector<string> &cdefines,
                 const vector<string> &inc_headers, bool separate, bool embedded = false) {
    string out = cat("/* Generated by the Goose compiler from ", filename,
                     ". Do not edit.\n"
                     "   Names from the program carry a _g suffix, which keeps them clear of\n"
                     "   the C keywords, of the runtime's gs_ names and of whatever this\n"
                     "   platform's headers declare; a namespaced name ns::x is ns_x_g followed\n"
                     "   by the namespace's length. An --include header names them that way.",
                     separate ? "\n   Link it with the runtime that `goose --emit-runtime` "
                                "writes. */\n\n#define GS_SEPARATE_RUNTIME 1\n"
                              + (embedded ? string() :
                                 "#define GS_RUNTIME_VERSION " + RuntimeVersion() + "\n")
                              : " */\n\n",
                     cg.predefs);
    AppendCDefines(out, cdefines);
    if (cg.splitbuild)
        Append(out, "#ifdef GS_SPLIT_OWNER\n#define GS_PROGRAM_SHARED\n"
                    "#else\n#define GS_PROGRAM_SHARED extern\n#endif\n");
    bool is_dbg = false;
    bool need_th = cg.usesthreads || cg.usespar || cg.library;
    bool can_slim_rt = true;
    auto parse_macro_bool = [&](string_view d, string_view name, bool &flag) {
        if (d == name) { flag = true; return; }
        if (d.size() > name.size() && d.compare(0, name.size(), name) == 0 && d[name.size()] == '=') {
            auto val = d.substr(name.size() + 1);
            if (val.empty()) { can_slim_rt = false; return; }
            char *endp = nullptr;
            string s(val);
            long v = strtol(s.c_str(), &endp, 0);
            if (!endp || *endp != 0) { can_slim_rt = false; return; }
            flag = (v != 0);
        }
    };
    for (auto &d : cdefines) {
        parse_macro_bool(d, "GS_DEBUG", is_dbg);
        parse_macro_bool(d, "GS_NEED_THREADS", need_th);
    }
    if (embedded)
        Append(out, "#define GS_EMBEDDED_JIT 1\n", CachedJitCH());
    string ctdefs;
    if (cg.ast.cttick) {
        if (cg.ast.ctsteps > 0)
            Append(ctdefs, "static uint64_t gs_ct_n;\n"
                   "#define GS_CT_TICK() do { if (++gs_ct_n > ", cg.ast.ctsteps, "ULL) gs_ct_check(); } while (0)\n");
        else
            ctdefs += "static uint64_t gs_ct_n;\n"
                      "#define GS_CT_TICK() do { if (!(++gs_ct_n & 0x3FFFFULL)) gs_ct_check(); } while (0)\n";
        if (cg.ast.ctstackdepth > 0)
            Append(ctdefs, "#define GS_CT_ENTER() do { if (++(gs_tls_state()->ct_depth) > ",
                   cg.ast.ctstackdepth, "LL) gs_ct_depth_fail(); } while (0)\n"
                   "#define GS_CT_LEAVE() (--(gs_tls_state()->ct_depth))\n");
    }
    auto incsec = CodeGen::IncludeSection(inc_headers);
    auto lanes = cg.spmdlowered && !embedded ? LanesFor(cg.result) : string();
    if (separate) {
        const string &rt_hdr = embedded
                                   ? (can_slim_rt ? CachedSlimRuntimeH(need_th, is_dbg)
                                                  : CachedStrippedRuntimeH())
                                   : RuntimeSections({ "runtime.h" });
        const string &ext_hdr = cg.slim_ext ? cg.emitted_runtime_ext
                                            : RuntimeSections({ "runtime_ext.h" });
        Append(out, rt_hdr, lanes, ctdefs, cg.head, ext_hdr, incsec, cg.result);
    } else
        Append(out, RuntimeSections({ "runtime.h" }), lanes,
               RuntimeSections({ "runtime_impl.h", "runtime_threads.h" }),
               ctdefs, cg.head, RuntimeSections({ "runtime_ext.h", "runtime_os.h" }), incsec, cg.result);
    if (embedded)
        Append(out, "\nvoid gs_jit_cleanup(void) { gs_aligned_free(gs_stks); gs_stks = NULL; "
                    "gs_nstks = 0; }\n");
    return out;
}

static string AssembleShardedPreamble(CodeGen &cg, const vector<string> &cdefines, bool fast_tcc) {
    string out = cat("#define GS_SEPARATE_RUNTIME 1\n#define GS_MULTI_TU 1\n"
                     "#ifdef GS_MAIN_TU\n#define GS_PROGRAM_SHARED\n"
                     "#else\n#define GS_PROGRAM_SHARED extern\n#endif\n"
                     "#define GS_RUNTIME_VERSION ", RuntimeVersion(), "\n", cg.predefs);
    AppendCDefines(out, cdefines);
    if (fast_tcc) Append(out, "#ifdef __TINYC__\n#define GS_EMBEDDED_JIT 1\n",
                         CachedJitCH(), "#endif\n");
    out += fast_tcc ? CachedStrippedRuntimeH() : RuntimeSections({ "runtime.h" });
    if (cg.spmdlowered && !fast_tcc) out += LanesFor(cg.code);
    return out;
}

// At the end of this file, past the system headers it needs.
int RunOnCompilerStack(const function<int()> &fn);

// What --multi-test prints on a line of its own on stdout and on stderr after
// each file, with the exit code a run on the file alone would have had and
// the file's name as given.
constexpr const char *MULTIMARK = "==== goose --multi-test: exit";

// The options run, build and check share, for their help.
constexpr const char *COMPILEOPTIONS =
R"(  --stats               Print what the compile did: the declarations parsed,
                        the specializations, the optimizations, the bounds
                        checks removed and the files written.
  --color when          Color errors and warnings: auto (on a terminal, unless
                        NO_COLOR is set), always or never.
  --diagnostics json    Print the errors and warnings as JSON on stdout, and
                        the --stats lines on stderr.
  --offline             Fetch nothing: a package that is not fetched is an
                        error at its import, which goose fetch resolves.
  -D NAME[=VALUE]       Define a C macro in the generated program (or -DNAME).
  --stdlib dir          The standard library's directory (or GOOSE_STDLIB);
                        found from where goose is by default.
  --update              Fetch packages at a tag or branch again (a commit is
                        never fetched again).
  --stack-reserve size  Address space reserved per data stack, from 64K, with a
                        K, M, G or T suffix (default 2G).
  --stacks              Report the data stacks the program and each worker can
                        take, and the cap that puts on hardware_threads().
  --no-bce              Keep every bounds check.
  --bce-lines           Report bounds checks and loop independence by line.
  --no-z3               Keep every requires, ensures and invariant check.
  --contracts-report    Report each contract check: proved, or kept and why.
  --contracts-test      Verify // contract:proved|kept annotations (at -O1).
  --contracts-mutate    Flip each operator of a contract's function; report mutants
                        no check kills.
  --verdict             Emit a machine-auditable verification verdict (contracts,
                        algebraic laws, BCE bounds, surviving_traps, escapes)
                        and exit 0 on PASS or 1 on FAIL.
  --deep[=full]         Deep verification preset for `goose check`: claims + hot
                        Z3 bounds + --contracts=prove + 4M rlimit (=full adds
                        --verdict=full --z3-quake=3 --contracts-mutate).
  --unslop              Run read-only zero-FP proven_lossless slop scan (U1-U11)
                        and print findings (exit 0 advisory; --fail-on-proven exits 1).
  --fail-on-proven      Exit 1 when --unslop / query unslop finds >= 1 proven finding.
  --format=F            Output format for --verdict/--unslop (text|json|sarif) or
                        --audit (text|json).
  --z3-bounds           Try Z3 on every bounds check BCE kept, not only in
                        functions with contracts (slower to compile).
  --simd level[+]       The instruction set a build's simd for loops and simd
                        fns are compiled for: sse2, avx2, avx512 or native
                        (this machine's). With a + after it, that set and the
                        ones above it, picked at run time (default sse2+).
  --claims              Report what is known of each function of the program:
                        the checks proven and those kept, and why, what may
                        abort, its effects, and which loops have independent
                        iterations.
  --claims-json         The same as JSON.
  --claims-since file   Compare with an earlier report of --claims-json: what
                        was proven then and is not now, and what a function
                        may do now that it could not.
  --simd-report         Report how each simd for was lowered to lanes, or why not.
  --specs               Print the specializations of each function.
  --audit               List the extern and trusted functions the program
                        reaches, by file (supports --format=json with native
                        C package sources and deterministic c_hash).
  --audit-policy file|strict-prod
                        Enforce allow/deny/transitive/pin policy rules over
                        extern/trusted functions (stdlib, package, *, or path
                        substrings) and remote package SHA/hash pins.
  --extern-check-ensures
                        Wrap reached extern fn calls with runtime ensures checks.
  --expects             Run top-level `expect <expr>;` and `@expect pure fn`
                        checks in a batched, content-cached JIT pass.
  --overlay REL=PATH    Virtually replace file REL (e.g. stdlib/foo.goose) with
                        PATH in memory for this compile/run (repeatable).
)";

constexpr const char *DEBUGOPTION =
R"(  --debug               Overflow, range and tag checks that name the source
                        line they fail on.
  -g, --debug-info      --debug, and the C built for a debugger: #line
                        directives, a debug map, -O0 unless an -O is given,
                        and under goose run the Goose frames of a failure.
)";

// The help on a command or topic, `goose help` or `goose --help`'s for ""
// or "help", and "" for none. Each starts with its usage lines and a blank
// line, which a command line without a file prints.
string HelpText(const string &topic) {
    if (topic.empty() || topic == "help") return
R"(usage: goose <command> file.goose [options]
       goose file.goose [options] [-- program args...]

Commands:
  run        Compile a program and run it in this process, which goose
             file.goose does too.
  init       Scaffold a new Goose project (`main.goose`, `test/main_test.goose`, `build.goose`).
  build      Build an executable or shared library with a C compiler.
  bench      Build (`--release --cpu=native`, CAS-cached) and run benchmarks.
  do         Run a project task defined in `build.goose` (`goose do <task>`).
  asm        Inspect optimized machine code for a Goose function (objdump + optional llvm-mca).
  check      Parse and typecheck a program, and run nothing.
  doc        List a file's signatures or look up a declaration by name.
  test       Run test files (or `test/*.goose` / `build.goose test` with no args) with `@expect` enabled.
  dev        Watch .goose files and hot-reload via TinyCC.
  sim        Run a deterministic simulation (`stdlib/sim.goose`) and optional
             TLA+ trace verification.
  tla        Run TLA+ verification, PR audit, trace/config shrinking, mutation,
             query, studio/DAP/LSP, and trace-validation workflows (`packages/gfork_tla/`).
  sdlc       Run verified agentic SDLC fast-fail gate (`goose sdlc verify --diff-base=...`).
  store      Manage universal BLAKE3 content-addressed CAS (`.gfork/store.v1`).
  bindgen    Generate typed polyglot FFI bindings across 12 languages from `--shared` exports.
  query      Run read-only compiler queries (`validity`, `effects`, `unslop`, `tables`, `cache`).
  fix        Apply proven lossless fixes (default) or run a Stage 1 `--codemod` script.
  explain    Print offline explanation and before/after examples for diagnostic codes (`G0001`..`G0027`).
  fetch      Fetch the packages a program declares.
  format     Rewrite Goose files in the standard layout.
  toolchain  Report the C compiler, cmake and git found, and GOOSE_HOME.
  version    Print the compiler's version (or --version).
  lsp        Serve an editor over the Language Server Protocol.
  completion Print a shell's completion script for goose.
  help       Print this (or --help, -h); with a command, that command's help.

Common options:
  -O0, -O1, -O2   Inlining level (default -O2; -O0 with -g).
  --debug         Overflow, range and tag checks that name the source line
                  they fail on.
  -g, --debug-info
                  --debug, and the program built for a debugger.
  --stats         Print what the compile did (declarations, bounds checks
                  removed, files written).
  --color when    Color errors and warnings: auto (on a terminal, unless
                  NO_COLOR is set), always or never.
  -- args...      What follows is the program's arguments.

Environment:
  GOOSE_HOME      Fetched packages, build intermediates and settings
                  (default ~/.goose).
  GOOSE_CC        The C compiler, where --cc is not given.
  GOOSE_STDLIB    The standard library, where --stdlib is not given.
  GOOSE_PROGRESS  plain or live: how progress shows on stderr.

goose <command> --help, or goose help <command>, lists a command's options.
goose help c covers writing the C yourself (goose -o out.c), and goose help
internals the options for looking into the compiler and testing it. goose
help --man prints all of the help as a man page.
)";
    if (topic == "bench") return
R"(usage: goose bench <file.goose> [options] [-- bench args...]

Builds a benchmark file with `--release --cpu=native` into the unified BLAKE3
CAS (instant reuse on repeat runs) and executes it, forwarding harness flags.

Options:
  --filter NAME           Run only benchmarks whose name matches NAME.
  --alloc                 Build with `-DGS_ALLOC_PROF=1` and report alloc/op.
  --deterministic         Run deterministic fixed-iteration mode.
  --callgrind             Profile under `valgrind --tool=callgrind`.
  --mca                   Delegate to `goose asm --mca --opt-remarks` (needs --filter).
  --cpu ARCH              Target CPU architecture (default `native`).
  --save-baseline FILE    Save benchmark medians/stats as JSON baseline.
  --baseline FILE         Compare against baseline JSON and check `--max-regress`.
  --max-regress PCT       Fail if regression exceeds PCT percent.
  --stdlib DIR            Override standard library directory.
)";
    if (topic == "do") return
R"(usage: goose do [task] [-- task args...]

Runs a task defined in `build.goose` in the current directory (defaults to the
`default` task when no task name is given).
)";
    if (topic == "dev") return
R"(usage: goose dev [options] [file.goose] [-- program args...]

Watches .goose files and hot-reloads via TinyCC (or builds a Tier-2 hot-swap shared library).

Options:
  --once                    Run once and exit (no watch loop).
  --hot                     Build Tier-2 hot-swap shared library instead of running.
  --stdlib DIR              Override standard library directory (or --stdlib=DIR).
  --handoff-port N          Hold listening socket across POSIX reloads (or --handoff-port=N).
  --interval-ms N           Watch poll interval in ms (default 200; or --interval-ms=N).
  --bench-edit FILE         Run resident incremental rebuild benchmark on FILE.
)";
    if (topic == "sdlc") return
R"(usage: goose sdlc verify [--diff-base=<ref>] [--req=<id>] [--format=text|json]

Runs Gfork's verified agentic SDLC fast-fail pyramid (Tier 0 <250 ms -> Tier 1 <2 s -> Tier 2 <15 s):
conformance & wiring scan, anti-Goodhart claim checks, and pre-planted mutant verification.
)";
    if (topic == "tla") return
R"(usage: goose tla <verb> [options] [Spec[.tla]|dir] [Spec.cfg]

Runs Gfork's unified TLA+ engine (`packages/gfork_tla/`). Bare stems like `Raft`
auto-resolve `Raft.tla` + sibling `Raft.cfg` (checking `./`, `specs/`, `tla/`,
`docs/design/`, failing closed if ambiguous).

Verbs:
  init      Initialize `.gfork/store.v1`, CI workflow, & `.agents/skills/tla-review/SKILL.md`
  review    98/2 deterministic TLA+ PR/MR review (--base, --format=agent|review-md|md|json,
            --finalize findings.json [--verify-patch fix.diff])
  audit     Fast Tier (<1s) static + single-BFS audit (--deep, --faults, --unfair,
            --trace, --base [ref|json], --fail-on error|warn|regression,
            --format=text|md|json|sarif)
  shrink    Minimal counterexample trace shrinker (--cfg for config shrink,
            --core for Init==empty conflicting conjunct core)
  check     Model check a spec or directory (--adaptive, --exact, --workers auto,
            --override K=V, --unfair, --max-states M)
  prove     Unbounded Z3 safety proof (tla2goose --prove + goose --tla-prove)
  mutate    Parallel native subprocess AST mutation testing (audit --deep)
  eval      Evaluate TLA+ expression (--expr E --state JSON | --stdin-jsonl)
  step      List enabled Next transitions from a JSON state (--state JSON)
  blame     Pinpoint failing conjuncts of an invariant (--inv Name --state JSON)
  reach     Find shortest trace reaching a predicate (--to Expr)
  sweep     Parameter matrix sweep (--matrix K=v1,v2)
  trace     Validate service JSONL trace or history (--check-history elle|linearize)
  diff-tlc  Exact distinct-state parity vs Java TLC (TLA2TOOLS_JAR / --jar)
  graph     Export state graph (--format=dot|mermaid)
  lift      Lift eligible safety spec to native Goose @spec::model (-o out.goose)
  imdp      Interval-MDP certified probability bounds over TLA+ `@prob_range` specs
  infer-types  Infer HM+Row/Snowcat `@type:` & `TypeOK` domains (--emit-typeok, --emit-apalache-types)
  repl      Interactive persistent TLA+ state explorer (<1 ms/step)
  dap       Debug Adapter Protocol server over stdio (O(1) `stepBack`)
  studio    Zero-dep local HTML/SSE interactive trace & swimlane explorer
  lsp       TLA+ Language Server Protocol server (--stdio)
  gen-tests Generate 7-language model-based tests from BFS action cover
  gpu-arena Resident GPU VRAM epoch-reset arena daemon (--bucket-bits, --frontier-cap)

Common options:
  --deep                Enable parallel native subprocess AST mutation testing (audit).
  --base [ref|json]     Compare against git merge-base/ref or baseline JSON (audit).
  --faults K=v1,v2      Verify seeded fault overrides fail model checking (audit).
  --unfair              Verify liveness fails when fairness is removed (audit/check).
  --format=FMT          Output format: text, md, json, sarif, dot, or mermaid.
  --fail-on MODE        Audit exit gate: error, warn, or regression.
  --timeout SEC         Per-invocation timeout in seconds.
)";
    if (topic == "init") return
R"(usage: goose init [dir] [--name NAME] [--force]
                  [--agentic | --agentic-only] [--ide antigravity|claude]
                  [--skills] [--global-skills]

Scaffolds a minimal Goose project (`main.goose`, `lib.goose`,
`test/main_test.goose`, `build.goose`) in `dir` (default `.`) without
overwriting existing files unless `--force` is given.
Add `--agentic` (or `--agentic-only`) to initialize `AGENTS.md`, `.mcp.json`,
`.gfork/{.gitignore,.gitattributes,store.v1,sdlc.jsonl}`, and IDE hooks/skills.
)";
    if (topic == "store") return
R"(usage: goose store <init|put|get|ls|gc|status|verify> [options]

Manages the project's universal BLAKE3-256 content-addressed store (`.gfork/store.v1`).
Run `goose store --help` or `goose store <verb> --help` for verb-specific flags.
)";
    if (topic == "bindgen") return
R"(usage: goose bindgen <file.goose> --lang <c|cpp|rust|zig|csharp|python|ts|go|java|swift|kotlin|dart|all> [-o dir]

Generates memory-safe, `distinct`-checked polyglot FFI bindings from `export fn`
signatures using Stage 1 reflection tables (`tools/bindgen.goose`).
)";
    if (topic == "explain") return
R"(usage: goose explain [CODE|--list] [--format=text|json] [--json]

Prints offline documentation, cause, and before/after fix examples for a Goose
diagnostic code (e.g. G0001..G0027 or short form G1..G27), or lists all codes.

Options:
  --list, -l           List every diagnostic code and its fix class (`proven`/`compiles`).
  --json               Shorthand for `--format=json`.
  --format=text|json   Output format (default text, or GOOSE_FORMAT env).
)";
    if (topic == "test") return cat(
R"(usage: goose test [file.goose...] [options]

Runs Goose test program(s) with top-level `expect` / `@expect` checks enabled.
With no file argument, runs every `test/*.goose` file in sorted order (or
delegates to `goose do test` when `build.goose` is present).
)", DEBUGOPTION, COMPILEOPTIONS);
    if (topic == "fix") return cat(
R"(usage: goose fix [--check] file.goose
       goose fix --codemod script.goose [--check] [options] file.goose

Applies strictly semantics-preserving (`proven`) diagnostic and Tier-1 unslop
fixes atomically (with `goose format` and post-edit verification rollback), or
executes a Goose codemod script over Stage 1 reflection tables.

Options:
  --codemod file.goose  The codemod script to execute against file.goose.
  --check               Dry-run: report files that would change and exit 1 if
                        edits are pending, without modifying files on disk.
)", COMPILEOPTIONS);
    if (topic == "sim") return cat(
R"(usage: goose sim file.goose [options] [-- program args...]

Runs a deterministic simulation using `stdlib/sim.goose`: executes top-level
`expect` checks, sets GOOSE_SIM_SEED / GOOSE_SIM_STEPS / GOOSE_SIM_TRACE,
runs the program, and optionally verifies the recorded JSONL trace against a
TLA+ specification.

Options:
  --seed N                  Seed for the deterministic PRNG (default 1).
  --steps N                 Maximum simulation steps (default 1000).
  --trace file.jsonl        Write JSONL state trace snapshots to file.
  --verify-tla Spec.tla     Verify the recorded JSONL trace against Spec.tla via
                            tools/tla/tlc.goose.
  --check-coverage          Enforce V4 check/sometimes coverage and report
                            fault fire counts (default ON).
  --no-coverage             Disable default-ON V4 check/sometimes coverage.
  --verify-determinism      Run twice with the same seed and verify identical
                            exit code, output, and `sim::record_hash` state hash.
  --explore-schedules N     Explore up to N deterministic schedule-tree branches
                            over `sim::choose`, shrinking any failing schedule.
  --explore-depth D         Maximum schedule-tree branching depth (default 8).
  --replay-schedule CSV     Replay a specific choice vector (e.g. '0,0,1').
)", DEBUGOPTION, COMPILEOPTIONS);
    if (topic == "query") return cat(
R"(usage: goose query validity <file.goose> <Fn|*> <sources> <invalidators> [options]
       goose query effects <file.goose> [Fn|*] [--require CSV] [options]
       goose query goals <file.goose> [options]
       goose query unslop <file.goose> [file2.goose ...] [--fn=<pat>] [--level=proven|advisory|structural|deep] [options]
       goose query tables <file.goose> [--tables CSV] [options]
       goose query cache [file.goose] [options]

Runs read-only compiler queries over typechecked AST/effect/CAS tables.

Subcommands:
  validity <file> <Fn|*> <sources> <invalidators>
      Intra-procedural dataflow check flagging handles from <sources> used after <invalidators>.
  effects <file> [Fn|*] [--require pure,noalloc,noblock,nopanic,nosuspend,...]
      Reports transitive Axiom A3 effects and blame chains per matching function.
  goals <file>
      Lists contract verification goals, proof status, and Z3/BCE discharge summary.
  unslop <file> [file2 ...] [--fn=<pat>] [--level=proven|advisory|structural|deep] [--budget=15] [--diff-base=<ref>] [--fail-on-proven]
      Pre-optimizer zero-FP slop scan (`U1-U11`, `U2-Discard`, optional `advisory`) in ~50-300 ms.
  tables <file> [--tables CSV]
      Emits compact Stage-1 reflection tables (`GFTBLv1` / JSON) for tooling & agent cones.
  cache [file]
      Inspects unified BLAKE3-256 CAS totals and per-file/per-function badge hit status.

Options:
  --require CSV             Comma-separated effect requirements for `query effects`.
  --level LVL               Unslop level: proven (default), advisory, structural, or deep.
  --format=text|json|sarif  Output format (default text, or GOOSE_FORMAT env).
)", COMPILEOPTIONS);
    if (topic == "run") return cat(
R"(usage: goose run file.goose [options] [-- program args...]
       goose file.goose [options] [-- program args...]

Compiles the program and runs it in this process with TinyCC, and exits with
its exit code. What follows -- is the program's arguments. Scripts starting
with `#!` (or passed `--cache`) cache a native binary under GOOSE_HOME/scripts
for fast repeat startup; pass `--no-cache` to bypass it.

Options:
  -O0, -O1, -O2         Inlining level (default -O2; -O0 with -g).
  --cache               Cache a native executable in GOOSE_HOME/scripts for fast
                        repeat startup (automatic for `#!` shebang scripts).
  --no-cache            Always run in-process via TinyCC, bypassing the script cache.
)", DEBUGOPTION, COMPILEOPTIONS,
R"(  --cc name|path        The C compiler for packages' native parts: msvc,
                        clang-cl, clang, gcc, ftlc, cc or a path (or GOOSE_CC).
  -v                    Print each command that builds a native part, and
                        what it prints.
)");
    if (topic == "build") return cat(
R"(usage: goose build file.goose [options]

Builds an executable beside the source with a C compiler on this machine,
or a shared library with --shared (goose toolchain says which), linking the
runtime and the native parts of the packages the program uses. Intermediates
go under GOOSE_HOME.

Options:
  -o exe                Where the executable goes.
  -O0, -O1, -O2         Inlining level (default -O2; -O0 with -g). The C
                        compiler optimizes at every level, unless --debug.
  --debug               Overflow, range and tag checks that name the source
                        line they fail on, and C debug information.
  -g, --debug-info      --debug, and the C built for stepping the Goose source
                        in a debugger: #line directives, no inlining unless an
                        -O is given, and a debug map beside the C.
)", COMPILEOPTIONS,
R"(  --cc name|path        The C compiler: msvc, clang-cl, clang, gcc, ftlc, cc or
                        a path (or GOOSE_CC; by default the first one found).
  --fast                Compile per-file shards in-process with the embedded
                        TinyCC backend (implies -O0 unless -O is given) and
                        link with the system toolchain for rapid iteration.
  --release             Build with C -O3 (MSVC /O2 /Ob3) release codegen (forbids reachable todo/dbg).
  --allow-todo          Allow reachable todo()/dbg() calls in --release builds.
  --allow-debug-trace   Allow reachable dbg() (EF_DEBUG) calls in --release builds.
  --profile <name>      Build profile: fast, default, checked (-O3 + GS_DEBUG +
                        runtime contracts ON for chaos/VOPR), or release.
  --cpu=<arch|native>   Target microarchitecture (-march=<arch> / -mcpu=<arch>).
  --lto[=thin|full]     Enable cross-TU LTO across shards, runtime and C packages.
  --pgo-gen[=dir]       Build an instrumented binary writing PGO profiles to dir.
  --pgo-use=<path>      Optimize using a collected PGO profile path/directory.
  --opt-remarks         Print C compiler loop-vectorization optimization remarks.
  --no-shards           Emit and compile a single C translation unit instead of
                        parallel content-cached per-file shards.
  --standalone          Compile the runtime into the program rather than link
                        the runtime object built once per C compiler.
  --split N             Compile generated C as up to N parallel units before
                        linking (1 to 32; no --standalone, --shared or C headers).
  --shared              Build a self-contained shared library (.dll, .dylib or
                        .so). Its export fns and goose_init/goose_thread_attach/
                        goose_thread_detach/goose_exit are the host entry points;
                        implies --standalone.
  --static-lib          Build a self-contained static archive (.a or .lib) for
                        embedding in C/Zig/Roc hosts; implies --standalone.
  --header out.h        With --shared or --static-lib: write the host's C header
                        declaring export fns and lifecycle entry points.
  -v                    Print each command the build runs and what it prints.
  --dry-run             Print the build commands without fetching packages,
                        writing build outputs or running the commands.
)");
    if (topic == "check") return cat(
R"(usage: goose check file.goose [options]

Parses and typechecks the program and what it imports, and writes and runs
nothing.

Options:
)", COMPILEOPTIONS);
    if (topic == "doc") return
R"(usage: goose doc file.goose|module [qualified-name] [options]
       goose doc --build <file.goose> --out <dir>
       goose doc --serve <file.goose> --port <N> [--once]

Lists the declarations in the file or module, in source order. A module
name is resolved as an import. With a name, prints each match in that
module and its imports, with its source location, documentation and members.
Use a qualified name, or a short name with a module. Parses only: needs no
main, fetches nothing and runs nothing.
With `--build`, `--serve`, or `--selftest`, delegates to `tools/doc_serve.goose`
to generate or serve zero-JS OKLCH living HTML docs & `@spec::scenario` cards.

Options:
  --stdlib dir          The standard library's directory (or GOOSE_STDLIB).
  --offline             Already the default for doc.
  --color when          Color diagnostics: auto, always or never.
  --build FILE --out D  Build static living HTML docs into directory D.
  --serve FILE          Serve living HTML docs locally (--port N, --once).
)";
    if (topic == "fetch") return
R"(usage: goose fetch [--update] file.goose

Fetches the packages the program declares from git into GOOSE_HOME, and
compiles nothing. A run or a build fetches what is missing as well.

Options:
  --update              Fetch packages at a tag or branch again (a commit is
                        never fetched again).
)";
    if (topic == "format") return
R"(usage: goose format [--check] file.goose|dir...
       goose format [-]

Rewrites each file in the standard layout, in place: indentation, the
spaces between tokens, blank lines and trailing commas, with the types
and =s of a run of declarations lined up in columns. Line breaks stay
where they are. A directory stands for the .goose files under it, less
those in directories whose names start with a dot, in build trees and in comptime-generated. With
no files, or -, it formats standard input to standard output. A file that
does not parse is left as it is, with its errors.

Options:
  --check               Write nothing: list the files that are not formatted.

Exit status:
  0                     Every file is formatted (or now is).
  1                     --check found a file that is not.
  2                     A file does not parse or cannot be read or written,
                        or an option is wrong.
)";
    if (topic == "asm") return
R"(usage: goose asm [options] <file.goose> <Fn>

Builds <file.goose> with --release --no-shards, disassembles symbols matching
<Fn> in Intel syntax (via llvm-objdump or objdump), and prints an automated
mechanical-sympathy summary (instruction count, SIMD ops, cmov ops, stack
spills, and bounds/contract trap calls).

Options:
  --cpu=arch            Target microarchitecture (e.g. native, x86-64-v3).
  --mca                 Pipe extracted instructions into llvm-mca for port
                        pressure and throughput analysis (if installed).
  --opt-remarks         Print C compiler loop-vectorization optimization remarks.
  --cc name|path        C compiler to use (or GOOSE_CC).
  --stdlib dir          The standard library's directory (or GOOSE_STDLIB).
  -v                    Show underlying build and disassembler commands.
)";
    if (topic == "dev") return
R"(usage: goose dev [options] <file.goose> [-- args...]

Watches <file.goose> and sibling .goose files and hot-reloads via TinyCC.

Options:
  --once                Run once and exit (for CI / smoke tests).
  --interval-ms N       Poll interval in milliseconds (default 200).
)";
    if (topic == "lsp") return
R"(usage: goose lsp [--stdio] [--stdlib dir]
       goose lsp --probe

Serves an editor over the Language Server Protocol, on stdin and stdout:
diagnostics as files change, hover, go to definition, references and
rename, document and workspace symbols, semantic highlighting, signature
help, completion, inlay hints, folding and selection ranges, code
lenses, and formatting as goose format does. It analyzes the programs whose entry files the editor configures
(the initializationOptions' entryFiles, with the standard library's
directory as stdlib) and every open file none of them imports; the
initializationOptions' commands are the client's own commands a code lens
may name (goose.run, goose.showInstantiations). It fetches nothing: a
package not fetched is an error at its import, which goose fetch resolves.

Options:
  --probe               Print the protocol version and exit.
  --stdio               Serve on stdin and stdout, as it does anyway.
  --stdlib dir          The standard library's directory (or GOOSE_STDLIB).
)";
    if (topic == "toolchain") return
R"(usage: goose toolchain [--cc name|path] [--json] [--refresh]

Reports the C compiler a build would use, cmake, git, GOOSE_HOME and the
modules compiled into goose. Exits with 1 when there is no C compiler.

Options:
  --cc name|path        Look for this C compiler: msvc, clang-cl, clang, gcc,
                        ftlc, cc or a path (or GOOSE_CC).
  --json                Report as JSON.
  --refresh             Set up Visual Studio's environment again rather than
                        take the one kept from last time.
)";
    if (topic == "version") return
R"(usage: goose version
       goose --version

Prints the compiler's version and the runtime's: a hash of the runtime's
text, which the runtime that goose --emit-runtime writes has to match.
)";
    if (topic == "completion") return
R"(usage: goose completion bash|zsh|fish|powershell

Prints the script that completes goose's commands, options and .goose
files in that shell. To have it in every shell:

  bash        goose completion bash > ~/.local/share/bash-completion/completions/goose
  zsh         goose completion zsh > "${fpath[1]}/_goose"
  fish        goose completion fish > ~/.config/fish/completions/goose.fish
  powershell  goose completion powershell >> $PROFILE

or, for the shell at hand, source <(goose completion bash) (or zsh).
)";
    if (topic == "c") return cat(
R"(usage: goose -o out.c file.goose [options]
       goose --emit-runtime runtime.c
       goose --<package>-link msvc|cc

Writes the program's C, for a build of your own or a C host. It links with
the runtime that --emit-runtime writes, compiled once with the C compiler
and flags the programs use. goose build --dry-run prints the commands for
the program at hand.

Options:
  -o out.c              Write the program's C rather than run it.
  --standalone          Write C that holds the whole runtime and builds alone.
  --header out.h        Also write a header for a C host, which supplies main,
                        starts the program through goose_init and may end it
                        through goose_exit.
  --include header.h    Have the C include this header (may be repeated).
  --depfile out.d       Write the C file's dependencies for Make or Ninja.
  --jit                 Also run the program in this process.
  --emit-runtime out.c  Write the runtime's C.
  --<package>-link msvc|cc
                        Print the response file that links the native part of
                        a package compiled into goose (--gfx-link cc).
  -O0, -O1, -O2         Inlining level (default -O2; -O0 with -g).
)", DEBUGOPTION, COMPILEOPTIONS);
    if (topic == "internals") return cat(
R"(usage: goose [options] file.goose

Options for looking into what the compiler does, and for its test suite.

Options:
  --tokens              Print the file's tokens.
  --parse               Stop after parsing.
  --check               Stop after typechecking, as goose check does.
  --dump                Print the parsed program back as source.
  --dump-docs           Print the documentation comments of the program's
                        declarations, fields and variants.
  --dump-file out       Write that dump to a file, and go on.
  --dump-comptime dir   Write the text each `#insert #run` splices in to files of dir
                        instead of comptime-generated/ beside the including file.
  --comptime-limit S    End a `#run`/`#check` program that has used S seconds of CPU
                        time (default 0 = unlimited; LSP uses a 2s cache-only bound).
  --comptime-steps N    Deterministic step budget for `#run` / `#const_check`
                        (counts loop iterations and function entries; 0 for none).
  --comptime-mem MB     RSS memory cap in MiB for `#run`/`#check` (default 80% RAM; 0 = none).
  --comptime-stack-depth N  Call-depth infinite-recursion guard for `#run`/`#check` (default 4096; 0 = none).
  --comptime-trace      Print start, live progress, done lines, and sorted
                        duration + peak RSS summary footer to stderr.
  --comptime-opt        Compile `#check #run` programs to cached native `--release` binaries.
  --opt-limit N         Cap optimizer & BCE rewrites to N (bisect miscompiles; -1 = unlimited).
  --comptime-strict     Make it an error for a `#run` to read a file that no
                        `#import_file` above it declares (a warning without).
  --contracts-prop      Run the file's contracts as property tests: generate arguments,
                        keep those `requires` accepts, check `ensures` and `invariant`
                        (-O0, no Z3). Follows `goose test`: --seed N, --repeat N,
                        --replay SEED, --filter ID, --prop-cases N per attempt.
  --comptime-pure       Let a `#run` call only `pure fn`s and the compiler's hooks
                        (comptime.emit, decls, fail): no file, no clock.
  --roundtrip           Check that the dump parses and dumps back to itself.
  --multi-test file...  Compile each file as a run of its own would, ending what
                        each printed with a line on stdout and on stderr:
                        `)", MULTIMARK, R"( <code> <file>`.
                        A % in -o stands for each file's name.
  --bce-test            Verify the `// bce:elide` and `// bce:keep` annotations.
  --unsafe-no-rf-check  Leave out the checks after calls that a `return ...
                        from` can pass through: unsound, for pricing them only.
  --reverse-independent
                        Reverse independent count, range and fixed-size element
                        loops to compare successful runs. The first failing
                        iteration can change when a program aborts.
  --no-copy-elision     Copy every argument and result of a fixed struct over
                        256 bytes, which the C otherwise often shares: a
                        reference the same program must print the same with.
  --gen-runtime-header  Regenerate src/runtime_inline.h from src/runtime/.

goose format --verify file.goose|dir... formats each file in memory and
writes nothing: it checks the result as a format does, and that formatting
it again changes nothing, and skips a file that does not parse.
)");
    return "";
}

// The diagnostics as `--diagnostics json` prints them: an array with one
// object per error or warning, holding its severity, its message, where it
// is (the file as the compiler names it, its 1-based line and byte column,
// and one past its last byte as endLine and endCol, each left out where
// unknown), the related lines after the message the same way, and the text
// the terminal would have shown.
string DiagnosticsJson(const vector<Diagnostic> &diags, const Ast *ast) {
    string s = "[";
    auto where = [&](const DiagLoc &w, bool map_line = true) {
        if (!ast || w.fileidx < 0 || w.fileidx >= (int)ast->sources.size()) return;
        auto [file, line] = map_line ? ast->PlaceOf(w.fileidx, w.line)
                                     : pair<string_view, int>{ ast->sources[w.fileidx].first, w.line };
        s += ", \"file\": ";
        JsonQuote(s, file);
        Append(s, ", \"line\": ", line);
        if (w.col > 0) Append(s, ", \"col\": ", w.col);
        if (w.endline > 0) {
            auto [efile, eline] = map_line ? ast->PlaceOf(w.fileidx, w.endline)
                                           : pair<string_view, int>{ ast->sources[w.fileidx].first, w.endline };
            if (efile == file && eline >= line)
                Append(s, ", \"endLine\": ", eline, ", \"endCol\": ", w.endcol);
        }
        if (ast->runsites.count(w.fileidx) > 0) s += ", \"generated\": true";
    };
    for (size_t i = 0; i < diags.size(); i++) {
        auto &d = diags[i];
        Append(s, i ? ",\n  {" : "\n  {", "\"severity\": \"", d.warning ? "warning" : "error",
               "\", \"message\": ");
        JsonQuote(s, d.message);
        if (!d.code.empty()) {
            s += ", \"code\": ";
            JsonQuote(s, d.code);
        }
        where(d.where);
        if (!d.fixes.empty()) {
            s += ", \"fixes\": [";
            for (size_t j = 0; j < d.fixes.size(); j++) {
                auto &fx = d.fixes[j];
                Append(s, j ? ", {" : "{", "\"class\": ");
                JsonQuote(s, fx.kind);
                s += ", \"description\": ";
                JsonQuote(s, fx.description);
                s += ", \"replacement\": ";
                JsonQuote(s, fx.replacement);
                where(fx.where, false);
                s += "}";
            }
            s += "]";
        }
        if (!d.related.empty()) {
            s += ", \"related\": [";
            for (size_t j = 0; j < d.related.size(); j++) {
                Append(s, j ? ", {" : "{", "\"message\": ");
                JsonQuote(s, d.related[j].message);
                where(d.related[j].where);
                s += "}";
            }
            s += "]";
        }
        s += ", \"text\": ";
        JsonQuote(s, d.text);
        s += "}";
    }
    s += diags.empty() ? "]\n" : "\n]\n";
    return s;
}

// A size with an optional K, M, G or T suffix (--stack-reserve).
bool ParseSize(string s, uint64_t &out) {
    if (!s.empty() && toupper((unsigned char)s.back()) == 'B') s.pop_back();
    if (s.empty()) return false;
    uint64_t mult = 1;
    switch (toupper((unsigned char)s.back())) {
        case 'K': mult = 1ull << 10; s.pop_back(); break;
        case 'M': mult = 1ull << 20; s.pop_back(); break;
        case 'G': mult = 1ull << 30; s.pop_back(); break;
        case 'T': mult = 1ull << 40; s.pop_back(); break;
    }
    if (s.empty() || s.size() > 18 || s.find_first_not_of("0123456789") != string::npos)
        return false;
    auto n = strtoull(s.c_str(), nullptr, 10);
    if (n > UINT64_MAX / mult) return false;
    out = n * mult;
    return true;
}

// The value of a runtime configuration macro as runtime.h spells its
// defaults and a -D may: an integer with C suffixes, or `(N << M)`.
bool ParseConfigValue(string s, uint64_t &out) {
    auto strip = [](string &t) {
        while (!t.empty() && isspace((unsigned char)t.back())) t.pop_back();
        size_t i = 0;
        while (i < t.size() && isspace((unsigned char)t[i])) i++;
        t.erase(0, i);
    };
    strip(s);
    while (s.size() >= 2 && s.front() == '(' && s.back() == ')') {
        s = s.substr(1, s.size() - 2);
        strip(s);
    }
    auto num = [&](string t, uint64_t &v) {
        strip(t);
        while (!t.empty() && (tolower((unsigned char)t.back()) == 'u' ||
                              tolower((unsigned char)t.back()) == 'l'))
            t.pop_back();
        if (t.empty() || t.size() > 19 || t.find_first_not_of("0123456789") != string::npos)
            return false;
        v = strtoull(t.c_str(), nullptr, 10);
        return true;
    };
    if (auto sh = s.find("<<"); sh != string::npos) {
        uint64_t a, b;
        if (!num(s.substr(0, sh), a) || !num(s.substr(sh + 2), b) || b > 63) return false;
        out = a << b;
        return true;
    }
    return num(s, out);
}

// The data stack configuration the generated program compiles with, for
// the --stacks report: the runtime's defaults (runtime.h), then the -D
// given, --stack-reserve's among them. A -D the compiler cannot read keeps
// the default in the report; the C compiler sees it either way.
CodeGen::StackConfig StackConfigOf(const vector<string> &cdefines) {
    auto runtime = RuntimeFileText("runtime.h");
    auto value = [&](const char *name, uint64_t &out) {
        auto key = cat("#define ", name, " ");
        if (auto at = runtime.find(key); at != string_view::npos) {
            auto line = runtime.substr(at + key.size());
            line = line.substr(0, line.find('\n'));
            if (auto c = line.find("/*"); c != string_view::npos) line = line.substr(0, c);
            ParseConfigValue(string(line), out);
        }
        for (auto &d : cdefines) {
            auto eq = d.find('=');
            if (d.substr(0, eq) == name)
                ParseConfigValue(eq == string::npos ? string("1") : d.substr(eq + 1), out);
        }
    };
    CodeGen::StackConfig cfg { 0, 0, 0, 0 };
    uint64_t maxstacks = 0;
    value("GS_STACK_RESERVE", cfg.reserve);
    value("GS_STACK_GAP", cfg.gap);
    value("GS_STACK_BUDGET", cfg.budget);
    value("GS_MAX_STACKS", maxstacks);
    cfg.maxstacks = (int64_t)maxstacks;
    return cfg;
}

#ifdef GOOSE_UNITY
#include "comptime.h"
#include "unslop.h"
#include "unslop_structural.h"
#include "query.h"
#endif

// The commands, in the order the help lists them.
static const char *const VERBS[] = { "run", "init", "build", "asm", "bench", "check", "doc", "test", "do", "dev", "sim", "tla", "sdlc", "store", "bindgen", "query", "fix", "explain", "fetch", "format", "toolchain",
                                     "version", "lsp", "completion", "help" };

// Stage 36B: Smart Zero-Ceremony CLI Defaults helpers (fail-closed on ambiguity).
static string ResolveGooseStem(const string &arg) {
    if (arg.empty() || arg[0] == '-' || FileExists(arg)) return arg;
    if (arg.size() < 6 || arg.compare(arg.size() - 6, 6, ".goose") != 0) {
        string cand = arg + ".goose";
        if (FileExists(cand)) return cand;
    }
    return arg;
}

static bool ResolveDefaultEntry(const char *verb_name, string &out) {
    vector<string> cands;
    for (const char *p : { "main.goose", "src/main.goose" })
        if (FileExists(p)) cands.push_back(p);
    if (cands.size() == 1) { out = cands[0]; return true; }
    if (cands.size() > 1) {
        fprintf(stderr, "goose %s: ambiguous workspace entry (found %s and %s); specify a file explicitly\n",
                verb_name, cands[0].c_str(), cands[1].c_str());
        return false;
    }
    return false;
}

static bool PrebuiltToolIsFresh(const string &bin, const vector<string> &src_dirs,
                                const string &compiler_exe = "") {
    if (!FileExists(bin)) return false;
    std::error_code ec;
    auto bin_mt = filesystem::last_write_time(filesystem::path(bin), ec);
    if (ec) return false;
    if (!compiler_exe.empty() && FileExists(compiler_exe)) {
        std::error_code e0;
        auto exe_mt = filesystem::last_write_time(filesystem::path(compiler_exe), e0);
        if (!e0 && exe_mt > bin_mt) return false;
    }
    for (auto &dir : src_dirs) {
        if (dir.empty()) continue;
        std::error_code de;
        if (filesystem::is_regular_file(filesystem::path(dir), de) && !de) {
            auto smt = filesystem::last_write_time(filesystem::path(dir), de);
            if (!de && smt > bin_mt) return false;
            continue;
        }
        de.clear();
        for (auto &ent : filesystem::recursive_directory_iterator(
                 filesystem::path(dir), filesystem::directory_options::skip_permission_denied, de)) {
            if (de) break;
            std::error_code e2;
            if (!ent.is_regular_file(e2) || e2) continue;
            auto ext = ent.path().extension();
            if (ext != ".goose" && ext != ".md") continue;
            auto smt = ent.last_write_time(e2);
            if (!e2 && smt > bin_mt) return false;
        }
    }
    return true;
}

static bool DirExists(const string &p) {
    std::error_code ec;
    return filesystem::is_directory(filesystem::path(p), ec) && !ec;
}

static vector<string> TlaToolSrcDirs(const string &exedir, const string &extra_dir) {
    vector<string> dirs;
    if (!extra_dir.empty() && DirExists(extra_dir)) dirs.push_back(extra_dir);
    for (auto &rel : { "tools/tla", "packages/gfork_pack" }) {
        if (!exedir.empty()) {
            string p1 = cat(exedir, rel);
            string p2 = cat(exedir, "../", rel);
            string p3 = cat(exedir, "../../", rel);
            if (DirExists(p1)) dirs.push_back(p1);
            else if (DirExists(p2)) dirs.push_back(p2);
            else if (DirExists(p3)) dirs.push_back(p3);
        }
        if (DirExists(rel)) dirs.push_back(rel);
    }
    return dirs;
}

static int RunVerifyTlaTrace(const string &exe, const string &simtrace, const string &simtla) {
#ifdef _WIN32
    const char *suf = ".exe";
#else
    const char *suf = "";
#endif
    auto exedir = DirOf(exe);
    auto tlc_dirs = TlaToolSrcDirs(exedir, "");
    if (auto env_tlc = getenv("GOOSE_TLC_BIN"); env_tlc && *env_tlc && FileExists(env_tlc))
        return RunPassthrough({ env_tlc, "--trace", simtrace, simtla });
    if (!exedir.empty()) {
        for (auto &bin : { cat(exedir, "tlc", suf), cat(exedir, "../tlc", suf), cat(exedir, "../../tlc", suf) }) {
            if (PrebuiltToolIsFresh(bin, tlc_dirs)) return RunPassthrough({ bin, "--trace", simtrace, simtla });
        }
        for (auto &bin : { cat(exedir, "gfork_tla", suf), cat(exedir, "../gfork_tla", suf), cat(exedir, "../../gfork_tla", suf) }) {
            if (PrebuiltToolIsFresh(bin, tlc_dirs)) return RunPassthrough({ bin, "__worker", "--trace", simtrace, simtla });
        }
    }
    vector<string> tlc_srcs;
    if (!exedir.empty()) {
        tlc_srcs.push_back(cat(exedir, "tools/tla/tlc.goose"));
        tlc_srcs.push_back(cat(exedir, "../tools/tla/tlc.goose"));
        tlc_srcs.push_back(cat(exedir, "../../tools/tla/tlc.goose"));
    }
    tlc_srcs.push_back("tools/tla/tlc.goose");
    for (auto &cand : tlc_srcs) {
        if (FileExists(cand)) return RunPassthrough({ exe, "run", "--cache", cand, "--", "--trace", simtrace, simtla });
    }
    fprintf(stderr, "error: tlc binary and tools/tla/tlc.goose not found for --verify-tla\n");
    return 1;
}

static int RunTla(const string &exe, int argc, char **argv, int firstarg) {
#ifdef _WIN32
    const char *suf = ".exe";
#else
    const char *suf = "";
#endif
    auto exedir = DirOf(exe);
    if (!getenv("GOOSE_BIN") || !*getenv("GOOSE_BIN")) SetEnvVar("GOOSE_BIN", exe);
    string cli;
    string pkg_dir;
    vector<string> cli_cands;
    if (!exedir.empty()) {
        cli_cands.push_back(cat(exedir, "packages/gfork_tla/cli.goose"));
        cli_cands.push_back(cat(exedir, "../packages/gfork_tla/cli.goose"));
        cli_cands.push_back(cat(exedir, "../../packages/gfork_tla/cli.goose"));
    }
    cli_cands.push_back("packages/gfork_tla/cli.goose");
    for (auto &cand : cli_cands) {
        if (FileExists(cand)) { cli = cand; pkg_dir = DirOf(cand); break; }
    }
    auto fresh_dirs = TlaToolSrcDirs(exedir, pkg_dir);
    if ((!getenv("GOOSE_TLC_BIN") || !*getenv("GOOSE_TLC_BIN")) && !exedir.empty()) {
        auto tlc_dirs = TlaToolSrcDirs(exedir, "");
        for (auto &tlc_sib : { cat(exedir, "tlc", suf), cat(exedir, "../tlc", suf), cat(exedir, "../../tlc", suf) }) {
            if (PrebuiltToolIsFresh(tlc_sib, tlc_dirs)) { SetEnvVar("GOOSE_TLC_BIN", tlc_sib); break; }
        }
    }
    if (!exedir.empty()) {
        for (auto &bin : { cat(exedir, "gfork_tla", suf), cat(exedir, "../gfork_tla", suf), cat(exedir, "../../gfork_tla", suf) }) {
            if (PrebuiltToolIsFresh(bin, fresh_dirs)) {
                vector<string> cmd = { bin };
                for (int i = firstarg; i < argc; i++) cmd.push_back(argv[i]);
                return RunPassthrough(cmd);
            }
        }
    }
    if (cli.empty()) {
        fprintf(stderr, "goose tla: packages/gfork_tla/cli.goose not found (checked %spackages/gfork_tla/cli.goose and CWD)\n",
                exedir.c_str());
        return 2;
    }
    vector<string> cmd = { exe, "run", "--cache", cli, "--" };
    for (int i = firstarg; i < argc; i++) cmd.push_back(argv[i]);
    return RunPassthrough(cmd);
}

static int RunGooseTool(const string &exe, const string &tool_rel, const char *verb_name,
                        int argc, char **argv, int firstarg) {
    auto exedir = DirOf(exe);
    if (!getenv("GOOSE_BIN") || !*getenv("GOOSE_BIN")) SetEnvVar("GOOSE_BIN", exe);
    string cli;
    vector<string> cands;
    if (!exedir.empty()) {
        cands.push_back(cat(exedir, tool_rel));
        cands.push_back(cat(exedir, "../", tool_rel));
        cands.push_back(cat(exedir, "../../", tool_rel));
    }
    cands.push_back(tool_rel);
    for (auto &c : cands) if (FileExists(c)) { cli = c; break; }
    if (cli.empty()) {
        for (int i = firstarg; i < argc; i++) {
            string a = argv[i];
            if (a == "--") break;
            if (a == "--help" || a == "-h") {
                auto h = HelpText(verb_name);
                if (!h.empty()) { fputs(h.c_str(), stdout); return 0; }
            }
        }
        fprintf(stderr, "goose %s: %s not found\n", verb_name, tool_rel.c_str());
        return 2;
    }
    // `53A-VERIF-FLOW-PERF`: fast-path fresh prebuilt binary strictly anchored to `exedir` (NEVER CWD!).
    if (!exedir.empty()) {
        const char *pb_ext =
#ifdef _WIN32
            ".exe";
#else
            "";
#endif
        string pb_rel = cat(".gfork/local/bin/", verb_name, pb_ext);
        for (const char *up : { "../", "../../" }) {
            string root = cat(exedir, up);
            string pb = cat(root, pb_rel);
            if (!FileExists(pb)) continue;
            vector<string> fresh_dirs;
            auto tdir = DirOf(cli);
            if (!tdir.empty() && DirExists(tdir)) fresh_dirs.push_back(tdir);
            for (const char *sub : { "stdlib", "packages", ".agents/skills" }) {
                string sd = cat(root, sub);
                if (DirExists(sd)) fresh_dirs.push_back(sd);
            }
            string agents_doc = cat(root, "docs/agents.md");
            if (FileExists(agents_doc)) fresh_dirs.push_back(agents_doc);
            if (PrebuiltToolIsFresh(pb, fresh_dirs, exe)) {
                vector<string> pcmd = { pb };
                for (int i = firstarg; i < argc; i++) pcmd.push_back(argv[i]);
                return RunPassthrough(pcmd);
            }
        }
    }
    vector<string> cmd = { exe, "run", "--cache", cli, "--" };
    for (int i = firstarg; i < argc; i++) cmd.push_back(argv[i]);
    return RunPassthrough(cmd);
}

static bool ResolveDefaultTla(const string &goose_file, string &out) {
    auto stem = PathStem(goose_file);
    auto dir = DirOf(goose_file);
    vector<string> raw;
    if (!dir.empty()) raw.push_back(cat(dir, stem, ".tla"));
    raw.push_back(cat(stem, ".tla"));
    raw.push_back(cat("specs/", stem, ".tla"));
    vector<string> found;
    for (auto &c : raw) {
        if (!FileExists(c)) continue;
        auto ac = AbsolutePath(c);
        bool dup = false;
        for (auto &f : found) if (AbsolutePath(f) == ac) { dup = true; break; }
        if (!dup) found.push_back(c);
    }
    if (found.size() == 1) { out = found[0]; return true; }
    if (found.size() > 1) {
        fprintf(stderr, "goose sim --verify-tla: ambiguous .tla spec (matches:");
        for (auto &f : found) fprintf(stderr, " %s", f.c_str());
        fprintf(stderr, "); pass the path explicitly\n");
        return false;
    }
    string checked;
    for (size_t i = 0; i < raw.size(); i++) Append(checked, i ? ", " : "", raw[i]);
    fprintf(stderr, "goose sim --verify-tla: no matching .tla spec found for %s (checked %s)\n",
            goose_file.c_str(), checked.c_str());
    return false;
}

// Applies strictly `proven` diagnostic & Tier-1 unslop fixes (`goose fix`).
static int ApplyProvenFixes(const Ast &ast, const vector<Diagnostic> &diags, bool check_only, FILE *msgs,
                            const vector<UnslopSpanEdit> *extra_edits = nullptr,
                            map<string, string> *pre_snapshots = nullptr) {
    struct SpanEdit { size_t start, end; string repl; };
    map<string, vector<SpanEdit>> by_file;
    map<string, size_t> expected_len;
    int skipped_compiles = 0;
    for (auto &d : diags) {
        for (auto &fx : d.fixes) {
            if (fx.kind != "proven") { skipped_compiles++; continue; }
            if (fx.where.fileidx < 0 || fx.where.fileidx >= (int)ast.sources.size()) continue;
            if (ast.StdlibFile(fx.where.fileidx) || ast.FetchedOrBuiltinFile(fx.where.fileidx) ||
                ast.runsites.count(fx.where.fileidx)) continue;
            auto &fpath = ast.sources[fx.where.fileidx].first;
            if (!ast.sources[fx.where.fileidx].second) continue;
            string_view src = *ast.sources[fx.where.fileidx].second;
            size_t s = DiagLineColToOffset(src, fx.where.line, fx.where.col);
            size_t e = fx.where.endline > 0 ? DiagLineColToOffset(src, fx.where.endline, fx.where.endcol) : s;
            if (e < s || e > src.size()) continue;
            by_file[fpath].push_back({ s, e, fx.replacement });
            expected_len[fpath] = src.size();
        }
    }
    if (extra_edits) {
        for (auto &ee : *extra_edits) {
            if (ee.fileidx < 0 || ee.fileidx >= (int)ast.sources.size()) continue;
            if (ast.StdlibFile(ee.fileidx) || ast.FetchedOrBuiltinFile(ee.fileidx) ||
                ast.runsites.count(ee.fileidx)) continue;
            auto &fpath = ast.sources[ee.fileidx].first;
            if (!ast.sources[ee.fileidx].second) continue;
            string_view src = *ast.sources[ee.fileidx].second;
            if (ee.end < ee.start || ee.end > src.size()) continue;
            by_file[fpath].push_back({ ee.start, ee.end, ee.repl });
            expected_len[fpath] = src.size();
        }
    }
    if (by_file.empty()) {
        fprintf(msgs, "goose fix: 0 proven fixes found (%d compiles-only suggestion(s) skipped)\n",
                skipped_compiles);
        return 0;
    }
    int files_changed = 0, applied = 0;
    for (auto &[fpath, edits] : by_file) {
        string text;
        if (!LoadSource(fpath, text)) {
            fprintf(stderr, "goose fix: cannot read %s\n", fpath.c_str());
            return 1;
        }
        if (text.size() != expected_len[fpath]) {
            fprintf(stderr, "goose fix: %s changed on disk during analysis; aborting\n", fpath.c_str());
            return 1;
        }
        sort(edits.begin(), edits.end(), [](const SpanEdit &a, const SpanEdit &b) {
            return a.start != b.start ? a.start < b.start : a.end < b.end;
        });
        vector<SpanEdit> clean;
        for (auto &ed : edits) {
            if (!clean.empty()) {
                auto &prev = clean.back();
                if (prev.start == ed.start && prev.end == ed.end && prev.repl == ed.repl) continue;
                if (ed.start < prev.end || (ed.start == prev.start && prev.start == prev.end)) continue;
            }
            clean.push_back(ed);
        }
        string updated = text;
        for (auto it = clean.rbegin(); it != clean.rend(); ++it) {
            if (it->end <= updated.size()) {
                updated.replace(it->start, it->end - it->start, it->repl);
                applied++;
            }
        }
        if (updated == text) continue;
        files_changed++;
        if (check_only) {
            fprintf(msgs, "would apply %zu proven fix(es) to %s\n", clean.size(), fpath.c_str());
        } else {
            if (pre_snapshots) (*pre_snapshots)[fpath] = text;
            auto fmt = Format(updated, fpath, false);
            const string &final_text = fmt.ok ? fmt.text : updated;
            if (!WriteFileAtomic(fpath, final_text)) {
                fprintf(stderr, "goose fix: failed to write %s\n", fpath.c_str());
                return 1;
            }
        }
    }
    fprintf(msgs, "goose fix: %s %d proven fix(es) across %d file(s) (%d compiles-only skipped)\n",
            check_only ? "would apply" : "applied", applied, files_changed, skipped_compiles);
    return check_only && files_changed > 0 ? 1 : 0;
}

// The edit distance between two words, for the command a mistyped one meant.
static size_t EditDistance(string_view a, string_view b) {
    vector<size_t> row(b.size() + 1);
    for (size_t j = 0; j <= b.size(); j++) row[j] = j;
    for (size_t i = 1; i <= a.size(); i++) {
        auto diag = row[0];
        row[0] = i;
        for (size_t j = 1; j <= b.size(); j++) {
            auto up = row[j];
            row[j] = min({ row[j] + 1, row[j - 1] + 1, diag + (a[i - 1] != b[j - 1]) });
            diag = up;
        }
    }
    return row[b.size()];
}

// The options a command's help names, for the completion scripts: the
// first word of each spelling on the lines that start with an option.
static vector<string> HelpOptions(const string &topic) {
    vector<string> opts;
    auto text = HelpText(topic);
    for (size_t pos = 0; pos < text.size();) {
        auto e = text.find('\n', pos);
        if (e == string::npos) e = text.size();
        auto line = string_view(text).substr(pos, e - pos);
        pos = e + 1;
        if (line.substr(0, 3) != "  -") continue;
        auto head = line.substr(2, line.find("  ", 2) - 2);
        for (size_t p = 0; p < head.size();) {
            auto comma = head.find(", ", p);
            auto spelling = head.substr(p, comma == string_view::npos ? string_view::npos : comma - p);
            auto word = string(spelling.substr(0, spelling.find_first_of(" =[")));
            if (word != "--" && word.size() > 1 && find(opts.begin(), opts.end(), word) == opts.end())
                opts.push_back(word);
            if (comma == string_view::npos) break;
            p = comma + 2;
        }
    }
    return opts;
}

// What `goose completion <shell>` prints: completion of the commands, each
// command's options as its help names them, the help's topics, and .goose
// files and directories. "" for a shell it does not know.
static string CompletionScript(const string &shell) {
    vector<string> verbs(begin(VERBS), end(VERBS));
    vector<string> topics = verbs;
    topics.push_back("c");
    topics.push_back("internals");
    const vector<string> shells = { "bash", "zsh", "fish", "powershell" };
    // Each command's one-line summary, from the overview.
    map<string, string> summary;
    auto overview = HelpText("");
    for (auto &v : verbs) {
        auto at = overview.find(cat("\n  ", v, " "));
        if (at == string::npos) continue;
        auto start = overview.find_first_not_of(' ', at + 3 + v.size());
        auto end = overview.find('\n', start);
        summary[v] = overview.substr(start, end - start);
        // The lines it wraps onto, indented under it.
        while (overview.compare(end, 6, "\n     ") == 0) {
            auto next = overview.find_first_not_of(' ', end + 1);
            end = overview.find('\n', next);
            Append(summary[v], " ", overview.substr(next, end - next));
        }
    }
    // The options of the commands that take some; a file alone is a run.
    vector<pair<string, vector<string>>> optsof;
    for (auto &v : verbs)
        if (v != "help" && v != "completion" && v != "version") optsof.push_back({ v, HelpOptions(v) });
    auto words = [](const vector<string> &ws) {
        string s;
        for (auto &w : ws) Append(s, s.empty() ? "" : " ", w);
        return s;
    };
    auto runopts = words(HelpOptions("run"));
    string s;
    if (shell == "bash") {
        Append(s, "# goose completion bash: source this, or install it as\n"
                  "# ~/.local/share/bash-completion/completions/goose\n"
                  "_goose() {\n"
                  "    local cur=${COMP_WORDS[COMP_CWORD]} verb= i opts path\n"
                  "    for ((i = 1; i < COMP_CWORD; i++)); do\n"
                  "        case ${COMP_WORDS[i]} in -*) ;; *) verb=${COMP_WORDS[i]}; break ;; esac\n"
                  "    done\n"
                  "    case $verb in\n");
        for (auto &[v, opts] : optsof) Append(s, "        ", v, ") opts=\"", words(opts), "\" ;;\n");
        Append(s, "        help) COMPREPLY=($(compgen -W \"", words(topics), "\" -- \"$cur\")); return ;;\n"
                  "        completion) COMPREPLY=($(compgen -W \"", words(shells), "\" -- \"$cur\")); return ;;\n"
                  "        version) return ;;\n"
                  "        *) opts=\"", runopts, " --help --version\" ;;\n"
                  "    esac\n"
                  "    if [[ $cur == -* ]]; then COMPREPLY=($(compgen -W \"$opts\" -- \"$cur\")); return; fi\n"
                  "    COMPREPLY=()\n"
                  "    [[ -z $verb ]] && COMPREPLY=($(compgen -W \"", words(verbs), "\" -- \"$cur\"))\n"
                  "    while IFS= read -r path; do COMPREPLY+=(\"$path\"); done < <(\n"
                  "        compgen -f -X '!*.goose' -- \"$cur\"; compgen -d -- \"$cur\"\n"
                  "    )\n"
                  "}\n"
                  "complete -o filenames -F _goose goose\n");
    } else if (shell == "zsh") {
        Append(s, "#compdef goose\n"
                  "# goose completion zsh: source this, or install it as _goose in a\n"
                  "# directory on $fpath\n"
                  "_goose() {\n"
                  "    local verb word\n"
                  "    for word in ${words[2,CURRENT-1]}; do\n"
                  "        [[ $word == -* ]] || { verb=$word; break }\n"
                  "    done\n"
                  "    local -a opts\n"
                  "    case $verb in\n");
        for (auto &[v, opts] : optsof) Append(s, "        ", v, ") opts=(", words(opts), ") ;;\n");
        Append(s, "        help) compadd -- ", words(topics), "; return ;;\n"
                  "        completion) compadd -- ", words(shells), "; return ;;\n"
                  "        version) return ;;\n"
                  "        *) opts=(", runopts, " --help --version) ;;\n"
                  "    esac\n"
                  "    if [[ $PREFIX == -* ]]; then compadd -- $opts; return; fi\n"
                  "    if [[ -z $verb ]]; then\n"
                  "        local -a commands\n"
                  "        commands=(\n");
        for (auto &v : verbs) {
            string d;
            for (auto c : summary[v]) { if (c == '\'') d += "'\\''"; else if (c == ':') d += "\\:"; else d += c; }
            Append(s, "            '", v, ":", d, "'\n");
        }
        Append(s, "        )\n"
                  "        _describe command commands\n"
                  "    fi\n"
                  "    _files -g '*.goose'\n"
                  "}\n"
                  "if [[ $zsh_eval_context[-1] == loadautofunc ]]; then _goose \"$@\"; else compdef _goose goose; fi\n");
    } else if (shell == "fish") {
        auto quote = [](const string &t) {
            string q = "'";
            for (auto c : t) { if (c == '\'' || c == '\\') q += '\\'; q += c; }
            return q + "'";
        };
        Append(s, "# goose completion fish: install it as ~/.config/fish/completions/goose.fish\n"
                  "complete -c goose -f\n");
        for (auto &v : verbs)
            Append(s, "complete -c goose -n __fish_use_subcommand -a ", v, " -d ", quote(summary[v]), "\n");
        auto flag = [&](const string &cond, const string &o) {
            Append(s, "complete -c goose -n ", quote(cond), " ");
            if (o.rfind("--", 0) == 0) Append(s, "-l ", o.substr(2));
            else if (o.size() == 2) Append(s, "-s ", o.substr(1));
            else Append(s, "-o ", o.substr(1));
            s += "\n";
        };
        for (auto &[v, opts] : optsof)
            for (auto &o : opts) flag(cat("__fish_seen_subcommand_from ", v), o);
        string verbset;
        for (auto &v : verbs) Append(verbset, " ", v);
        for (auto &o : HelpOptions("run")) flag(cat("not __fish_seen_subcommand_from", verbset), o);
        Append(s, "complete -c goose -n '__fish_seen_subcommand_from help' -a ", quote(words(topics)), "\n"
                  "complete -c goose -n '__fish_seen_subcommand_from completion' -a ", quote(words(shells)), "\n"
                  "complete -c goose -n 'not __fish_seen_subcommand_from help completion version toolchain lsp' "
                  "-a '(__fish_complete_suffix .goose)'\n");
    } else if (shell == "powershell") {
        auto list = [](const vector<string> &ws) {
            string l = "@(";
            for (size_t i = 0; i < ws.size(); i++) Append(l, i ? ", " : "", "'", ws[i], "'");
            return l + ")";
        };
        Append(s, "# goose completion powershell: add this to $PROFILE\n"
                  "Register-ArgumentCompleter -Native -CommandName goose, goose.exe -ScriptBlock {\n"
                  "    param($wordToComplete, $commandAst, $cursorPosition)\n"
                  "    $words = @($commandAst.CommandElements | Select-Object -Skip 1 | ForEach-Object { $_.ToString() })\n"
                  "    if ($wordToComplete -and $words.Count -gt 0) { $words = @($words | Select-Object -First ($words.Count - 1)) }\n"
                  "    $verb = $words | Where-Object { $_ -notlike '-*' } | Select-Object -First 1\n"
                  "    $opts = switch ($verb) {\n");
        for (auto &[v, opts] : optsof) Append(s, "        '", v, "' { ", list(opts), " }\n");
        auto runlist = HelpOptions("run");
        runlist.push_back("--help");
        runlist.push_back("--version");
        Append(s, "        default { ", list(runlist), " }\n"
                  "    }\n"
                  "    $candidates = if ($verb -eq 'help') { ", list(topics), " }\n"
                  "        elseif ($verb -eq 'completion') { ", list(shells), " }\n"
                  "        elseif ($verb -eq 'version') { @() }\n"
                  "        elseif ($wordToComplete -like '-*') { $opts }\n"
                  "        else {\n"
                  "            $dir = Split-Path $wordToComplete\n"
                  "            $files = @(Get-ChildItem -Path \"$wordToComplete*\" -ErrorAction SilentlyContinue |\n"
                  "                Where-Object { $_.PSIsContainer -or $_.Extension -eq '.goose' } |\n"
                  "                ForEach-Object { if ($dir) { Join-Path $dir $_.Name } else { $_.Name } })\n"
                  "            if ($verb) { $files } else { ", list(verbs), " + $files }\n"
                  "        }\n"
                  "    $candidates | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object {\n"
                  "        $t = if ($_ -match '\\s') { \"'$_'\" } else { $_ }\n"
                  "        [System.Management.Automation.CompletionResult]::new($t, $_, 'ParameterValue', $_)\n"
                  "    }\n"
                  "}\n");
    }
    return s;
}

// What `goose help --man` prints: the help of every command and topic as a
// man page, each kept as the terminal shows it.
static string ManPage() {
    auto roff = [](const string &text) {
        string s = ".nf\n";
        for (size_t pos = 0; pos < text.size();) {
            auto e = text.find('\n', pos);
            if (e == string::npos) e = text.size();
            auto line = string_view(text).substr(pos, e - pos);
            pos = e + 1;
            if (!line.empty() && (line[0] == '.' || line[0] == '\'')) s += "\\&";
            for (size_t i = 0; i < line.size(); i++) {
                auto c = line[i];
                if (c == '\\') s += "\\e";
                else if (c == '-') s += "\\-";
                else s += c;
                // troff takes `.`, `!` or `?` (past any closing `)]"'*`) followed by
                // spaces mid-line as the end of a sentence, and groff 1.25's -w style
                // warns about it, e.g. at "args...  What". `\&` keeps it a plain
                // character and prints nothing.
                if (c == '.' || c == '!' || c == '?') {
                    auto j = line.find_first_not_of(")]\"'*", i + 1);
                    if (j != string_view::npos && line[j] == ' ') s += "\\&";
                }
            }
            s += '\n';
        }
        return s + ".fi\n";
    };
    auto overview = HelpText("");
    auto body = overview.substr(overview.find("\n\n") + 2);
    string s;
    Append(s, ".TH GOOSE 1 \"\" \"goose ", CompilerVersion(), "\" \"Goose Manual\"\n"
              ".SH NAME\n"
              "goose \\- the Goose compiler, its build tool and its language server\n"
              ".SH SYNOPSIS\n", roff(overview.substr(0, overview.find("\n\n"))),
              ".SH DESCRIPTION\n", roff(body), ".SH COMMANDS\n");
    for (auto v : VERBS) {
        if (string_view(v) == "help") continue;
        Append(s, ".SS ", v, "\n", roff(HelpText(v)));
    }
    Append(s, ".SH WRITING THE C\n", roff(HelpText("c")),
              ".SH INTERNALS\n", roff(HelpText("internals")));
    return s;
}

int Main(int argc, char **argv);

// Step 42-0 (G6): Exact runtime trap symbol detector covering ALL 14 `GS_NORETURN` trap symbols
// from `src/runtime/runtime.h:305-336` (plus legacy aliases), stripping leading `_`/`@`/`+`.
static bool IsRuntimeTrapSym(string_view raw) {
    if (auto pl = raw.find('+'); pl != string_view::npos) raw = raw.substr(0, pl);
    if (auto at = raw.find('@'); at != string_view::npos) raw = raw.substr(0, at);
    while (!raw.empty() && raw[0] == '_') raw.remove_prefix(1);
    return raw == "gs_panic" || raw == "gs_abort" || raw == "gs_abort_loc" || raw == "gs_abort_msg" ||
           raw == "gs_stack_overflow" || raw == "gs_idxfail" || raw == "gs_idxfail_at" ||
           raw == "gs_divfail" || raw == "gs_divovf" || raw == "gs_ovf" || raw == "gs_ovf_neg" ||
           raw == "gs_asfail_i" || raw == "gs_asfail_u" || raw == "gs_asfail_f" ||
           raw == "gs_slicefail" || raw == "gs_contractfail" || raw == "gs_divzero";
}

static bool InsnIsRuntimeTrap(string_view insn) {
    auto sp = insn.find_first_of(" \t");
    string_view mn = sp == string_view::npos ? insn : insn.substr(0, sp);
    if (mn == "ud2" || mn == "brk") return true;
    auto lt = insn.find('<');
    auto gt = lt == string_view::npos ? string_view::npos : insn.find('>', lt + 1);
    if (lt != string_view::npos && gt != string_view::npos)
        return IsRuntimeTrapSym(insn.substr(lt + 1, gt - lt - 1));
    return false;
}

static int RunAsm(const string &exe, int argc, char **argv, int firstarg) {
    string file, fn_filter, cpu, cc, stdlib, ct_mode, opt_remarks_flt, fmt = "text";
    bool use_mca = false, opt_remarks = false, verbose = false, verify_gates = false, fail_on_vec_missed = false, jcc_align = false;
    for (int i = firstarg; i < argc; i++) {
        string a = argv[i];
        if (a == "--mca") use_mca = true;
        else if (a == "--jcc-align") jcc_align = true;
        else if (a == "--verify-gates") verify_gates = true;
        else if (a == "--fail-on-vec-missed") {
            verify_gates = true;
            fail_on_vec_missed = true;
            opt_remarks = true;
            if (opt_remarks_flt.empty()) opt_remarks_flt = "vec";
        }
        else if (a == "--json") fmt = "json";
        else if (a.rfind("--format=", 0) == 0) fmt = a.substr(9);
        else if (a == "--format") {
            if (i + 1 >= argc) { fprintf(stderr, "error: goose asm: --format requires text|json\n"); return 2; }
            fmt = argv[++i];
        }
        else if (a == "--opt-remarks") opt_remarks = true;
        else if (a.rfind("--opt-remarks=", 0) == 0) {
            opt_remarks = true;
            opt_remarks_flt = a.substr(14);
        }
        else if (a == "-v") verbose = true;
        else if (a == "--cpu" || a == "--cc" || a == "--stdlib" || a == "--ct") {
            if (i + 1 >= argc) {
                fprintf(stderr, "error: goose asm: %s requires a value\n", a.c_str());
                return 2;
            }
            if (a == "--cpu") cpu = argv[++i];
            else if (a == "--cc") cc = argv[++i];
            else if (a == "--ct") ct_mode = argv[++i];
            else stdlib = argv[++i];
        } else if (a.rfind("--cpu=", 0) == 0) {
            cpu = a.substr(6);
            if (cpu.empty()) { fprintf(stderr, "error: goose asm: --cpu= requires a value\n"); return 2; }
        } else if (a.rfind("--cc=", 0) == 0) {
            cc = a.substr(5);
            if (cc.empty()) { fprintf(stderr, "error: goose asm: --cc= requires a value\n"); return 2; }
        } else if (a.rfind("--stdlib=", 0) == 0) {
            stdlib = a.substr(9);
            if (stdlib.empty()) { fprintf(stderr, "error: goose asm: --stdlib= requires a value\n"); return 2; }
        } else if (a.rfind("--ct=", 0) == 0) {
            ct_mode = a.substr(5);
        } else if (!a.empty() && a[0] == '-') {
            fprintf(stderr, "error: unknown option for goose asm: %s\n", a.c_str());
            return 2;
        } else if (file.empty()) file = a;
        else if (fn_filter.empty()) fn_filter = a;
        else {
            fprintf(stderr, "error: unexpected extra argument for goose asm: %s\n", a.c_str());
            return 2;
        }
    }
    if (!ct_mode.empty() && ct_mode != "strict" && ct_mode != "loop") {
        fprintf(stderr, "error: goose asm: --ct must be `strict` or `loop`, got `%s`\n", ct_mode.c_str());
        return 2;
    }
    if (fmt != "text" && fmt != "json") {
        fprintf(stderr, "error: goose asm: --format must be `text` or `json`, got `%s`\n", fmt.c_str());
        return 2;
    }
    if (file.empty() || (!verify_gates && fn_filter.empty())) {
        fprintf(stderr, "usage: goose asm [--cpu=native] [--mca] [--opt-remarks] [--ct=strict|loop] [--verify-gates] [--fail-on-vec-missed] [--format=text|json] <file.goose> [Fn]\n");
        return 1;
    }
    file = ResolveGooseStem(file);
    if (!FileExists(file)) {
        fprintf(stderr, "error: goose asm: file not found: %s\n", file.c_str());
        return 2;
    }
    struct GateTarget {
        string qname, leaf, mangled, src_base;
        int start_line = 0, end_line = 0;
        bool is_checkfree = false, is_ct = false, is_ct_strict = false, is_ct_loop = false, is_secret = false, is_vec = false, is_gpu = false;
        bool is_stdlib = false, has_secure_zero = false;
    };
    vector<GateTarget> gate_targets;
    if (verify_gates) {
        try {
            Ast gast;
            auto sdirs = StdlibDirs(stdlib, exe);
            ParseProgram(gast, file, sdirs, DirOf(exe));
            set<string> secret_types;
            for (auto st : gast.structs) {
                if (!st) continue;
                bool ssec = false;
                for (auto &nt : st->notes) if (nt.name == "secret") ssec = true;
                for (auto &fl : st->fields)
                    for (auto &nt : fl.notes) if (nt.name == "secret") ssec = true;
                if (ssec) { secret_types.insert(string(st->name)); secret_types.insert(string(st->qname)); }
            }
            for (auto en : gast.enums)
                if (en) for (auto &nt : en->notes) if (nt.name == "secret") { secret_types.insert(string(en->name)); secret_types.insert(string(en->qname)); }
            auto type_has_secret = [&](TypeExpr *t) {
                if (!t || secret_types.empty()) return false;
                string ts; t->Dump(ts);
                auto is_id = [](char ch) {
                    return isalnum((unsigned char)ch) || ch == '_' || ch == ':';
                };
                for (auto &sn : secret_types) {
                    for (size_t pos = 0; (pos = ts.find(sn, pos)) != string::npos; pos += sn.size()) {
                        bool lok = (pos == 0 || !is_id(ts[pos - 1]));
                        bool rok = (pos + sn.size() == ts.size() || !is_id(ts[pos + sn.size()]));
                        if (lok && rok) return true;
                    }
                }
                return false;
            };
            // Fixpoint-propagate transitive secret structs, enums, and type aliases.
            bool sec_changed = true;
            while (sec_changed) {
                sec_changed = false;
                for (auto st : gast.structs) {
                    if (!st || secret_types.count(string(st->qname))) continue;
                    bool hit = false;
                    for (auto &fl : st->fields) if (type_has_secret(fl.type)) { hit = true; break; }
                    if (hit) { secret_types.insert(string(st->name)); secret_types.insert(string(st->qname)); sec_changed = true; }
                }
                for (auto en : gast.enums) {
                    if (!en || secret_types.count(string(en->qname))) continue;
                    bool hit = false;
                    for (auto &vr : en->variants)
                        for (auto &fl : vr.fields) if (type_has_secret(fl.type)) { hit = true; break; }
                    if (hit) { secret_types.insert(string(en->name)); secret_types.insert(string(en->qname)); sec_changed = true; }
                }
                for (auto al : gast.aliases) {
                    if (!al || secret_types.count(string(al->qname))) continue;
                    if (type_has_secret(al->type)) { secret_types.insert(string(al->name)); secret_types.insert(string(al->qname)); sec_changed = true; }
                }
            }
            for (auto sf : gast.functions) {
                if (!sf || sf->isextern || sf->isnested) continue;
                bool is_std = gast.StdlibFile(sf->line.fileidx);
                bool is_cf = !is_std && sf->checkfree;
                bool is_ct = false, is_ct_strict = false, is_ct_loop = false, is_sec = false, is_hot = false, allow_vm = false;
                bool is_gpu = !is_std && Ast::IsGpuKernel(sf);
                for (auto &nt : sf->notes) {
                    if (nt.name == "constant_time") {
                        is_ct = true;
                        if (nt.args.find("strict") != string::npos) is_ct_strict = true;
                        if (nt.args.find("loop") != string::npos) is_ct_loop = true;
                    }
                    if (!is_std && nt.name == "secret") is_sec = true;
                    if (!is_std && nt.name == "hot") is_hot = true;
                    if (!is_std && nt.name == "allow_vec_missed") allow_vm = true;
                }
                if (is_std && !is_ct) continue;
                if (!is_std) {
                    for (auto &pm : sf->params) if (type_has_secret(pm.type)) is_sec = true;
                    for (auto rt : sf->rets) if (type_has_secret(rt)) is_sec = true;
                }
                bool is_vec = !is_std && fail_on_vec_missed && (sf->issimd || is_hot) && !allow_vm;
                bool has_sz = false;
                int max_ln = sf->line.line;
                if (sf->body) {
                    function<void(Node *)> scan_ln = [&](Node *nd) {
                        if (!nd) return;
                        if (nd->line.fileidx == sf->line.fileidx && nd->line.line > max_ln) max_ln = nd->line.line;
                        if (!is_std) {
                            if (auto cl = Is<Call>(nd)) {
                                if (auto id = Is<Ident>(cl->callee); id && id->name == "secure_zero") has_sz = true;
                                else if (auto dt = Is<Dot>(cl->callee); dt && dt->name == "secure_zero") has_sz = true;
                            }
                        }
                        RunChildren(nd, scan_ln);
                    };
                    scan_ln(sf->body);
                }
                if (!is_cf && !is_ct && !is_sec && !is_vec && !is_gpu && !has_sz) continue;
                if (!fn_filter.empty() && sf->name != fn_filter && sf->qname != fn_filter) continue;
                string mg;
                for (size_t k = 0; k < sf->qname.size(); k++) {
                    if (sf->qname[k] == ':' && k + 1 < sf->qname.size() && sf->qname[k + 1] == ':') { mg += '_'; k++; }
                    else mg += sf->qname[k];
                }
                string sbase;
                if (sf->line.fileidx >= 0 && sf->line.fileidx < (int)gast.sources.size()) {
                    const auto &sp = gast.sources[sf->line.fileidx].first;
                    auto sl = sp.find_last_of("/\\");
                    sbase = sl == string::npos ? sp : sp.substr(sl + 1);
                }
                gate_targets.push_back({ string(sf->qname), string(sf->name), mg, sbase, sf->line.line, max_ln,
                                         is_cf, is_ct, is_ct_strict, is_ct_loop, is_sec, is_vec, is_gpu, is_std, has_sz });
            }
        } catch (CompileError &e) {
            fprintf(stderr, "error: goose asm --verify-gates: parse failed: %s\n", e.msg.c_str());
            return 1;
        }
        if (gate_targets.empty()) {
            if (fmt == "json") {
                printf("{\"schema\":\"gfork.asm_gates.v1\",\"file\":%s,\"verdict\":\"PASS\","
                       "\"checked\":0,\"passed\":0,\"failed\":0,\"gates\":[]}\n",
                       JsonQ(file).c_str());
            } else {
                printf("; [goose asm --verify-gates] %s: PASS (checked=0 passed=0 failed=0)\n", file.c_str());
            }
            return 0;
        }
    }
    auto work = cat(GooseHome(), "/asm/", PathStem(file), "_", RandomHex16());
    std::error_code ec;
    filesystem::create_directories(filesystem::path(work), ec);
    if (ec) {
        fprintf(stderr, "error: goose asm: cannot create work dir %s: %s\n", work.c_str(), ec.message().c_str());
        return 1;
    }
    struct DirGuard {
        string path;
        ~DirGuard() { std::error_code rmec; filesystem::remove_all(filesystem::path(path), rmec); }
    } work_guard { work };
    #ifdef _WIN32
        auto bin = cat(work, "/", PathStem(file), ".exe");
    #else
        auto bin = cat(work, "/", PathStem(file));
    #endif
    vector<string> bcmd = { exe, "build", "--release", "--no-shards", "-o", bin };
    if (verify_gates) { bcmd.push_back("-D"); bcmd.push_back("GS_KEEP_VERIFIED_SYMS=1"); }
    if (jcc_align) bcmd.push_back("--jcc-align");
    if (!cpu.empty()) bcmd.push_back(cat("--cpu=", cpu));
    if (!cc.empty()) { bcmd.push_back("--cc"); bcmd.push_back(cc); }
    if (!stdlib.empty()) { bcmd.push_back("--stdlib"); bcmd.push_back(stdlib); }
    if (opt_remarks) {
        if (opt_remarks_flt.empty()) bcmd.push_back("--opt-remarks");
        else bcmd.push_back(cat("--opt-remarks=", opt_remarks_flt));
    }
    if (verbose) bcmd.push_back("-v");
    bcmd.push_back(file);
    auto bres = RunProcess(bcmd, "", verbose || (opt_remarks && !verify_gates));
    if (!bres.started || bres.code != 0) {
        if (!verbose && !(opt_remarks && !verify_gates)) fputs(bres.output.c_str(), stderr);
        return bres.code ? bres.code : 1;
    }
    string disasm;
    for (const char *cand : { "llvm-objdump", "objdump" }) {
        auto probe = RunProcess({ cand, "--version" });
        if (probe.started && probe.code == 0) { disasm = cand; break; }
    }
    if (disasm.empty()) {
        fprintf(stderr, "error: goose asm: neither llvm-objdump nor objdump was found on PATH\n");
        return 1;
    }
    #if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
        constexpr bool is_x86 = true;
    #else
        constexpr bool is_x86 = false;
    #endif
    vector<string> dcmd = { disasm, "-d", "--no-show-raw-insn" };
    if (is_x86) { dcmd.push_back("-M"); dcmd.push_back("intel"); }
    dcmd.push_back(bin);
    if (verbose) fprintf(stderr, "%s\n", CommandLineText(dcmd).c_str());
    auto dres = RunProcess(dcmd);
    if (!dres.started || dres.code != 0) {
        fprintf(stderr, "error: goose asm: %s failed (exit %d)\n%s\n", disasm.c_str(), dres.code, dres.output.c_str());
        return 1;
    }
    // Map Goose `ns::fn` to mangled C form `ns_fn` (Goose emits `<ns>_<fn>_g<N>` or `<fn>_g<N>`).
    string mangled_filter;
    for (size_t i = 0; i < fn_filter.size(); i++) {
        if (fn_filter[i] == ':' && i + 1 < fn_filter.size() && fn_filter[i + 1] == ':') {
            mangled_filter += '_';
            i++;
        } else {
            mangled_filter += fn_filter[i];
        }
    }
    struct SymBlock { string sym; vector<string> lines; bool exact = false; };
    vector<SymBlock> matches;
    unordered_map<string, SymBlock> all_syms;
    SymBlock cur;
    bool in_sym = false;
    auto is_goose_exact = [&](string_view cand, const string &f) -> bool {
        if (cand.size() > 1 && cand[0] == '_') cand.remove_prefix(1);
        if (cand == f || cand == cat("gs_", f)) return true;
        if (cand.size() >= f.size() + 2 && cand.substr(0, f.size()) == f &&
            cand[f.size()] == '_' && cand[f.size() + 1] == 'g') {
            size_t after = f.size() + 2;
            if (after == cand.size() || isdigit((unsigned char)cand[after]) ||
                cand[after] == '_' || cand[after] == '.')
                return true;
        }
        return false;
    };
    auto flush_sym = [&] {
        if (!in_sym) return;
        string_view norm = cur.sym;
        if (norm.size() > 1 && norm[0] == '_') norm.remove_prefix(1);
        bool exact = !fn_filter.empty() && (is_goose_exact(norm, fn_filter) || is_goose_exact(norm, mangled_filter));
        bool matched = !fn_filter.empty() && (exact || norm.find(fn_filter) != string_view::npos ||
                       norm.find(mangled_filter) != string_view::npos);
        if (!ct_mode.empty() || verify_gates) all_syms[cur.sym] = cur;
        if (matched) {
            cur.exact = exact;
            matches.push_back(std::move(cur));
        }
        cur = {};
        in_sym = false;
    };
    for (size_t pos = 0; pos < dres.output.size(); ) {
        auto nl = dres.output.find('\n', pos);
        if (nl == string::npos) nl = dres.output.size();
        string line = dres.output.substr(pos, nl - pos);
        pos = nl + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        auto lt = line.find('<');
        auto gt = lt == string::npos ? string::npos : line.find(">:", lt + 1);
        if (lt != string::npos && gt != string::npos && gt + 2 == line.size()) {
            flush_sym();
            cur.sym = line.substr(lt + 1, gt - lt - 1);
            in_sym = true;
            continue;
        }
        if (in_sym) {
            if (line.empty()) { flush_sym(); continue; }
            cur.lines.push_back(std::move(line));
        }
    }
    flush_sym();
    // Shared binary constant-time verifier (Stage 37A + Step 42-0 G6) over matched symbol(s)
    // and any local callees reached via direct `call`/`jmp`/`bl`/`b`.
    auto run_ct_check = [&](const vector<string> &roots, const string &mode,
                            size_t &ct_insns, size_t &ct_callees, vector<string> &ct_violations) {
        auto parse_hex = [](string_view sv, uint64_t &out) -> bool {
            while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) sv.remove_prefix(1);
            if (sv.size() >= 2 && sv[0] == '0' && (sv[1] == 'x' || sv[1] == 'X')) sv.remove_prefix(2);
            if (sv.empty() || !isxdigit((unsigned char)sv[0])) return false;
            uint64_t v = 0;
            size_t n = 0;
            while (n < sv.size() && isxdigit((unsigned char)sv[n])) {
                char ch = sv[n++];
                uint64_t d = ch <= '9' ? (uint64_t)(ch - '0') : (uint64_t)((ch | 0x20) - 'a' + 10);
                v = (v << 4) | d;
            }
            out = v;
            return n > 0;
        };
        auto is_forbidden_div = [](string_view mn) -> bool {
            return mn == "div" || mn == "idiv" || mn == "udiv" || mn == "sdiv" ||
                   mn == "fdiv" || mn == "fdivp" || mn == "fdivr" || mn == "fdivrp" ||
                   mn == "divss" || mn == "divsd" || mn == "divps" || mn == "divpd" ||
                   mn == "vdivss" || mn == "vdivsd" || mn == "vdivps" || mn == "vdivpd" ||
                   mn == "fsqrt" || mn == "sqrtss" || mn == "sqrtsd" || mn == "sqrtps" || mn == "sqrtpd" ||
                   mn == "vsqrtss" || mn == "vsqrtsd" || mn == "vsqrtps" || mn == "vsqrtpd";
        };
        auto is_cond_branch = [&](string_view mn) -> bool {
            if (is_x86) return !mn.empty() && mn[0] == 'j' && mn != "jmp" && mn != "jmpq";
            return mn.rfind("b.", 0) == 0 || mn == "cbz" || mn == "cbnz" || mn == "tbz" || mn == "tbnz";
        };
        vector<string> queue;
        unordered_set<string> visited;
        for (auto &rs : roots)
            if (visited.insert(rs).second) queue.push_back(rs);
        size_t n_roots = queue.size();
        auto parse_branch_target = [&](string_view ops, uint64_t &out) -> bool {
            if (!is_x86) {
                auto comma = ops.rfind(',');
                if (comma != string_view::npos) ops.remove_prefix(comma + 1);
            }
            return parse_hex(ops, out);
        };
        auto is_direct_hex_token = [&](string_view ops) -> bool {
            while (!ops.empty() && (ops.front() == ' ' || ops.front() == '\t')) ops.remove_prefix(1);
            auto end = ops.find_first_of(" \t<");
            auto tok = end == string_view::npos ? ops : ops.substr(0, end);
            if (tok.size() > 2 && tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X')) tok.remove_prefix(2);
            if (tok.empty()) return false;
            for (char ch : tok) if (!isxdigit((unsigned char)ch)) return false;
            return true;
        };
        auto is_export_refused_cold_at = [&](string_view sym, uint64_t tgt) -> bool {
            auto itc = all_syms.find(string(sym));
            if (itc == all_syms.end()) return false;
            const auto &clines = itc->second.lines;
            for (size_t i = 0; i < clines.size(); i++) {
                auto colon = clines[i].find(':');
                if (colon == string::npos) continue;
                uint64_t a = 0;
                if (!parse_hex(string_view(clines[i]).substr(0, colon), a) || a != tgt) continue;
                for (size_t step = 0; step <= 3 && i + step < clines.size(); step++) {
                    const auto &cl = clines[i + step];
                    if (cl.find("<gs_export_refused") != string::npos) return true;
                    auto c2 = cl.find(':');
                    if (c2 == string::npos) return false;
                    auto r = string_view(cl).substr(c2 + 1);
                    auto f = r.find_first_not_of(" \t");
                    if (f == string_view::npos) return false;
                    r.remove_prefix(f);
                    auto sp = r.find_first_of(" \t");
                    string pm(sp == string_view::npos ? r : r.substr(0, sp));
                    for (char &ch : pm) ch = (char)tolower((unsigned char)ch);
                    if (pm != "lea" && pm != "mov" && pm != "adrp" && pm != "add" && pm != "endbr64")
                        return false;
                }
                return false;
            }
            return false;
        };
        for (size_t qi = 0; qi < queue.size(); qi++) {
            auto it = all_syms.find(queue[qi]);
            if (it == all_syms.end()) continue;
            if (qi >= n_roots) ct_callees++;
            const auto &sb = it->second;
            struct ParsedInsn { uint64_t addr; string mn; string ops; string raw; };
            vector<ParsedInsn> pin;
            vector<pair<uint64_t, uint64_t>> loops;
            for (auto &l : sb.lines) {
                auto colon = l.find(':');
                if (colon == string::npos) continue;
                uint64_t addr = 0;
                if (!parse_hex(string_view(l).substr(0, colon), addr)) continue;
                auto rest = string_view(l).substr(colon + 1);
                auto first = rest.find_first_not_of(" \t");
                if (first == string_view::npos) continue;
                rest.remove_prefix(first);
                if (rest.empty() || rest[0] == ';' || rest[0] == '.') continue;
                string mn;
                for (;;) {
                    auto sp = rest.find_first_of(" \t");
                    auto tok = sp == string_view::npos ? rest : rest.substr(0, sp);
                    if (tok == "rep" || tok == "repz" || tok == "repne" || tok == "bnd" ||
                        tok == "notrack" || tok == "cs" || tok == "ds" || tok == "data16" || tok == "lock") {
                        if (sp == string_view::npos) { rest = {}; break; }
                        rest.remove_prefix(sp);
                        auto n2 = rest.find_first_not_of(" \t");
                        if (n2 == string_view::npos) { rest = {}; break; }
                        rest.remove_prefix(n2);
                        continue;
                    }
                    mn = string(tok);
                    rest = sp == string_view::npos ? string_view() : rest.substr(sp);
                    auto n2 = rest.find_first_not_of(" \t");
                    if (n2 != string_view::npos) rest.remove_prefix(n2);
                    else rest = {};
                    break;
                }
                if (mn.empty()) continue;
                for (char &ch : mn) ch = (char)tolower((unsigned char)ch);
                pin.push_back({ addr, mn, string(rest), l });
                bool is_uncond_jmp = is_x86 ? (mn == "jmp" || mn == "jmpq") : (mn == "b");
                if (is_cond_branch(mn) || is_uncond_jmp) {
                    uint64_t tgt = 0;
                    if (parse_branch_target(rest, tgt) && tgt <= addr) {
                        bool other_sym = false;
                        auto lt = rest.find('<');
                        auto gt = lt == string_view::npos ? string_view::npos : rest.find('>', lt + 1);
                        if (lt != string_view::npos && gt != string_view::npos) {
                            auto ts = rest.substr(lt + 1, gt - lt - 1);
                            if (auto pl = ts.find('+'); pl != string_view::npos) ts = ts.substr(0, pl);
                            if (auto at = ts.find('@'); at != string_view::npos) ts = ts.substr(0, at);
                            if (ts != sb.sym) other_sym = true;
                        }
                        if (!other_sym) loops.push_back({ tgt, addr });
                    }
                }
            }
            uint64_t export_refused_block = UINT64_MAX;
            for (size_t pi = 0; pi < pin.size(); pi++) {
                if (pin[pi].ops.find("<gs_export_refused") != string::npos) {
                    size_t start = pi;
                    for (int step = 0; step < 3 && start > 0; step++) {
                        const auto &pm = pin[start - 1].mn;
                        if (pm == "lea" || pm == "adrp" || pm == "add" || pm == "mov") start--;
                        else break;
                    }
                    export_refused_block = pin[start].addr;
                    break;
                }
            }
            auto insn_idx_at = [&](uint64_t a) -> int {
                for (size_t k = 0; k < pin.size(); k++) if (pin[k].addr == a) return (int)k;
                return -1;
            };
            // `54A-ASM-CT-MEM-EXTERN`: Pre-scan public loop-induction registers (`pub_iv_regs`) in `--ct=loop`
            // so constant-stride byte/word array walks (`crypto::ct_eq`, `blake3`) have 0% FP while
            // secret/data-indexed memory table lookups (S-boxes, both straight-line & looped) are rejected!
            auto ct_reg_fam = [&](string_view r) -> string {
                while (!r.empty() && (r.front() == ' ' || r.front() == '\t')) r.remove_prefix(1);
                while (!r.empty() && (r.back() == ' ' || r.back() == '\t' || r.back() == ',')) r.remove_suffix(1);
                string s(r);
                for (char &ch : s) ch = (char)tolower((unsigned char)ch);
                if (is_x86) {
                    if (s == "al" || s == "ah" || s == "ax" || s == "eax" || s == "rax") return "ax";
                    if (s == "bl" || s == "bh" || s == "bx" || s == "ebx" || s == "rbx") return "bx";
                    if (s == "cl" || s == "ch" || s == "cx" || s == "ecx" || s == "rcx") return "cx";
                    if (s == "dl" || s == "dh" || s == "dx" || s == "edx" || s == "rdx") return "dx";
                    if (s == "sil" || s == "si" || s == "esi" || s == "rsi") return "si";
                    if (s == "dil" || s == "di" || s == "edi" || s == "rdi") return "di";
                    if (s == "bpl" || s == "bp" || s == "ebp" || s == "rbp") return "bp";
                    if (s == "spl" || s == "sp" || s == "esp" || s == "rsp") return "sp";
                    if (s.size() >= 2 && s[0] == 'r' && isdigit((unsigned char)s[1])) {
                        size_t j = 1;
                        while (j < s.size() && isdigit((unsigned char)s[j])) j++;
                        return s.substr(0, j);
                    }
                    return s;
                }
                if (s == "sp") return "sp";
                if (s == "fp") return "x29";
                if (s == "lr") return "x30";
                if (s == "xzr" || s == "wzr") return "xzr";
                if (s.size() >= 2 && (s[0] == 'x' || s[0] == 'w') && isdigit((unsigned char)s[1]))
                    return cat("x", s.substr(1));
                return s;
            };
            auto is_imm_tok = [](string_view t) -> bool {
                while (!t.empty() && (t.front() == ' ' || t.front() == '\t')) t.remove_prefix(1);
                while (!t.empty() && (t.back() == ' ' || t.back() == '\t')) t.remove_suffix(1);
                if (t.empty()) return false;
                if (t[0] == '#' || t[0] == '-' || t[0] == '+') t.remove_prefix(1);
                if (t.size() >= 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) t.remove_prefix(2);
                if (t.empty()) return false;
                for (char ch : t) if (!isxdigit((unsigned char)ch)) return false;
                return true;
            };
            auto is_reg_tok = [&](string_view t) -> bool {
                while (!t.empty() && (t.front() == ' ' || t.front() == '\t')) t.remove_prefix(1);
                while (!t.empty() && (t.back() == ' ' || t.back() == '\t')) t.remove_suffix(1);
                if (t.empty() || !isalpha((unsigned char)t[0]) || is_imm_tok(t)) return false;
                string s(t);
                for (char &ch : s) ch = (char)tolower((unsigned char)ch);
                if (is_x86) {
                    if (s == "byte" || s == "word" || s == "dword" || s == "qword" ||
                        s == "xmmword" || s == "ymmword" || s == "zmmword" || s == "ptr" ||
                        s == "rip" || s == "eip" || s == "fs" || s == "gs" || s == "cs" || s == "ds")
                        return false;
                    return s == "rax" || s == "rbx" || s == "rcx" || s == "rdx" ||
                           s == "rsi" || s == "rdi" || s == "rbp" || s == "rsp" ||
                           s == "eax" || s == "ebx" || s == "ecx" || s == "edx" ||
                           s == "esi" || s == "edi" || s == "ebp" || s == "esp" ||
                           s == "ax" || s == "bx" || s == "cx" || s == "dx" ||
                           s == "si" || s == "di" || s == "bp" || s == "sp" ||
                           s == "al" || s == "ah" || s == "bl" || s == "bh" ||
                           s == "cl" || s == "ch" || s == "dl" || s == "dh" ||
                           s == "sil" || s == "dil" || s == "bpl" || s == "spl" ||
                           (s.size() >= 2 && s[0] == 'r' && isdigit((unsigned char)s[1]));
                }
                return s == "sp" || s == "fp" || s == "lr" || s == "xzr" || s == "wzr" ||
                       (s.size() >= 2 && (s[0] == 'x' || s[0] == 'w') && isdigit((unsigned char)s[1]));
            };
            auto collect_regs = [&](string_view s, vector<string> &out) {
                size_t p = 0;
                while (p < s.size()) {
                    while (p < s.size() && !isalnum((unsigned char)s[p])) p++;
                    size_t st = p;
                    while (p < s.size() && isalnum((unsigned char)s[p])) p++;
                    if (p > st) {
                        auto tk = s.substr(st, p - st);
                        if (is_reg_tok(tk)) out.push_back(ct_reg_fam(tk));
                    }
                }
            };
            auto is_arm_step = [&](const ParsedInsn &pi, const string &df, string_view rhs) -> bool {
                if (is_x86 || (pi.mn != "add" && pi.mn != "sub" && pi.mn != "adds" && pi.mn != "subs")) return false;
                auto c2 = rhs.find(',');
                if (c2 == string_view::npos) return false;
                return ct_reg_fam(rhs.substr(0, c2)) == df && is_imm_tok(rhs.substr(c2 + 1));
            };
            auto is_reg_branch = [&](const string &mn) -> bool {
                return mn == "cbz" || mn == "cbnz" || mn == "tbz" || mn == "tbnz" ||
                       mn == "jecxz" || mn == "jrcxz" || mn == "jcxz";
            };
            vector<unordered_set<string>> loop_iv_seeds(loops.size()), loop_tainted(loops.size()), loop_latch_regs(loops.size());
            if (mode == "loop" && !loops.empty()) {
                for (size_t li = 0; li < loops.size(); li++) {
                    uint64_t lh = loops[li].first, lb = loops[li].second;
                    // Identify registers tested by the loop back-edge latch (`cmp`/`test`/`subs` right before `lb`).
                    int lbi = insn_idx_at(lb);
                    if (lbi >= 0) {
                        if (is_reg_branch(pin[lbi].mn)) {
                            auto c1 = pin[lbi].ops.find(',');
                            string fr = ct_reg_fam(c1 == string_view::npos ? string_view(pin[lbi].ops) : string_view(pin[lbi].ops).substr(0, c1));
                            if (!fr.empty()) loop_latch_regs[li].insert(fr);
                        } else {
                            for (int bi = lbi - 1; bi >= 0 && bi >= lbi - 4 && pin[bi].addr >= lh; bi--) {
                                if (pin[bi].mn == "cmp" || pin[bi].mn == "test" || pin[bi].mn == "subs" ||
                                    pin[bi].mn == "adds" || pin[bi].mn == "dec" || pin[bi].mn == "sub") {
                                    vector<string> lregs;
                                    collect_regs(pin[bi].ops, lregs);
                                    for (auto &lr : lregs) loop_latch_regs[li].insert(lr);
                                    break;
                                }
                            }
                        }
                    }
                    unordered_set<string> stepped, tainted;
                    for (auto &pi : pin) {
                        if (pi.addr < lh || pi.addr > lb) continue;
                        if (pi.mn == "call" || pi.mn == "callq" || (!is_x86 && (pi.mn == "bl" || pi.mn == "blr"))) {
                            for (auto cr : {"ax","cx","dx","si","di","r8","r9","r10","r11","x0","x1","x2","x3","x4","x5","x6","x7","x8","x9","x10","x11","x12","x13","x14","x15"})
                                tainted.insert(cr);
                            continue;
                        }
                        auto c1 = pi.ops.find(',');
                        string_view dst = c1 == string_view::npos ? string_view(pi.ops) : string_view(pi.ops).substr(0, c1);
                        string_view rhs = c1 == string_view::npos ? string_view() : string_view(pi.ops).substr(c1 + 1);
                        if (dst.find('[') != string_view::npos) continue;
                        string df = ct_reg_fam(dst);
                        if (df.empty()) continue;
                        bool is_step = false;
                        if (pi.mn == "inc" || pi.mn == "dec") is_step = true;
                        else if (is_x86 && (pi.mn == "add" || pi.mn == "sub") && is_imm_tok(rhs)) is_step = true;
                        else if (is_arm_step(pi, df, rhs)) is_step = true;
                        else if (pi.mn == "lea" && rhs.find('[') != string_view::npos && rhs.find('*') == string_view::npos) {
                            vector<string> sregs;
                            collect_regs(rhs, sregs);
                            if (sregs.size() == 1 && sregs[0] == df) is_step = true;
                        }
                        if (is_step) {
                            stepped.insert(df);
                        } else if (pi.mn != "cmp" && pi.mn != "test" && pi.mn != "push" && pi.mn != "nop" &&
                                   !is_cond_branch(pi.mn)) {
                            tainted.insert(df);
                        }
                    }
                    for (auto &s : stepped) if (!tainted.count(s)) loop_iv_seeds[li].insert(s);
                    loop_tainted[li] = std::move(tainted);
                }
            }
            unordered_set<string> cur_pub, secret_regs, secret_addr_regs;
            auto seed_frame_pub = [&]() {
                cur_pub.insert("sp");
                if (is_x86) cur_pub.insert("bp");
                else { cur_pub.insert("x29"); cur_pub.insert("xzr"); }
            };
            seed_frame_pub();
            bool flags_pub = false;
            auto is_frame_r = [&](const string &r) { return r == "sp" || r == "bp" || (!is_x86 && r == "x29"); };
            auto is_pure_pub_alu = [&](const string &mn) -> bool {
                return mn == "mov" || mn == "movl" || mn == "movq" || mn == "movabs" || mn == "movzx" || mn == "movsx" ||
                       mn == "movsxd" || mn == "lea" || mn == "and" || mn == "or" || mn == "xor" ||
                       mn == "xorl" || mn == "add" || mn == "sub" || mn == "adds" || mn == "subs" ||
                       mn == "shl" || mn == "shr" || mn == "sar" || mn == "inc" || mn == "dec" ||
                       (!is_x86 && (mn == "ubfx" || mn == "uxtw" || mn == "sxtw" || mn == "lsl" || mn == "lsr" || mn == "movz"));
            };
            auto is_pure_overwrite = [&](const string &mn) -> bool {
                return mn == "mov" || mn == "movl" || mn == "movq" || mn == "movabs" || mn == "movzx" || mn == "movsx" ||
                       mn == "movsxd" || mn == "lea" || (!is_x86 && (mn == "movz" || mn == "uxtw" || mn == "sxtw"));
            };
            for (auto &pi : pin) {
                ct_insns++;
                // Recompute enclosing loops dynamically so post-loop registers are NEVER immortally public.
                unordered_set<string> active_iv_seeds;
                if (mode == "loop" && !loops.empty()) {
                    for (size_t li = 0; li < loops.size(); li++) {
                        if (pi.addr >= loops[li].first && pi.addr <= loops[li].second) {
                            if (pi.addr == loops[li].first) {
                                // Only promote IV seeds that were NOT memory-tainted AND are either constant-initialized
                                // (`cur_pub`) or directly tested by the loop back-edge latch (`loop_latch_regs`).
                                for (auto &tr : loop_tainted[li]) cur_pub.erase(tr);
                                for (auto &s : loop_iv_seeds[li]) {
                                    if (!secret_regs.count(s) && (cur_pub.count(s) || loop_latch_regs[li].count(s))) {
                                        active_iv_seeds.insert(s);
                                        cur_pub.insert(s);
                                    }
                                }
                                flags_pub = false;
                            } else {
                                for (auto &s : loop_iv_seeds[li]) {
                                    if (cur_pub.count(s)) active_iv_seeds.insert(s);
                                }
                            }
                        }
                    }
                }
                if (is_forbidden_div(pi.mn)) {
                    ct_violations.push_back(cat(sb.sym, ": forbidden variable-latency op: ", pi.raw));
                    continue;
                }
                if (pi.mn == "ud2" || pi.mn == "brk") {
                    ct_violations.push_back(cat(sb.sym, ": forbidden trap instruction: ", pi.raw));
                    continue;
                }
                // `54A-ASM-CT-MEM-EXTERN`: Reject gather / xlat / data/secret-indexed memory addressing modes.
                if (pi.mn == "xlat" || pi.mn == "xlatb" ||
                    pi.mn.rfind("vpgather", 0) == 0 || pi.mn.rfind("vgather", 0) == 0 ||
                    pi.mn.rfind("pgather", 0) == 0) {
                    ct_violations.push_back(cat(sb.sym, ": forbidden secret-indexed memory access: ", pi.raw));
                    continue;
                }
                if (pi.mn != "nop") {
                    auto lb = pi.ops.find('[');
                    auto rb = lb == string::npos ? string::npos : pi.ops.find(']', lb + 1);
                    if (lb != string::npos && rb != string::npos && rb > lb + 1) {
                        string_view mem = string_view(pi.ops).substr(lb + 1, rb - lb - 1);
                        vector<string> mregs;
                        string scaled_reg;
                        bool arm_shifted = false;
                        size_t mp = 0;
                        while (mp < mem.size()) {
                            while (mp < mem.size() && (mem[mp] == ' ' || mem[mp] == '\t' || mem[mp] == '+' ||
                                                       mem[mp] == '-' || mem[mp] == ',')) mp++;
                            size_t ms = mp;
                            while (mp < mem.size() && mem[mp] != '+' && mem[mp] != '-' && mem[mp] != ',' &&
                                   mem[mp] != ' ' && mem[mp] != '\t') mp++;
                            if (mp <= ms) continue;
                            string_view tok = mem.substr(ms, mp - ms);
                            if (!is_x86 && (tok == "lsl" || tok == "uxtw" || tok == "sxtw" || tok == "sxtx" ||
                                            tok == "LSL" || tok == "UXTW" || tok == "SXTW" || tok == "SXTX")) {
                                arm_shifted = true;
                                continue;
                            }
                            auto star = tok.find('*');
                            if (star != string_view::npos) {
                                string_view lhs = tok.substr(0, star);
                                string_view rhs = tok.substr(star + 1);
                                if (is_reg_tok(lhs)) {
                                    string rf = ct_reg_fam(lhs);
                                    mregs.push_back(rf);
                                    scaled_reg = rf;
                                } else if (is_reg_tok(rhs)) {
                                    string rf = ct_reg_fam(rhs);
                                    mregs.push_back(rf);
                                    scaled_reg = rf;
                                }
                            } else if (is_reg_tok(tok)) {
                                mregs.push_back(ct_reg_fam(tok));
                            }
                        }
                        if (!is_x86 && arm_shifted && mregs.size() >= 2 && scaled_reg.empty())
                            scaled_reg = mregs[1];
                        bool mem_unsafe = false;
                        for (auto &mr : mregs)
                            if (secret_addr_regs.count(mr)) { mem_unsafe = true; break; }
                        if (!mem_unsafe && (!scaled_reg.empty() || mregs.size() >= 2)) {
                            bool all_frame = true;
                            for (auto &mr : mregs) if (!is_frame_r(mr)) { all_frame = false; break; }
                            if (!all_frame) {
                                bool safe_iv = false;
                                if (mode == "loop") {
                                    if (!scaled_reg.empty()) {
                                        safe_iv = cur_pub.count(scaled_reg) != 0 && !secret_regs.count(scaled_reg);
                                        for (auto &mr : mregs)
                                            if (mr != scaled_reg && secret_regs.count(mr)) safe_iv = false;
                                    } else {
                                        bool r0_f = is_frame_r(mregs[0]), r1_f = is_frame_r(mregs[1]);
                                        if (r0_f) safe_iv = cur_pub.count(mregs[1]) != 0 && !secret_regs.count(mregs[1]);
                                        else if (r1_f) safe_iv = cur_pub.count(mregs[0]) != 0 && !secret_regs.count(mregs[0]);
                                        else safe_iv = (cur_pub.count(mregs[0]) && !secret_regs.count(mregs[1])) ||
                                                       (cur_pub.count(mregs[1]) && !secret_regs.count(mregs[0]));
                                    }
                                }
                                if (!safe_iv) mem_unsafe = true;
                            }
                        }
                        if (pi.mn == "lea") {
                            auto c1 = pi.ops.find(',');
                            string df = ct_reg_fam(c1 == string_view::npos ? string_view(pi.ops) : string_view(pi.ops).substr(0, c1));
                            if (!df.empty()) {
                                if (mem_unsafe) secret_addr_regs.insert(df);
                                else secret_addr_regs.erase(df);
                            }
                        } else if (mem_unsafe) {
                            ct_violations.push_back(cat(sb.sym, ": forbidden secret-indexed memory access: ", pi.raw));
                            continue;
                        }
                    }
                }
                // Track `secret_addr_regs` in BOTH strict & loop modes (catches `lea base; add base, secret; mov [base]`).
                if (pi.mn == "ret" || pi.mn == "retq") {
                    secret_addr_regs.clear();
                } else if (pi.mn == "call" || pi.mn == "callq" || (!is_x86 && (pi.mn == "bl" || pi.mn == "blr"))) {
                    for (auto cr : {"ax","cx","dx","si","di","r8","r9","r10","r11","x0","x1","x2","x3","x4","x5","x6","x7"})
                        secret_addr_regs.erase(cr);
                } else if (pi.mn == "xchg") {
                    vector<string> xregs;
                    collect_regs(pi.ops, xregs);
                    if (!(xregs.size() == 2 && xregs[0] == xregs[1])) {
                        bool any_sa = false;
                        for (auto &xr : xregs) if (secret_addr_regs.count(xr)) any_sa = true;
                        for (auto &xr : xregs) { if (any_sa) secret_addr_regs.insert(xr); else secret_addr_regs.erase(xr); }
                    }
                } else if (pi.mn != "lea" && pi.mn != "cmp" && pi.mn != "test" && pi.mn != "cmn" && pi.mn != "tst" &&
                           pi.mn != "push" && pi.mn != "nop" && !is_cond_branch(pi.mn)) {
                    auto c1 = pi.ops.find(',');
                    string_view dst = c1 == string_view::npos ? string_view(pi.ops) : string_view(pi.ops).substr(0, c1);
                    string_view rhs = c1 == string_view::npos ? string_view() : string_view(pi.ops).substr(c1 + 1);
                    if (dst.find('[') == string_view::npos) {
                        string df = ct_reg_fam(dst);
                        if (!df.empty() && df != "xzr") {
                            bool loads_mem = rhs.find('[') != string_view::npos;
                            if (loads_mem) {
                                secret_addr_regs.erase(df);
                            } else if (pi.mn == "add" || pi.mn == "sub" || pi.mn == "adds" || pi.mn == "subs") {
                                vector<string> sregs;
                                collect_regs(rhs, sregs);
                                bool has_reg_add = !sregs.empty();
                                bool any_sa = secret_addr_regs.count(df) != 0;
                                bool any_sec = secret_regs.count(df) != 0;
                                bool all_rhs_pub = true;
                                for (auto &sr : sregs) {
                                    if (secret_addr_regs.count(sr)) any_sa = true;
                                    if (secret_regs.count(sr)) any_sec = true;
                                    if (!cur_pub.count(sr) || secret_regs.count(sr)) all_rhs_pub = false;
                                }
                                if (any_sa || (has_reg_add && any_sec) ||
                                    (mode == "strict" && has_reg_add && !is_frame_r(df) && !all_rhs_pub))
                                    secret_addr_regs.insert(df);
                            } else if (is_pure_overwrite(pi.mn)) {
                                vector<string> sregs;
                                collect_regs(rhs, sregs);
                                bool any_sa = false;
                                for (auto &sr : sregs) if (secret_addr_regs.count(sr)) any_sa = true;
                                if (any_sa) secret_addr_regs.insert(df);
                                else secret_addr_regs.erase(df);
                            } else if ((pi.mn == "xor" || pi.mn == "xorl") && ct_reg_fam(rhs) == df) {
                                secret_addr_regs.erase(df);
                            } else if (pi.mn == "pop") {
                                secret_addr_regs.erase(df);
                            }
                        }
                    }
                }
                // Update forward `cur_pub` / `secret_regs` / `flags_pub` tracking.
                if (mode == "loop") {
                    if (pi.mn == "cmp" || pi.mn == "test" || pi.mn == "cmn" || pi.mn == "tst") {
                        if (pi.ops.find('[') == string::npos) {
                            vector<string> cregs;
                            collect_regs(pi.ops, cregs);
                            bool all_p = !cregs.empty();
                            for (auto &cr : cregs) if (!cur_pub.count(cr) || secret_regs.count(cr)) { all_p = false; break; }
                            flags_pub = all_p;
                        } else {
                            flags_pub = false;
                        }
                    } else if (pi.mn == "jmp" || pi.mn == "jmpq" || pi.mn == "b") {
                        flags_pub = false;
                    } else if (pi.mn == "ret" || pi.mn == "retq") {
                        flags_pub = false;
                        cur_pub.clear();
                        secret_regs.clear();
                        seed_frame_pub();
                    } else if (pi.mn != "push" && pi.mn != "nop" && !is_cond_branch(pi.mn)) {
                        if (pi.mn != "mov" && pi.mn != "movl" && pi.mn != "movq" && pi.mn != "movabs" && pi.mn != "movzx" &&
                            pi.mn != "movsx" && pi.mn != "movsxd" && pi.mn != "lea") {
                            flags_pub = false;
                        }
                        if (pi.mn == "call" || pi.mn == "callq" || (!is_x86 && (pi.mn == "bl" || pi.mn == "blr"))) {
                            cur_pub = active_iv_seeds;
                            seed_frame_pub();
                            for (auto cr : {"cx","si","di","r8","r9","r10","r11","x2","x3","x4","x5","x6","x7"})
                                secret_regs.erase(cr);
                            if (is_x86) { secret_regs.insert("ax"); secret_regs.insert("dx"); }
                            else { secret_regs.insert("x0"); secret_regs.insert("x1"); }
                        } else if (pi.mn == "xchg") {
                            vector<string> xregs;
                            collect_regs(pi.ops, xregs);
                            if (!(xregs.size() == 2 && xregs[0] == xregs[1])) {
                                for (auto &xr : xregs) { cur_pub.erase(xr); secret_regs.insert(xr); }
                            }
                        } else {
                            auto c1 = pi.ops.find(',');
                            string_view dst = c1 == string_view::npos ? string_view(pi.ops) : string_view(pi.ops).substr(0, c1);
                            string_view rhs = c1 == string_view::npos ? string_view() : string_view(pi.ops).substr(c1 + 1);
                            if (dst.find('[') == string_view::npos) {
                                string df = ct_reg_fam(dst);
                                if (!df.empty() && df != "xzr" && active_iv_seeds.count(df)) {
                                    // Flag-setting immediate step on a verified public IV keeps `flags_pub` public!
                                    if (cur_pub.count(df) && !secret_regs.count(df)) {
                                        if (pi.mn == "inc" || pi.mn == "dec" ||
                                            (is_x86 && (pi.mn == "add" || pi.mn == "sub") && is_imm_tok(rhs)) ||
                                            (!is_x86 && (pi.mn == "adds" || pi.mn == "subs") && is_arm_step(pi, df, rhs)))
                                            flags_pub = true;
                                    }
                                } else if (!df.empty() && df != "xzr") {
                                    bool loads_mem = rhs.find('[') != string_view::npos && pi.mn != "lea";
                                    if (!loads_mem && is_pure_pub_alu(pi.mn)) {
                                        bool self_xor = (pi.mn == "xor" || pi.mn == "xorl") && ct_reg_fam(rhs) == df;
                                        string_view trhs = rhs;
                                        while (!trhs.empty() && (trhs.front() == ' ' || trhs.front() == '\t')) trhs.remove_prefix(1);
                                        bool zero_and = (pi.mn == "and") && (trhs == "0" || trhs == "0x0" || trhs == "#0");
                                        if (self_xor || zero_and || (is_pure_overwrite(pi.mn) && is_imm_tok(rhs))) {
                                            cur_pub.insert(df);
                                            secret_regs.erase(df);
                                        } else {
                                            vector<string> sregs;
                                            collect_regs(rhs, sregs);
                                            bool is_rmw = !is_pure_overwrite(pi.mn) && (rhs.find(',') == string_view::npos);
                                            bool all_pub = !is_rmw || cur_pub.count(df) != 0;
                                            bool any_sec = is_rmw && secret_regs.count(df) != 0;
                                            for (auto &sr : sregs) {
                                                if (!cur_pub.count(sr)) all_pub = false;
                                                if (secret_regs.count(sr)) any_sec = true;
                                            }
                                            if (all_pub && !any_sec && (!sregs.empty() || is_rmw)) {
                                                cur_pub.insert(df);
                                                secret_regs.erase(df);
                                                if (pi.mn == "adds" || pi.mn == "subs") flags_pub = true;
                                            } else {
                                                cur_pub.erase(df);
                                                if (any_sec) secret_regs.insert(df);
                                                else if (is_pure_overwrite(pi.mn)) secret_regs.erase(df);
                                            }
                                        }
                                    } else {
                                        cur_pub.erase(df);
                                        if (loads_mem) secret_regs.insert(df);
                                    }
                                }
                            }
                        }
                    }
                }
                bool is_call = is_x86 ? (pi.mn == "call" || pi.mn == "callq") : (pi.mn == "bl" || pi.mn == "blr");
                bool is_jmp  = is_x86 ? (pi.mn == "jmp"  || pi.mn == "jmpq")  : (pi.mn == "b"  || pi.mn == "br");
                if (is_call || is_jmp) {
                    if (pi.ops.find("__stack_chk_fail") != string::npos) continue;
                    auto lt = pi.ops.find('<');
                    auto gt = lt == string::npos ? string::npos : pi.ops.find('>', lt + 1);
                    if (pi.mn == "br" || pi.mn == "blr" ||
                        pi.ops.find('[') != string::npos || pi.ops.find('*') != string::npos ||
                        pi.ops.find("ptr") != string::npos || !is_direct_hex_token(pi.ops)) {
                        ct_violations.push_back(cat(sb.sym, ": forbidden indirect branch/call: ", pi.raw));
                        continue;
                    }
                    if (lt != string::npos && gt != string::npos) {
                        string target_sym = pi.ops.substr(lt + 1, gt - lt - 1);
                        if (auto pl = target_sym.find('+'); pl != string::npos) target_sym.resize(pl);
                        if (auto at = target_sym.find('@'); at != string::npos) target_sym.resize(at);
                        if (target_sym == sb.sym) continue;
                        if (IsRuntimeTrapSym(target_sym)) {
                            ct_violations.push_back(cat(sb.sym, ": forbidden trap call: ", pi.raw));
                            continue;
                        }
                        bool allowed_rt = (target_sym == "__stack_chk_fail" ||
                                           target_sym == "___chkstk_ms" ||
                                           target_sym == "__chkstk" ||
                                           target_sym == "gs_export_refused");
                        if (allowed_rt) continue;
                        if (all_syms.count(target_sym)) {
                            if (visited.insert(target_sym).second) queue.push_back(target_sym);
                        } else {
                            ct_violations.push_back(cat(sb.sym, ": forbidden external/unaudited call: ", pi.raw));
                        }
                    } else if (is_call) {
                        ct_violations.push_back(cat(sb.sym, ": forbidden unaudited call: ", pi.raw));
                    }
                    continue;
                }
                if (is_cond_branch(pi.mn)) {
                    uint64_t tgt = 0;
                    bool has_tgt = parse_branch_target(pi.ops, tgt);
                    if (has_tgt && export_refused_block != UINT64_MAX && tgt == export_refused_block)
                        continue;
                    if (has_tgt) {
                        auto lt = pi.ops.find('<');
                        auto gt = lt == string::npos ? string::npos : pi.ops.find('>', lt + 1);
                        if (lt != string::npos && gt != string::npos) {
                            string tsym = pi.ops.substr(lt + 1, gt - lt - 1);
                            if (auto pl = tsym.find('+'); pl != string::npos) tsym.resize(pl);
                            if (tsym.find(".cold") != string::npos && is_export_refused_cold_at(tsym, tgt))
                                continue;
                        }
                    }
                    if (mode == "strict") {
                        ct_violations.push_back(cat(sb.sym, ": forbidden branch in --ct=strict: ", pi.raw));
                    } else {
                        if (is_reg_branch(pi.mn)) {
                            auto c1 = pi.ops.find(',');
                            string fr = ct_reg_fam(c1 == string::npos ? string_view(pi.ops) : string_view(pi.ops).substr(0, c1));
                            if (!fr.empty() && cur_pub.count(fr) && !secret_regs.count(fr)) continue;
                        } else if (flags_pub) {
                            continue;
                        }
                        if (pi.ops.find("__stack_chk_fail") != string::npos) continue;
                        if (has_tgt) {
                            int sti = insn_idx_at(tgt);
                            if (sti >= 0 && pin[sti].ops.find("__stack_chk_fail") != string::npos) continue;
                        }
                        if (has_tgt && tgt <= pi.addr) continue;
                        bool inside_loop = false;
                        for (auto &[lh, lb] : loops) {
                            if (pi.addr >= lh && pi.addr <= lb) { inside_loop = true; break; }
                        }
                        bool allowed_loop_guard = false;
                        if (has_tgt && !inside_loop && !loops.empty()) {
                            bool tgt_in_loop = false;
                            for (auto &[lh, lb] : loops) {
                                if (tgt > lh && tgt <= lb) { tgt_in_loop = true; break; }
                            }
                            if (!tgt_in_loop) {
                                int ti = insn_idx_at(tgt);
                                bool prev_is_uncond_jmp = ti > 0 && (pin[ti - 1].mn == "jmp" ||
                                    pin[ti - 1].mn == "jmpq" || pin[ti - 1].mn == "b" ||
                                    pin[ti - 1].mn == "ret" || pin[ti - 1].mn == "retq");
                                for (auto &[lh, lb] : loops) {
                                    if (pi.addr < lh && (tgt == lh || tgt > lb || (tgt < lh && prev_is_uncond_jmp))) {
                                        allowed_loop_guard = true;
                                        break;
                                    }
                                }
                            }
                        }
                        if (inside_loop || !allowed_loop_guard) {
                            ct_violations.push_back(cat(sb.sym, ": forbidden branch in --ct=loop: ", pi.raw));
                        }
                    }
                }
            }
        }
    };
    auto count_sym_traps_transitive = [&](const vector<string> &roots, size_t &insns_out) -> size_t {
        size_t traps = 0;
        vector<string> q = roots;
        unordered_set<string> vis(roots.begin(), roots.end());
        for (size_t qi = 0; qi < q.size(); qi++) {
            auto it = all_syms.find(q[qi]);
            if (it == all_syms.end()) continue;
            const auto &sb = it->second;
            for (auto &l : sb.lines) {
                auto colon = l.find(':');
                if (colon == string::npos) continue;
                auto rest = string_view(l).substr(colon + 1);
                auto first = rest.find_first_not_of(" \t");
                if (first == string_view::npos) continue;
                auto insn = rest.substr(first);
                if (insn.empty() || insn[0] == ';' || insn[0] == '.') continue;
                insns_out++;
                if (InsnIsRuntimeTrap(insn)) { traps++; continue; }
                // Strip x86 prefix words (`rep*`, `bnd`, `notrack`, `cs`, `ds`, `data16`, `lock`).
                string mn;
                string_view ops = insn;
                for (;;) {
                    auto sp = ops.find_first_of(" \t");
                    auto tok = sp == string_view::npos ? ops : ops.substr(0, sp);
                    if (tok == "rep" || tok == "repz" || tok == "repne" || tok == "bnd" ||
                        tok == "notrack" || tok == "cs" || tok == "ds" || tok == "data16" || tok == "lock") {
                        if (sp == string_view::npos) { ops = {}; break; }
                        ops.remove_prefix(sp);
                        auto n2 = ops.find_first_not_of(" \t");
                        if (n2 == string_view::npos) { ops = {}; break; }
                        ops.remove_prefix(n2);
                        continue;
                    }
                    mn = string(tok);
                    ops = sp == string_view::npos ? string_view() : ops.substr(sp + 1);
                    break;
                }
                for (char &ch : mn) ch = (char)tolower((unsigned char)ch);
                // Follow calls, tail jumps, AND conditional jumps to split `.cold` trap stubs in `all_syms`.
                bool is_branch_or_call = is_x86
                    ? (mn == "call" || mn == "callq" || (!mn.empty() && mn[0] == 'j'))
                    : (mn == "bl" || mn == "b" || mn.rfind("b.", 0) == 0 ||
                       mn == "cbz" || mn == "cbnz" || mn == "tbz" || mn == "tbnz");
                if (is_branch_or_call && !ops.empty()) {
                    auto lt = ops.find('<');
                    auto gtp = lt == string_view::npos ? string_view::npos : ops.find('>', lt + 1);
                    if (lt != string_view::npos && gtp != string_view::npos) {
                        string ts(ops.substr(lt + 1, gtp - lt - 1));
                        if (auto pl = ts.find('+'); pl != string::npos) ts.resize(pl);
                        if (auto at = ts.find('@'); at != string::npos) ts.resize(at);
                        if (ts != sb.sym && all_syms.count(ts) && vis.insert(ts).second) q.push_back(ts);
                    }
                }
            }
        }
        return traps;
    };
    if (verify_gates) {
        // CP-172: Parse compiler vectorization-missed remarks and map C-file line numbers to enclosing Goose functions.
        struct VecMiss { string file, base, cfn; int line; string text; };
        vector<VecMiss> vec_misses;
        if (fail_on_vec_missed && !bres.output.empty()) {
            // Map C file -> sorted list of (start_line, c_fn_name) for top-level C function definitions.
            unordered_map<string, vector<pair<int, string>>> cfn_map;
            auto lookup_cfn = [&](const string &cpath, int lno) -> string {
                if (cpath.empty() || lno <= 0) return "";
                auto it = cfn_map.find(cpath);
                if (it == cfn_map.end()) {
                    vector<pair<int, string>> fns;
                    string src;
                    if (LoadFile(cpath, src)) {
                        int cur_ln = 1, depth = 0;
                        for (size_t sp = 0; sp < src.size(); ) {
                            auto nl = src.find('\n', sp);
                            if (nl == string::npos) nl = src.size();
                            string_view line(src.data() + sp, nl - sp);
                            sp = nl + 1;
                            if (depth == 0) {
                                auto ob = line.find('{');
                                auto cp = ob == string_view::npos ? string_view::npos : line.rfind(')', ob);
                                size_t op = string_view::npos;
                                if (cp != string_view::npos) {
                                    int pdepth = 0;
                                    for (size_t pk = cp + 1; pk > 0; pk--) {
                                        char ch = line[pk - 1];
                                        if (ch == ')') pdepth++;
                                        else if (ch == '(') {
                                            pdepth--;
                                            if (pdepth == 0) { op = pk - 1; break; }
                                        }
                                    }
                                }
                                if (op != string_view::npos && op > 0) {
                                    size_t ne = op;
                                    while (ne > 0 && (line[ne - 1] == ' ' || line[ne - 1] == '\t')) ne--;
                                    size_t ns = ne;
                                    while (ns > 0 && (isalnum((unsigned char)line[ns - 1]) || line[ns - 1] == '_')) ns--;
                                    if (ne > ns) {
                                        string nm(line.substr(ns, ne - ns));
                                        if (nm != "if" && nm != "for" && nm != "while" && nm != "switch" && nm != "struct" && nm != "enum")
                                            fns.emplace_back(cur_ln, std::move(nm));
                                    }
                                }
                            }
                            for (char ch : line) {
                                if (ch == '{') depth++;
                                else if (ch == '}' && depth > 0) depth--;
                            }
                            cur_ln++;
                        }
                    }
                    it = cfn_map.emplace(cpath, std::move(fns)).first;
                }
                const auto &fns = it->second;
                string found;
                for (auto &[sln, nm] : fns) {
                    if (sln <= lno) found = nm;
                    else break;
                }
                return found;
            };
            for (size_t p = 0; p < bres.output.size(); ) {
                auto nl = bres.output.find('\n', p);
                if (nl == string::npos) nl = bres.output.size();
                string ln = bres.output.substr(p, nl - p);
                p = nl + 1;
                if (!ln.empty() && ln.back() == '\r') ln.pop_back();
                bool is_miss = (ln.find("loop not vectorized") != string::npos) ||
                               (ln.find("couldn't vectorize loop") != string::npos) ||
                               (ln.find("not vectorized:") != string::npos) ||
                               (ln.find("C5002:") != string::npos);
                if (!is_miss) continue;
                // Deduplicate verbose Clang `-Rpass-analysis` lines when `-Rpass-missed` is also emitted.
                if (ln.find("-Rpass-analysis=") != string::npos) continue;
                // Parse `<path>:<line>:` (handles Win32 `C:\...` drive prefix) or `<path>(<line>):`.
                string fpath, base; int lno = 0;
                for (size_t k = 2; k + 1 < ln.size(); k++) {
                    if (ln[k] == ':' && isdigit((unsigned char)ln[k + 1])) {
                        size_t j = k + 1;
                        while (j < ln.size() && isdigit((unsigned char)ln[j])) j++;
                        if (j < ln.size() && (ln[j] == ':' || ln[j] == ' ')) {
                            fpath = ln.substr(0, k);
                            auto sl = fpath.find_last_of("/\\");
                            base = sl == string::npos ? fpath : fpath.substr(sl + 1);
                            lno = atoi(ln.substr(k + 1, j - k - 1).c_str());
                            break;
                        }
                    }
                }
                if (lno == 0) {
                    auto lp = ln.find('(');
                    auto rp = lp == string::npos ? string::npos : ln.find(')', lp + 1);
                    if (lp != string::npos && rp != string::npos && rp > lp + 1) {
                        bool alld = true;
                        for (size_t j = lp + 1; j < rp; j++) if (!isdigit((unsigned char)ln[j])) { alld = false; break; }
                        if (alld) {
                            fpath = ln.substr(0, lp);
                            auto sl = fpath.find_last_of("/\\");
                            base = sl == string::npos ? fpath : fpath.substr(sl + 1);
                            lno = atoi(ln.substr(lp + 1, rp - lp - 1).c_str());
                        }
                    }
                }
                string cfn = (fpath.size() >= 2 && fpath.compare(fpath.size() - 2, 2, ".c") == 0)
                                 ? lookup_cfn(fpath, lno) : string();
                vec_misses.push_back({ fpath, base, cfn, lno, ln });
            }
        }
        // CP-034: Extract embedded PTX blobs from `bin` to verify 0 B `.local` spills per `#gpu::kernel`.
        string bin_bytes;
        bool has_gpu_targets = false;
        for (auto &gt : gate_targets) if (gt.is_gpu) { has_gpu_targets = true; break; }
        unordered_map<string, size_t> ptx_local_spills;
        if (has_gpu_targets && LoadFile(bin, bin_bytes)) {
            const string hdr = ".version 6.0\n";
            for (size_t pos = 0; (pos = bin_bytes.find(hdr, pos)) != string::npos; pos += hdr.size()) {
                size_t end = bin_bytes.find('\0', pos);
                if (end == string::npos) end = bin_bytes.size();
                if (end > pos + 262144) end = pos + 262144;
                string_view blob(bin_bytes.data() + pos, end - pos);
                auto ep = blob.find(".visible .entry ");
                if (ep == string_view::npos) continue;
                size_t ns = ep + 16;
                size_t ne = ns;
                while (ne < blob.size() && (isalnum((unsigned char)blob[ne]) || blob[ne] == '_')) ne++;
                if (ne == ns) continue;
                string kname(blob.substr(ns, ne - ns));
                size_t spills = 0;
                for (size_t lp = 0; lp < blob.size(); ) {
                    auto nl = blob.find('\n', lp);
                    if (nl == string_view::npos) nl = blob.size();
                    auto line = blob.substr(lp, nl - lp);
                    lp = nl + 1;
                    auto f = line.find_first_not_of(" \t\r");
                    if (f == string_view::npos) continue;
                    line.remove_prefix(f);
                    // Strip optional PTX guard predicate (`@p0` / `@!p1`) before checking `st.local`/`ld.local`.
                    if (!line.empty() && line[0] == '@') {
                        auto sp = line.find_first_of(" \t");
                        if (sp != string_view::npos) {
                            line.remove_prefix(sp);
                            auto f2 = line.find_first_not_of(" \t");
                            if (f2 != string_view::npos) line.remove_prefix(f2);
                        }
                    }
                    if (line.rfind(".local", 0) == 0 || line.rfind("st.local", 0) == 0 || line.rfind("ld.local", 0) == 0)
                        spills++;
                }
                auto it = ptx_local_spills.find(kname);
                if (it == ptx_local_spills.end() || spills > it->second) ptx_local_spills[kname] = spills;
            }
        }
        // `53C-VERIF-P999-SOUNDS` (V4): Build & disassemble the REAL `--release` binary (without
        // `-DGS_KEEP_VERIFIED_SYMS=1`) to catch any release-only optimizer/inlining regressions!
        unordered_map<string, SymBlock> all_syms_rel;
        {
            #ifdef _WIN32
                auto bin_rel = cat(work, "/", PathStem(file), "_rel.exe");
            #else
                auto bin_rel = cat(work, "/", PathStem(file), "_rel");
            #endif
            vector<string> bcmd_rel;
            bcmd_rel.reserve(bcmd.size());
            for (size_t bi = 0; bi < bcmd.size(); bi++) {
                if (bcmd[bi] == "-o" && bi + 1 < bcmd.size()) {
                    bcmd_rel.push_back("-o"); bcmd_rel.push_back(bin_rel); bi++; continue;
                }
                if (bcmd[bi] == "-D" && bi + 1 < bcmd.size() && bcmd[bi + 1] == "GS_KEEP_VERIFIED_SYMS=1") {
                    bi++; continue;
                }
                bcmd_rel.push_back(bcmd[bi]);
            }
            auto bres_rel = RunProcess(bcmd_rel, "", false);
            if (!bres_rel.started || bres_rel.code != 0) {
                fprintf(stderr, "error: goose asm --verify-gates: real --release audit build failed (exit %d)\n%s\n",
                        bres_rel.code ? bres_rel.code : 1, bres_rel.output.c_str());
                return bres_rel.code ? bres_rel.code : 1;
            }
            vector<string> dcmd_rel = { disasm, "-d", "--no-show-raw-insn" };
            if (is_x86) { dcmd_rel.push_back("-M"); dcmd_rel.push_back("intel"); }
            dcmd_rel.push_back(bin_rel);
            auto dres_rel = RunProcess(dcmd_rel);
            if (!dres_rel.started || dres_rel.code != 0) {
                fprintf(stderr, "error: goose asm --verify-gates: real --release disassembly failed (exit %d)\n%s\n",
                        dres_rel.code ? dres_rel.code : 1, dres_rel.output.c_str());
                return dres_rel.code ? dres_rel.code : 1;
            }
            {
                SymBlock rcur;
                bool rin = false;
                for (size_t pos = 0; pos < dres_rel.output.size(); ) {
                    auto nl = dres_rel.output.find('\n', pos);
                    if (nl == string::npos) nl = dres_rel.output.size();
                    string line = dres_rel.output.substr(pos, nl - pos);
                    pos = nl + 1;
                    if (!line.empty() && line.back() == '\r') line.pop_back();
                    auto lt = line.find('<');
                    auto gt = lt == string::npos ? string::npos : line.find(">:", lt + 1);
                    if (lt != string::npos && gt != string::npos && gt + 2 == line.size()) {
                        if (rin) { all_syms_rel[rcur.sym] = std::move(rcur); rcur = {}; rin = false; }
                        rcur.sym = line.substr(lt + 1, gt - lt - 1);
                        rin = true;
                        continue;
                    }
                    if (rin) {
                        if (line.empty()) { all_syms_rel[rcur.sym] = std::move(rcur); rcur = {}; rin = false; continue; }
                        rcur.lines.push_back(std::move(line));
                    }
                }
                if (rin) all_syms_rel[rcur.sym] = std::move(rcur);
            }
        }
        auto trim_sv = [](string_view s) -> string_view {
            while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
            while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) s.remove_suffix(1);
            return s;
        };
        auto reg_family = [](string_view r) -> string {
            if (r == "al" || r == "ah" || r == "ax" || r == "eax" || r == "rax") return "ax";
            if (r == "bl" || r == "bh" || r == "bx" || r == "ebx" || r == "rbx") return "bx";
            if (r == "cl" || r == "ch" || r == "cx" || r == "ecx" || r == "rcx") return "cx";
            if (r == "dl" || r == "dh" || r == "dx" || r == "edx" || r == "rdx") return "dx";
            if (r == "sil" || r == "si" || r == "esi" || r == "rsi") return "si";
            if (r == "dil" || r == "di" || r == "edi" || r == "rdi") return "di";
            if (r == "bpl" || r == "bp" || r == "ebp" || r == "rbp") return "bp";
            if (r == "spl" || r == "sp" || r == "esp" || r == "rsp") return "sp";
            if (r.size() >= 2 && r[0] == 'r' && isdigit((unsigned char)r[1])) {
                size_t j = 1;
                while (j < r.size() && isdigit((unsigned char)r[j])) j++;
                return string(r.substr(0, j));
            }
            if (r.size() >= 4 && (r.rfind("xmm", 0) == 0 || r.rfind("ymm", 0) == 0 || r.rfind("zmm", 0) == 0))
                return cat("v", r.substr(3));
            return string(r);
        };
        auto check_secure_zero_survived = [&](const vector<string> &roots) -> bool {
            vector<string> q;
            unordered_set<string> vis;
            for (auto &rs : roots) if (vis.insert(rs).second) q.push_back(rs);
            for (size_t qi = 0; qi < q.size(); qi++) {
                auto it = all_syms.find(q[qi]);
                if (it == all_syms.end()) continue;
                unordered_set<string> zero_regs;
                for (auto &ln : it->second.lines) {
                    string low = ln;
                    for (char &ch : low) ch = (char)tolower((unsigned char)ch);
                    // Explicit wipe call targets or string-fill ops (`stos*`, `memset`).
                    if (low.find("gs_secure_zero") != string::npos ||
                        low.find("gs_volatile_zero") != string::npos ||
                        low.find("gs_zero_nt_bytes") != string::npos ||
                        low.find("memset_s") != string::npos ||
                        low.find("explicit_bzero") != string::npos ||
                        low.find("rtlsecurezeromemory") != string::npos ||
                        low.find("<memset") != string::npos ||
                        low.find("stosb") != string::npos || low.find("stosw") != string::npos ||
                        low.find("stosd") != string::npos || low.find("stosq") != string::npos)
                        return true;
                    // Parse `addr: [prefix...] mn ops` (stripping trailing `#`/`;` comments).
                    auto colon = low.find(':');
                    if (colon == string::npos) continue;
                    string_view rest = trim_sv(string_view(low).substr(colon + 1));
                    if (auto cm = rest.find('#'); cm != string_view::npos) rest = trim_sv(rest.substr(0, cm));
                    if (auto sm = rest.find(';'); sm != string_view::npos) rest = trim_sv(rest.substr(0, sm));
                    if (rest.empty()) continue;
                    string_view mn;
                    for (;;) {
                        auto sp = rest.find_first_of(" \t");
                        auto tok = sp == string_view::npos ? rest : rest.substr(0, sp);
                        if (tok == "rep" || tok == "repz" || tok == "repne" || tok == "bnd" ||
                            tok == "notrack" || tok == "lock" || tok == "data16") {
                            if (sp == string_view::npos) { rest = {}; break; }
                            rest = trim_sv(rest.substr(sp));
                            continue;
                        }
                        mn = tok;
                        rest = sp == string_view::npos ? string_view() : trim_sv(rest.substr(sp));
                        break;
                    }
                    if (mn.empty()) continue;
                    // Follow direct local calls / tail jumps
                    if ((mn == "call" || mn == "callq" || mn == "jmp" || mn == "jmpq" ||
                         (!is_x86 && (mn == "bl" || mn == "b"))) && !rest.empty()) {
                        auto lt = ln.find('<');
                        auto gtp = lt == string::npos ? string::npos : ln.find('>', lt + 1);
                        if (lt != string::npos && gtp != string::npos) {
                            string ts = ln.substr(lt + 1, gtp - lt - 1);
                            if (auto pl = ts.find('+'); pl != string::npos) ts.resize(pl);
                            if (auto at = ts.find('@'); at != string::npos) ts.resize(at);
                            if (all_syms.count(ts) && vis.insert(ts).second) q.push_back(ts);
                        }
                        zero_regs.clear(); // calls clobber caller-saved regs
                        continue;
                    }
                    if (!is_x86) {
                        if ((mn == "str" || mn == "strb" || mn == "strh" || mn == "stp") && !rest.empty()) {
                            auto comma = rest.find(',');
                            auto src = comma == string_view::npos ? rest : trim_sv(rest.substr(0, comma));
                            if (src == "xzr" || src == "wzr") return true;
                            if (mn == "stp" && comma != string_view::npos) {
                                auto r2 = trim_sv(rest.substr(comma + 1));
                                auto c2 = r2.find(',');
                                auto src2 = c2 == string_view::npos ? r2 : trim_sv(r2.substr(0, c2));
                                if (src2 == "xzr" || src2 == "wzr") return true;
                            }
                        }
                        continue;
                    }
                    // x86: split operands cleanly (`dst, src1[, src2]`)
                    auto c1 = rest.find(',');
                    string_view dst = c1 == string_view::npos ? rest : trim_sv(rest.substr(0, c1));
                    string_view rhs = c1 == string_view::npos ? string_view() : trim_sv(rest.substr(c1 + 1));
                    // Detect memory store of exact zero (`0`/`0x0`) or tracked zero register:
                    // MUST have `[` in `dst` (before `,`) so memory loads (`mov rax, [rsp+8]`) NEVER match!
                    if (mn.rfind("mov", 0) == 0 || mn.rfind("vmov", 0) == 0) {
                        if (dst.find('[') != string_view::npos && !rhs.empty()) {
                            if (rhs == "0" || rhs == "0x0" || zero_regs.count(reg_family(rhs)))
                                return true;
                        } else if (!dst.empty() && dst.find('[') == string_view::npos) {
                            auto fam = reg_family(dst);
                            if (rhs == "0" || rhs == "0x0" || zero_regs.count(reg_family(rhs)))
                                zero_regs.insert(fam);
                            else
                                zero_regs.erase(fam);
                        }
                        continue;
                    }
                    // Self-xor zeroing idiom (`xor eax, eax`, `xorps xmm0, xmm0`, `vxorps xmm0, xmm0, xmm0`, `vpxor ymm0, ymm0, ymm0`)
                    if (mn == "xor" || mn == "pxor" || mn == "xorps" || mn == "xorpd" ||
                        mn == "vxorps" || mn == "vxorpd" || mn == "vpxor" || mn == "vpxord") {
                        auto c2 = rhs.find(',');
                        if (c2 == string_view::npos) {
                            if (!dst.empty() && dst == rhs && dst.find('[') == string_view::npos)
                                zero_regs.insert(reg_family(dst));
                            else if (!dst.empty() && dst.find('[') == string_view::npos)
                                zero_regs.erase(reg_family(dst));
                        } else {
                            auto s1 = trim_sv(rhs.substr(0, c2));
                            auto s2 = trim_sv(rhs.substr(c2 + 1));
                            if (!dst.empty() && dst.find('[') == string_view::npos) {
                                if (!s1.empty() && s1 == s2) zero_regs.insert(reg_family(dst));
                                else zero_regs.erase(reg_family(dst));
                            }
                        }
                        continue;
                    }
                    // Any other instruction writing a register invalidates its zero tracking.
                    if (!dst.empty() && dst.find('[') == string_view::npos &&
                        mn != "cmp" && mn != "test" && mn != "push" && mn != "nop") {
                        zero_regs.erase(reg_family(dst));
                    }
                }
            }
            return false;
        };
        // `54A-ASM-CT-MEM-EXTERN`: Reject un-scrubbed `#secret` local stack-frame spills across roots & local callees.
        // Tracks per-slot dirty state & early returns so entry-time zero-init, unrelated single-slot zero stores,
        // red-zone/home-space/ARM64 pre-index spills, and early returns before a wipe can NEVER mask unscrubbed secrets.
        auto has_unscrubbed_secret_spill = [&](const vector<string> &roots) -> string {
            auto is_callee_saved = [&](string_view r) -> bool {
                if (is_x86) {
                    if (r == "rbx" || r == "rbp" || r == "r12" || r == "r13" || r == "r14" || r == "r15")
                        return true;
                    #ifdef _WIN32
                    if (r == "rdi" || r == "rsi") return true;
                    if (r.size() >= 4 && r.rfind("xmm", 0) == 0) {
                        int idx = atoi(string(r.substr(3)).c_str());
                        return idx >= 6 && idx <= 15;
                    }
                    #endif
                    return false;
                }
                if (r == "fp" || r == "lr") return true;
                if (r.size() >= 2 && (r[0] == 'x' || r[0] == 'd' || r[0] == 'q') && isdigit((unsigned char)r[1])) {
                    int idx = atoi(string(r.substr(1)).c_str());
                    return r[0] == 'x' ? (idx >= 19 && idx <= 30) : (idx >= 8 && idx <= 15);
                }
                return false;
            };
            vector<string> q;
            unordered_set<string> vis;
            for (auto &rs : roots) if (vis.insert(rs).second) q.push_back(rs);
            for (size_t qi = 0; qi < q.size(); qi++) {
                const string &rs = q[qi];
                auto it = all_syms.find(rs);
                if (it == all_syms.end()) continue;
                bool past_prologue = false;
                unordered_set<string> zero_regs, stack_ptr_regs;
                string canary_reg;
                unordered_map<string, string> dirty_slots;
                for (int64_t li = 0; li < (int64_t)it->second.lines.size(); li++) {
                    const auto &ln = it->second.lines[li];
                    string low = ln;
                    for (char &ch : low) ch = (char)tolower((unsigned char)ch);
                    if (low.find("gs_secure_zero") != string::npos ||
                        low.find("gs_volatile_zero") != string::npos ||
                        low.find("gs_zero_nt_bytes") != string::npos ||
                        low.find("memset_s") != string::npos ||
                        low.find("explicit_bzero") != string::npos ||
                        low.find("rtlsecurezeromemory") != string::npos) {
                        dirty_slots.clear();
                        if (low.find("call") != string::npos ||
                            (!is_x86 && (low.find("\tbl\t") != string::npos || low.find(" bl ") != string::npos ||
                                         low.find("\tblr\t") != string::npos || low.find(" blr ") != string::npos))) {
                            zero_regs.clear();
                            stack_ptr_regs.clear();
                        }
                        continue;
                    }
                    auto colon = low.find(':');
                    if (colon == string::npos) continue;
                    string_view rest = trim_sv(string_view(low).substr(colon + 1));
                    if (auto cm = rest.find('#'); cm != string_view::npos) rest = trim_sv(rest.substr(0, cm));
                    if (auto sm = rest.find(';'); sm != string_view::npos) rest = trim_sv(rest.substr(0, sm));
                    if (rest.empty() || rest[0] == '.') continue;
                    string_view mn;
                    for (;;) {
                        auto sp = rest.find_first_of(" \t");
                        auto tok = sp == string_view::npos ? rest : rest.substr(0, sp);
                        if (tok == "rep" || tok == "repz" || tok == "repne" || tok == "bnd" ||
                            tok == "notrack" || tok == "lock" || tok == "data16") {
                            if (sp == string_view::npos) { rest = {}; break; }
                            rest = trim_sv(rest.substr(sp));
                            continue;
                        }
                        mn = tok;
                        rest = sp == string_view::npos ? string_view() : trim_sv(rest.substr(sp));
                        break;
                    }
                    if (mn.empty()) continue;
                    if (mn == "stos" || mn == "stosb" || mn == "stosw" || mn == "stosd" || mn == "stosq") {
                        if (zero_regs.count("ax")) dirty_slots.clear();
                        continue;
                    }
                    if (mn == "ret" || mn == "retq") {
                        if (!dirty_slots.empty())
                            return cat(rs, ": forbidden unscrubbed #secret stack spill: ", dirty_slots.begin()->second);
                        continue;
                    }
                    if (is_x86 && mn == "sub" && (rest.rfind("rsp,", 0) == 0 || rest.rfind("esp,", 0) == 0)) continue;
                    if (!is_x86 && mn == "sub" && rest.rfind("sp, sp,", 0) == 0) continue;
                    if (mn == "push" || mn == "endbr64" || (mn == "mov" && rest == "rbp, rsp") ||
                        (mn == "lea" && rest.rfind("rbp, [rsp", 0) == 0) ||
                        (!is_x86 && ((mn == "mov" && (rest == "x29, sp" || rest == "fp, sp")) ||
                                     (mn == "add" && (rest.rfind("x29, sp,", 0) == 0 || rest.rfind("fp, sp,", 0) == 0)))))
                        continue;
                    if ((mn == "call" || mn == "callq" || (!is_x86 && (mn == "bl" || mn == "blr"))) && !rest.empty()) {
                        auto lt = ln.find('<');
                        auto gtp = lt == string::npos ? string::npos : ln.find('>', lt + 1);
                        if (lt != string::npos && gtp != string::npos) {
                            string ts = ln.substr(lt + 1, gtp - lt - 1);
                            if (auto pl = ts.find('+'); pl != string::npos) ts.resize(pl);
                            if (auto at = ts.find('@'); at != string::npos) ts.resize(at);
                            if (all_syms.count(ts)) {
                                if (check_secure_zero_survived({ ts })) dirty_slots.clear();
                                else if (vis.insert(ts).second) q.push_back(ts);
                            }
                        }
                        zero_regs.clear();
                        stack_ptr_regs.clear();
                        past_prologue = true;
                        continue;
                    }
                    auto c1 = rest.find(',');
                    string_view dst = c1 == string_view::npos ? rest : trim_sv(rest.substr(0, c1));
                    string_view rhs = c1 == string_view::npos ? string_view() : trim_sv(rest.substr(c1 + 1));
                    auto stack_slot_key = [&](string_view mem, bool &is_dyn) -> string {
                        is_dyn = false;
                        auto lb = mem.find('[');
                        auto rb = lb == string_view::npos ? string_view::npos : mem.find(']', lb + 1);
                        if (lb == string_view::npos || rb == string_view::npos) return "";
                        string_view expr = trim_sv(mem.substr(lb + 1, rb - lb - 1));
                        bool refs_stk = (mem.find("[rsp") != string_view::npos ||
                                         mem.find("[rbp") != string_view::npos ||
                                         (!is_x86 && (mem.find("[sp") != string_view::npos ||
                                                      mem.find("[x29") != string_view::npos ||
                                                      mem.find("[fp") != string_view::npos)));
                        int reg_cnt = 0;
                        size_t pos = 0;
                        while (pos < expr.size()) {
                            while (pos < expr.size() && !isalnum((unsigned char)expr[pos])) pos++;
                            size_t st = pos;
                            while (pos < expr.size() && isalnum((unsigned char)expr[pos])) pos++;
                            if (pos > st && isalpha((unsigned char)expr[st])) {
                                string_view tk = expr.substr(st, pos - st);
                                if (tk != "x" && tk != "ptr") {
                                    auto fam = reg_family(tk);
                                    if (stack_ptr_regs.count(fam)) { refs_stk = true; is_dyn = true; }
                                    if (fam != "sp" && fam != "bp" && fam != "x29" && fam != "fp") reg_cnt++;
                                }
                            }
                        }
                        if (!refs_stk) return "";
                        if (reg_cnt > 0) is_dyn = true;
                        if (is_dyn) return "*dyn*";
                        string norm;
                        for (char ch : expr) if (ch != ' ' && ch != '\t') norm += ch;
                        return norm;
                    };
                    if (is_x86 && mn == "lea" && dst.find('[') == string_view::npos) {
                        auto df = reg_family(dst);
                        zero_regs.erase(df);
                        bool dummy_dyn = false;
                        if (!stack_slot_key(rhs, dummy_dyn).empty()) stack_ptr_regs.insert(df);
                        else stack_ptr_regs.erase(df);
                        past_prologue = true;
                        continue;
                    }
                    if (!is_x86 && mn == "add" && dst.find('[') == string_view::npos) {
                        auto df = reg_family(dst);
                        auto c2 = rhs.find(',');
                        string_view s1 = c2 == string_view::npos ? rhs : trim_sv(rhs.substr(0, c2));
                        if (s1 == "sp" || s1 == "x29" || s1 == "fp" || stack_ptr_regs.count(reg_family(s1)))
                            stack_ptr_regs.insert(df);
                        else stack_ptr_regs.erase(df);
                        past_prologue = true;
                        continue;
                    }
                    bool is_x86_rmw_store = is_x86 && dst.find('[') != string_view::npos &&
                                            (mn == "xor" || mn == "add" || mn == "sub" || mn == "or" || mn == "and");
                    if (is_x86 && (mn.rfind("mov", 0) == 0 || mn.rfind("vmov", 0) == 0 || is_x86_rmw_store)) {
                        if (dst.find('[') != string_view::npos && !rhs.empty()) {
                            bool is_dyn = false;
                            string sk = stack_slot_key(dst, is_dyn);
                            if (!sk.empty()) {
                                bool is_zero = !is_x86_rmw_store &&
                                               (rhs == "0" || rhs == "0x0" || zero_regs.count(reg_family(rhs)));
                                if (is_zero) {
                                    if (is_dyn) dirty_slots.clear();
                                    else dirty_slots.erase(sk);
                                } else if (!canary_reg.empty() && reg_family(rhs) == canary_reg) {
                                    canary_reg.clear(); // GCC -fstack-protector canary save (not user secret data)
                                } else if (past_prologue || !is_callee_saved(rhs)) {
                                    dirty_slots[sk] = ln;
                                }
                                if (!past_prologue && is_callee_saved(rhs)) continue;
                            }
                        } else if (!dst.empty() && dst.find('[') == string_view::npos) {
                            auto df = reg_family(dst);
                            if (rhs.find("fs:0x28") != string_view::npos || rhs.find("gs:0x28") != string_view::npos)
                                canary_reg = df;
                            else if (canary_reg == df)
                                canary_reg.clear();
                            if (rhs == "0" || rhs == "0x0" || zero_regs.count(reg_family(rhs)))
                                zero_regs.insert(df);
                            else
                                zero_regs.erase(df);
                            if (rhs == "rsp" || rhs == "rbp" || stack_ptr_regs.count(reg_family(rhs)))
                                stack_ptr_regs.insert(df);
                            else
                                stack_ptr_regs.erase(df);
                        }
                    } else if (is_x86 && (mn == "xor" || mn == "pxor" || mn == "xorps" || mn == "xorpd" ||
                                          mn == "vxorps" || mn == "vxorpd" || mn == "vpxor" || mn == "vpxord")) {
                        auto c2 = rhs.find(',');
                        if (!dst.empty() && dst.find('[') == string_view::npos) {
                            auto df = reg_family(dst);
                            stack_ptr_regs.erase(df);
                            if (c2 == string_view::npos) {
                                if (dst == rhs) zero_regs.insert(df);
                                else zero_regs.erase(df);
                            } else {
                                auto s1 = trim_sv(rhs.substr(0, c2));
                                auto s2 = trim_sv(rhs.substr(c2 + 1));
                                if (!s1.empty() && s1 == s2) zero_regs.insert(df);
                                else zero_regs.erase(df);
                            }
                        }
                    } else if (!is_x86 && (mn == "str" || mn == "strb" || mn == "strh" ||
                                           mn == "stur" || mn == "sturb" || mn == "sturh" || mn == "stp")) {
                        bool is_dyn = false;
                        string sk = stack_slot_key(rhs, is_dyn);
                        if (!sk.empty()) {
                            bool is_zero = (dst == "xzr" || dst == "wzr");
                            bool cs_save = is_callee_saved(dst);
                            if (mn == "stp") {
                                auto c2 = rhs.find(',');
                                string_view src2 = c2 == string_view::npos ? string_view() : trim_sv(rhs.substr(0, c2));
                                is_zero = is_zero && (src2 == "xzr" || src2 == "wzr");
                                cs_save = cs_save && is_callee_saved(src2);
                            }
                            if (is_zero) {
                                if (is_dyn) dirty_slots.clear();
                                else dirty_slots.erase(sk);
                            } else if (past_prologue || !cs_save) {
                                dirty_slots[sk] = ln;
                            }
                            if (!past_prologue && cs_save) continue;
                        }
                    } else if (!dst.empty() && dst.find('[') == string_view::npos &&
                               mn != "cmp" && mn != "test" && mn != "push" && mn != "nop") {
                        auto df = reg_family(dst);
                        zero_regs.erase(df);
                        bool keep_sp_arith = stack_ptr_regs.count(df) &&
                                             (mn == "inc" || mn == "dec" ||
                                              ((mn == "add" || mn == "sub") && !rhs.empty() &&
                                               (isdigit((unsigned char)rhs[0]) || rhs[0] == '-' || rhs[0] == '+')));
                        if (!keep_sp_arith) stack_ptr_regs.erase(df);
                    }
                    past_prologue = true;
                }
                if (!dirty_slots.empty()) {
                    return cat(rs, ": forbidden unscrubbed #secret stack spill: ", dirty_slots.begin()->second);
                }
            }
            return "";
        };
        struct GateRes {
            string qname, status, detail;
            bool is_cf = false, is_ct = false, is_sec = false, is_vec = false, is_gpu = false, has_sz = false;
            size_t syms = 0, insns = 0, traps = 0, ct_viols = 0, vec_misses = 0, ptx_spills = 0;
            bool sz_missing = false;
        };
        vector<GateRes> gres;
        size_t n_checked = 0, n_passed = 0, n_failed = 0, release_syms_audited = 0;
        for (auto &gt : gate_targets) {
            string eff_ct = !ct_mode.empty() ? ct_mode : ((gt.is_ct_loop || (gt.is_stdlib && !gt.is_ct_strict)) ? "loop" : "strict");
            GateRes gr;
            gr.qname = gt.qname;
            gr.is_cf = gt.is_checkfree; gr.is_ct = gt.is_ct; gr.is_sec = gt.is_secret;
            gr.is_vec = gt.is_vec; gr.is_gpu = gt.is_gpu; gr.has_sz = gt.has_secure_zero;
            vector<string> syms;
            for (auto &[sname, sb] : all_syms) {
                if (is_goose_exact(sname, gt.qname) || is_goose_exact(sname, gt.mangled))
                    syms.push_back(sname);
            }
            std::sort(syms.begin(), syms.end());
            gr.syms = syms.size();
            bool need_cpu_sym = gt.is_checkfree || gt.is_ct || gt.is_secret || gt.has_secure_zero;
            // Uncalled stdlib `@constant_time` helpers are dead-stripped from the binary — skip silently!
            if (gt.is_stdlib && syms.empty()) continue;
            if (need_cpu_sym && syms.empty()) {
                n_checked++;
                gr.status = "FAIL";
                gr.detail = "verified target missing from audit binary (inlined, dead-stripped, or uncalled)";
                n_failed++;
                gres.push_back(std::move(gr));
                continue;
            }
            n_checked++;
            if (need_cpu_sym) {
                if (gt.is_checkfree || gt.is_ct || gt.is_secret)
                    gr.traps = count_sym_traps_transitive(syms, gr.insns);
                if (gt.is_ct || gt.is_secret) {
                    size_t ct_insns = 0, ct_callees = 0;
                    vector<string> ct_viols;
                    run_ct_check(syms, eff_ct, ct_insns, ct_callees, ct_viols);
                    if (gt.is_secret) {
                        auto sp_err = has_unscrubbed_secret_spill(syms);
                        if (!sp_err.empty()) ct_viols.push_back(std::move(sp_err));
                    }
                    gr.ct_viols = ct_viols.size();
                    if (!ct_viols.empty() && gr.detail.empty()) gr.detail = ct_viols[0];
                }
                if (gt.has_secure_zero && !check_secure_zero_survived(syms)) {
                    gr.sz_missing = true;
                    if (gr.detail.empty()) gr.detail = "secure_zero wipe eliminated by optimizer";
                }
                // Audit matching symbols in the real `--release` binary (without `GS_KEEP_VERIFIED_SYMS`)!
                if (!all_syms_rel.empty()) {
                    vector<string> rel_syms;
                    for (auto &[sname, sb] : all_syms_rel) {
                        if (is_goose_exact(sname, gt.qname) || is_goose_exact(sname, gt.mangled))
                            rel_syms.push_back(sname);
                    }
                    if (!rel_syms.empty()) {
                        std::sort(rel_syms.begin(), rel_syms.end());
                        release_syms_audited += rel_syms.size();
                        all_syms.swap(all_syms_rel);
                        size_t r_insns = 0;
                        if (gt.is_checkfree || gt.is_ct || gt.is_secret)
                            gr.traps += count_sym_traps_transitive(rel_syms, r_insns);
                        if (gt.is_ct || gt.is_secret) {
                            size_t ct_insns = 0, ct_callees = 0;
                            vector<string> ct_viols;
                            run_ct_check(rel_syms, eff_ct, ct_insns, ct_callees, ct_viols);
                            if (gt.is_secret) {
                                auto sp_err = has_unscrubbed_secret_spill(rel_syms);
                                if (!sp_err.empty()) ct_viols.push_back(std::move(sp_err));
                            }
                            gr.ct_viols += ct_viols.size();
                            if (!ct_viols.empty() && gr.detail.empty()) gr.detail = cat("[release] ", ct_viols[0]);
                        }
                        if (gt.has_secure_zero && !check_secure_zero_survived(rel_syms)) {
                            gr.sz_missing = true;
                            if (gr.detail.empty()) gr.detail = "[release] secure_zero wipe eliminated by optimizer";
                        }
                        all_syms.swap(all_syms_rel);
                    } else if (gt.has_secure_zero) {
                        // Inlined into caller/main in real `--release`: verify wipe still survives in `main`!
                        vector<string> main_syms;
                        for (auto &[sname, sb] : all_syms_rel) {
                            if (is_goose_exact(sname, "main") || sname == "main" || sname == "goose_main")
                                main_syms.push_back(sname);
                        }
                        if (!main_syms.empty()) {
                            release_syms_audited += main_syms.size();
                            all_syms.swap(all_syms_rel);
                            if (!check_secure_zero_survived(main_syms)) {
                                gr.sz_missing = true;
                                if (gr.detail.empty()) gr.detail = "[release] inlined secure_zero wipe eliminated by optimizer";
                            }
                            all_syms.swap(all_syms_rel);
                        }
                    }
                }
            }
            if (gt.is_vec) {
                for (auto &vm : vec_misses) {
                    bool by_cfn = !vm.cfn.empty() &&
                                  (is_goose_exact(vm.cfn, gt.qname) || is_goose_exact(vm.cfn, gt.mangled));
                    bool by_loc = !vm.base.empty() && vm.base == gt.src_base &&
                                  vm.line >= gt.start_line && vm.line <= gt.end_line;
                    bool by_sym = vm.cfn.empty() && vm.base.empty() &&
                                  (vm.text.find(gt.mangled) != string::npos || vm.text.find(gt.qname) != string::npos);
                    if (by_cfn || by_loc || by_sym) {
                        gr.vec_misses++;
                        if (gr.detail.empty()) gr.detail = vm.text;
                    }
                }
            }
            if (gt.is_gpu) {
                for (auto &cand : { gt.mangled, gt.leaf, gt.qname }) {
                    auto it = ptx_local_spills.find(cand);
                    if (it != ptx_local_spills.end()) {
                        gr.ptx_spills = max(gr.ptx_spills, it->second);
                        break;
                    }
                }
                if (gr.ptx_spills > 0 && gr.detail.empty())
                    gr.detail = cat("PTX kernel emitted ", gr.ptx_spills, " .local spill op(s) (0 B gate violated)");
            }
            bool ok = (gr.traps == 0) && (gr.ct_viols == 0) && (gr.vec_misses == 0) &&
                      (gr.ptx_spills == 0) && !gr.sz_missing;
            if (ok) {
                gr.status = "PASS";
                n_passed++;
            } else {
                gr.status = "FAIL";
                if (gr.detail.empty()) gr.detail = cat(gr.traps, " trap call(s) survived post-codegen");
                n_failed++;
            }
            gres.push_back(std::move(gr));
        }
        bool overall = (n_failed == 0);
        if (fmt == "json") {
            printf("{\"schema\":\"gfork.asm_gates.v1\",\"file\":%s,\"verdict\":\"%s\","
                   "\"checked\":%zu,\"passed\":%zu,\"failed\":%zu,\"release_syms_audited\":%zu,\"gates\":[",
                   JsonQ(file).c_str(), overall ? "PASS" : "FAIL", n_checked, n_passed, n_failed, release_syms_audited);
            for (size_t gi = 0; gi < gres.size(); gi++) {
                auto &g = gres[gi];
                printf("%s{\"fn\":%s,\"checkfree\":%s,\"constant_time\":%s,\"secret\":%s,"
                       "\"secure_zero\":%s,\"vec_target\":%s,\"gpu_kernel\":%s,"
                       "\"status\":%s,\"syms\":%zu,\"insns\":%zu,\"traps\":%zu,\"ct_violations\":%zu,"
                       "\"vec_missed\":%zu,\"ptx_local_spills\":%zu,\"detail\":%s}",
                       gi ? "," : "", JsonQ(g.qname).c_str(),
                       g.is_cf ? "true" : "false", g.is_ct ? "true" : "false", g.is_sec ? "true" : "false",
                       g.has_sz ? "true" : "false", g.is_vec ? "true" : "false", g.is_gpu ? "true" : "false",
                       JsonQ(g.status).c_str(), g.syms, g.insns, g.traps, g.ct_viols,
                       g.vec_misses, g.ptx_spills, JsonQ(g.detail).c_str());
            }
            printf("]}\n");
        } else {
            printf("; [goose asm --verify-gates] %s: %s (checked=%zu passed=%zu failed=%zu release_syms_audited=%zu)\n",
                   file.c_str(), overall ? "PASS" : "FAIL", n_checked, n_passed, n_failed, release_syms_audited);
            for (auto &g : gres) {
                printf("  [%s] %s (insns=%zu traps=%zu ct_viols=%zu vec_missed=%zu ptx_spills=%zu%s%s)\n",
                       g.status.c_str(), g.qname.c_str(), g.insns, g.traps, g.ct_viols,
                       g.vec_misses, g.ptx_spills,
                       g.detail.empty() ? "" : " - ", g.detail.c_str());
            }
        }
        return overall ? 0 : 1;
    }
    if (matches.empty()) {
        fprintf(stderr, "error: goose asm: no symbol matching `%s` found in %s (may have been inlined, dead-stripped, or built with MSVC cl.exe without symbols)\n",
                fn_filter.c_str(), file.c_str());
        return 1;
    }
    bool any_exact = false;
    for (auto &m : matches) if (m.exact) { any_exact = true; break; }
    bool json_out = (fmt == "json");
    size_t total_insns = 0, simd_ops = 0, cmov_ops = 0, stack_ops = 0, trap_calls = 0;
    size_t branch_ops = 0, jcc_32b_cliffs = 0;
    size_t avx_sse_transitions = 0, false_dep_ops = 0;
    uint64_t code_bytes = 0;
    vector<string> matched_syms;
    string mca_body, mca_scoped;
    bool mca_in_region = false, mca_has_region = false;
    auto parse_hex_addr = [](const string &l, size_t colon, uint64_t &addr) -> bool {
        size_t s = 0;
        while (s < colon && (l[s] == ' ' || l[s] == '\t')) s++;
        if (s >= colon) return false;
        uint64_t v = 0;
        bool any = false;
        for (size_t i = s; i < colon; i++) {
            char ch = l[i];
            uint64_t d = 0;
            if (ch >= '0' && ch <= '9') d = (uint64_t)(ch - '0');
            else if (ch >= 'a' && ch <= 'f') d = (uint64_t)(ch - 'a' + 10);
            else if (ch >= 'A' && ch <= 'F') d = (uint64_t)(ch - 'A' + 10);
            else return false;
            v = (v << 4) | d;
            any = true;
        }
        if (any) addr = v;
        return any;
    };
    auto is_mca_skip = [](const string &s) -> bool {
        auto sp = s.find_first_of(" \t");
        string_view mn = sp == string::npos ? string_view(s) : string_view(s).substr(0, sp);
        if (mn == "rep" || mn == "repz" || mn == "repne" || mn == "bnd" || mn == "notrack" ||
            mn == "data16" || mn == "cs" || mn == "lock") return true;
        if (mn.rfind("call", 0) == 0 || mn.rfind("jmp", 0) == 0 || mn.rfind("ret", 0) == 0 ||
            mn.rfind("nop", 0) == 0 || mn == "int3" || mn == "ud2" || mn == "endbr64" ||
            mn == "b" || mn == "bl" || mn == "br" || mn == "blr" || mn.rfind("b.", 0) == 0 ||
            mn == "cbz" || mn == "cbnz" || mn == "tbz" || mn == "tbnz") return true;
        if (is_x86 && !mn.empty() && mn[0] == 'j') return true;
        if (s.find("rip") != string::npos) return true;
        return false;
    };
    for (auto &m : matches) {
        if (any_exact && !m.exact) continue;
        matched_syms.push_back(m.sym);
        mca_in_region = false;
        bool avx_dirty = false;
        uint64_t first_addr = 0, last_addr = 0;
        bool has_addr = false;
        if (!json_out) printf("; ==== %s (%s) ====\n", m.sym.c_str(), disasm.c_str());
        struct DecInsn { uint64_t addr; bool has_a; string insn; };
        vector<DecInsn> dins;
        dins.reserve(m.lines.size());
        for (auto &l : m.lines) {
            if (!json_out) printf("%s\n", l.c_str());
            auto colon = l.find(':');
            if (colon == string::npos) continue;
            uint64_t addr = 0;
            bool ha = parse_hex_addr(l, colon, addr);
            if (ha) {
                if (!has_addr) { first_addr = addr; has_addr = true; }
                last_addr = addr;
            }
            auto rest = l.substr(colon + 1);
            auto first = rest.find_first_not_of(" \t");
            if (first == string::npos) continue;
            auto insn = rest.substr(first);
            if (insn.empty() || insn[0] == ';' || insn[0] == '.') continue;
            dins.push_back({ addr, ha, std::move(insn) });
        }
        for (size_t di = 0; di < dins.size(); di++) {
            const auto &insn = dins[di].insn;
            total_insns++;
            if (insn.find("xmm") != string::npos || insn.find("ymm") != string::npos ||
                insn.find("zmm") != string::npos || insn.find("crc32") != string::npos ||
                insn.find("pclmul") != string::npos || (!is_x86 && insn.find(".16b") != string::npos))
                simd_ops++;
            if (insn.find("cmov") != string::npos || (!is_x86 && insn.find("csel") != string::npos)) cmov_ops++;
            if (insn.find("[rsp") != string::npos || insn.find("[rbp") != string::npos ||
                (!is_x86 && insn.find("[sp") != string::npos)) stack_ops++;
            if (InsnIsRuntimeTrap(insn))
                trap_calls++;
            // CP-188a: 32-byte JCC boundary cliff scanner + Travis Downs x86 microarch hazard counters (0 allocs).
            if (is_x86) {
                auto ascii_lo = [](char c) -> char { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; };
                auto ieq = [&](string_view a, string_view b) -> bool {
                    if (a.size() != b.size()) return false;
                    for (size_t i = 0; i < a.size(); i++) if (ascii_lo(a[i]) != b[i]) return false;
                    return true;
                };
                auto is_ident = [](char c) -> bool {
                    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
                };
                auto has_simd_reg = [&](string_view s, char fam) -> bool {
                    for (size_t i = 0; i + 3 < s.size(); i++) {
                        if (ascii_lo(s[i]) == fam && ascii_lo(s[i + 1]) == 'm' && ascii_lo(s[i + 2]) == 'm' &&
                            s[i + 3] >= '0' && s[i + 3] <= '9' && (i == 0 || !is_ident(s[i - 1])))
                            return true;
                    }
                    return false;
                };
                string_view iv = insn;
                string_view mn;
                for (;;) {
                    auto sp = iv.find_first_of(" \t");
                    auto tok = sp == string_view::npos ? iv : iv.substr(0, sp);
                    if (ieq(tok, "rep") || ieq(tok, "repz") || ieq(tok, "repe") || ieq(tok, "repne") ||
                        ieq(tok, "repnz") || ieq(tok, "bnd") || ieq(tok, "notrack") || ieq(tok, "cs") ||
                        ieq(tok, "ds") || ieq(tok, "data16") || ieq(tok, "lock") || ieq(tok, "{vex}") ||
                        ieq(tok, "{evex}")) {
                        if (sp == string_view::npos) { mn = {}; break; }
                        iv.remove_prefix(sp);
                        auto n2 = iv.find_first_not_of(" \t");
                        if (n2 == string_view::npos) { mn = {}; break; }
                        iv.remove_prefix(n2);
                        continue;
                    }
                    mn = tok;
                    break;
                }
                if (!mn.empty() && (mn[0] == 'j' || mn[0] == 'J')) {
                    branch_ops++;
                    if (dins[di].has_a) {
                        uint64_t a0 = dins[di].addr;
                        uint64_t a1 = (di + 1 < dins.size() && dins[di + 1].has_a && dins[di + 1].addr > a0 &&
                                       dins[di + 1].addr - a0 <= 16) ? dins[di + 1].addr : (a0 + 2);
                        if (((a0 >> 5) != ((a1 - 1) >> 5)) || ((a1 & 31u) == 0))
                            jcc_32b_cliffs++;
                    }
                }
                // `53C-BENCH-REAVAL-RIVALS` (Travis Downs microarch hazard counters, zero-alloc string_view):
                // (1) AVX-256/512 -> legacy non-VEX SSE transitions without `vzeroupper`,
                // (2) Partial-register / false-dependency instructions (both SSE and VEX scalar forms + AT&T suffixes).
                if (!mn.empty()) {
                    string_view ops_raw = (iv.size() > mn.size()) ? iv.substr(mn.size()) : string_view{};
                    if (auto hc = ops_raw.find('#'); hc != string_view::npos) ops_raw = ops_raw.substr(0, hc);
                    if (auto sc = ops_raw.find(';'); sc != string_view::npos) ops_raw = ops_raw.substr(0, sc);
                    if (auto ac = ops_raw.find('<'); ac != string_view::npos) ops_raw = ops_raw.substr(0, ac);
                    char m0 = ascii_lo(mn[0]);
                    if (ieq(mn, "vzeroupper") || ieq(mn, "vzeroall") || ieq(mn, "ret") || ieq(mn, "retq")) {
                        avx_dirty = false;
                    } else if (m0 == 'v' && (has_simd_reg(ops_raw, 'y') || has_simd_reg(ops_raw, 'z'))) {
                        avx_dirty = true;
                    } else if (avx_dirty && m0 != 'v' && has_simd_reg(ops_raw, 'x')) {
                        avx_sse_transitions++;
                        avx_dirty = false;
                    }
                    string_view core = (m0 == 'v' && mn.size() > 1) ? mn.substr(1) : mn;
                    bool is_fdep = false;
                    if (m0 != 'v') {
                        is_fdep = ieq(mn, "popcnt") || ieq(mn, "popcntw") || ieq(mn, "popcntl") || ieq(mn, "popcntq") ||
                                  ieq(mn, "tzcnt")  || ieq(mn, "tzcntw")  || ieq(mn, "tzcntl")  || ieq(mn, "tzcntq")  ||
                                  ieq(mn, "lzcnt")  || ieq(mn, "lzcntw")  || ieq(mn, "lzcntl")  || ieq(mn, "lzcntq");
                    }
                    if (!is_fdep) {
                        is_fdep = ieq(core, "cvtsi2sd") || ieq(core, "cvtsi2sdl") || ieq(core, "cvtsi2sdq") ||
                                  ieq(core, "cvtsi2ss") || ieq(core, "cvtsi2ssl") || ieq(core, "cvtsi2ssq") ||
                                  ieq(core, "sqrtsd")   || ieq(core, "sqrtss");
                    }
                    if (is_fdep) false_dep_ops++;
                }
            }
            auto clean = insn;
            if (insn.find("<gs_mca_begin") != string::npos || insn.find("<_gs_mca_begin") != string::npos) {
                mca_in_region = true; mca_has_region = true; continue;
            }
            if (insn.find("<gs_mca_end") != string::npos || insn.find("<_gs_mca_end") != string::npos) {
                mca_in_region = false; continue;
            }
            if (auto h = clean.find('#'); h != string::npos) clean.resize(h);
            if (auto a = clean.find('<'); a != string::npos) clean.resize(a);
            if (!is_mca_skip(clean)) {
                Append(mca_body, "  ", clean, "\n");
                if (mca_in_region) Append(mca_scoped, "  ", clean, "\n");
            }
        }
        if (has_addr && last_addr >= first_addr) code_bytes += (last_addr - first_addr) + 4;
    }
    if (!json_out)
        printf("\n; [goose asm summary] insns=%zu simd=%zu cmov=%zu stack_mem=%zu traps=%zu avx_sse=%zu false_dep=%zu\n",
               total_insns, simd_ops, cmov_ops, stack_ops, trap_calls, avx_sse_transitions, false_dep_ops);
    size_t ct_insns = 0, ct_callees = 0;
    vector<string> ct_violations;
    if (!ct_mode.empty()) {
        run_ct_check(matched_syms, ct_mode, ct_insns, ct_callees, ct_violations);
        if (!json_out) {
            if (ct_violations.empty()) {
                printf("; [goose asm --ct=%s] PASS (0 violations across %zu insns, %zu local callees)\n",
                       ct_mode.c_str(), ct_insns, ct_callees);
            } else {
                fprintf(stderr, "; [goose asm --ct=%s] FAIL (%zu violation(s) across %zu insns, %zu local callees):\n",
                        ct_mode.c_str(), ct_violations.size(), ct_insns, ct_callees);
                for (auto &v : ct_violations) fprintf(stderr, "  %s\n", v.c_str());
                return 1;
            }
        }
    }
    bool mca_available = false, mca_ok = false;
    double mca_ipc = 0.0, mca_rthroughput = 0.0, mca_uops_per_cycle = 0.0;
    double mca_dep_pct = 0.0, mca_res_pct = 0.0;
    int mca_total_cycles = 0, mca_total_uops = 0;
    string mca_err;
    auto parse_mca_num = [](string_view s, string_view key, double &val) -> bool {
        size_t pos = s.find(key);
        if (pos == string_view::npos) return false;
        pos += key.size();
        while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == ':')) pos++;
        if (pos >= s.size()) return false;
        char *endp = nullptr;
        double d = strtod(s.data() + pos, &endp);
        if (endp == s.data() + pos || !std::isfinite(d)) return false;
        val = d;
        return true;
    };
    if (use_mca) {
        auto mprobe = RunProcess({ "llvm-mca", "--version" });
        if (!mprobe.started || mprobe.code != 0) {
            mca_err = "llvm-mca not found on PATH";
            if (!json_out) fprintf(stderr, "note: llvm-mca not found on PATH; skipping port-pressure analysis\n");
        } else {
            mca_available = true;
            if (!mca_body.empty()) {
                const string &use_body = (mca_has_region && !mca_scoped.empty()) ? mca_scoped : mca_body;
                auto sfile = cat(work, "/mca.s");
                WriteFileMakingDirs(sfile, is_x86 ? cat(".intel_syntax noprefix\n.text\n# LLVM-MCA-BEGIN\n", use_body, "# LLVM-MCA-END\n")
                                                  : cat(".text\n// LLVM-MCA-BEGIN\n", use_body, "// LLVM-MCA-END\n"));
                vector<string> mcmd = { "llvm-mca", "--bottleneck-analysis" };
                if (json_out) mcmd.push_back("--json");
                if (!cpu.empty()) mcmd.push_back(cat("-mcpu=", cpu));
                mcmd.push_back(sfile);
                auto mres = RunProcess(mcmd);
                if (!mres.started || mres.code != 0) {
                    mca_err = cat("llvm-mca exited with code ", mres.code);
                    if (!json_out) fprintf(stderr, "warning: llvm-mca exited with code %d\n%s", mres.code, mres.output.c_str());
                } else {
                    mca_ok = true;
                    if (!json_out) {
                        printf("\n; ==== llvm-mca ====\n%s", mres.output.c_str());
                    } else {
                        size_t jb = mres.output.find('{');
                        if (jb != string::npos) {
                            string_view msv(mres.output.data() + jb, mres.output.size() - jb);
                            double dv = 0.0, dep_cyc = 0.0, res_cyc = 0.0;
                            if (parse_mca_num(msv, "\"IPC\"", dv)) mca_ipc = dv;
                            if (parse_mca_num(msv, "\"BlockRThroughput\"", dv)) mca_rthroughput = dv;
                            if (parse_mca_num(msv, "\"uOpsPerCycle\"", dv)) mca_uops_per_cycle = dv;
                            if (parse_mca_num(msv, "\"TotalCycles\"", dv)) mca_total_cycles = (int)dv;
                            if (parse_mca_num(msv, "\"TotaluOps\"", dv)) mca_total_uops = (int)dv;
                            if (parse_mca_num(msv, "\"DataDependencyCycles\"", dv)) dep_cyc = dv;
                            if (parse_mca_num(msv, "\"ResourcePressureCycles\"", dv)) res_cyc = dv;
                            if (mca_total_cycles > 0) {
                                mca_dep_pct = (100.0 * dep_cyc) / (double)mca_total_cycles;
                                mca_res_pct = (100.0 * res_cyc) / (double)mca_total_cycles;
                            }
                        }
                    }
                }
            }
        }
    }
    if (json_out) {
        double stack_ratio = total_insns > 0 ? ((double)stack_ops / (double)total_insns) : 0.0;
        const char *bstage = "balanced";
        if (code_bytes > 4096 || (jcc_32b_cliffs > 0 && branch_ops > 0 && jcc_32b_cliffs * 10 >= branch_ops))
            bstage = "frontend";
        else if (mca_ok && mca_dep_pct > mca_res_pct * 1.25 && mca_dep_pct >= 15.0)
            bstage = "dep_chain";
        else if (mca_ok && mca_res_pct >= 25.0)
            bstage = "port_pressure";
        // CP-213 / CP-188a: Structured `gfork.asm_mca.v1` JSON output for `tools/tune.goose` & `tools/sympathy.goose`.
        printf("{\"schema\":\"gfork.asm_mca.v1\",\"file\":%s,\"cpu\":%s,\"disasm\":%s,\"symbols\":[",
               JsonQ(file).c_str(), JsonQ(cpu.empty() ? "native" : cpu).c_str(), JsonQ(disasm).c_str());
        for (size_t i = 0; i < matched_syms.size(); i++)
            printf("%s%s", i ? "," : "", JsonQ(matched_syms[i]).c_str());
        printf("],\"insns\":%zu,\"code_bytes\":%llu,\"dsb_safe\":%s,\"simd\":%zu,\"cmov\":%zu,\"stack_mem\":%zu,\"stack_ratio\":%.4f,\"branch_ops\":%zu,\"jcc_32b_cliffs\":%zu,\"avx_sse_transitions\":%zu,\"false_dep_ops\":%zu,\"traps\":%zu,"
               "\"mca_requested\":%s,\"mca_available\":%s,\"mca_ok\":%s,\"mca_scoped\":%s,"
               "\"ipc\":%.4f,\"block_rthroughput\":%.4f,\"uops_per_cycle\":%.4f,\"total_cycles\":%d,\"total_uops\":%d,"
               "\"dep_cycles_pct\":%.2f,\"res_pressure_pct\":%.2f,\"bottleneck_stage\":%s",
               total_insns, (unsigned long long)code_bytes, code_bytes <= 4096 ? "true" : "false",
               simd_ops, cmov_ops, stack_ops, stack_ratio, branch_ops, jcc_32b_cliffs,
               avx_sse_transitions, false_dep_ops, trap_calls,
               use_mca ? "true" : "false", mca_available ? "true" : "false", mca_ok ? "true" : "false",
               (mca_has_region && !mca_scoped.empty()) ? "true" : "false",
               mca_ipc, mca_rthroughput, mca_uops_per_cycle, mca_total_cycles, mca_total_uops,
               mca_dep_pct, mca_res_pct, JsonQ(bstage).c_str());
        if (!mca_err.empty()) printf(",\"mca_error\":%s", JsonQ(mca_err).c_str());
        if (!ct_mode.empty())
            printf(",\"ct_mode\":%s,\"ct_pass\":%s,\"ct_violations\":%zu",
                   JsonQ(ct_mode).c_str(), ct_violations.empty() ? "true" : "false", ct_violations.size());
        printf("}\n");
        if (!ct_mode.empty() && !ct_violations.empty()) return 1;
    }
    return 0;
}

// Stage 37C-Perf: Thin zero-parser `goose bench` passthrough (~40 LOC, modeled on `goose sim`).
// Builds target with `--release --cpu=native` (adding `-DGS_ALLOC_PROF=1` iff `--alloc` is passed)
// and execs the native binary forwarding all flags (`--filter`, `--save-baseline`, `--baseline`,
// `--max-regress`, `--deterministic`, `--alloc`). `--mca` delegates to `goose asm --mca`.
static int RunBench(const string &exe, int argc, char **argv, int firstarg) {
    string file, filter, stdlibdir, cpu = "native";
    bool alloc_prof = false, use_mca = false, use_callgrind = false, changed_only = false, has_baseline = false;
    vector<string> fwd;
    for (int i = firstarg; i < argc; i++) {
        string a = argv[i];
        if (a == "--alloc") { alloc_prof = true; fwd.push_back(a); }
        else if (a == "--mca") { use_mca = true; }
        else if (a == "--changed-only") { changed_only = true; }
        else if (a == "--deterministic") { fwd.push_back(a); }
        else if (a == "--callgrind") { use_callgrind = true; fwd.push_back("--deterministic"); }
        else if (a == "--cpu" && i + 1 < argc) { cpu = argv[++i]; }
        else if (a.rfind("--cpu=", 0) == 0) { cpu = a.substr(6); }
        else if (a == "--stdlib" && i + 1 < argc) { stdlibdir = argv[++i]; }
        else if (a == "--filter" && i + 1 < argc) { filter = argv[++i]; fwd.push_back(a); fwd.push_back(filter); }
        else if (a.rfind("--filter=", 0) == 0) { filter = a.substr(9); fwd.push_back(a); }
        else if ((a == "--baseline" || a == "--save-baseline" || a == "--max-regress") && i + 1 < argc) {
            has_baseline = true;
            fwd.push_back(a); fwd.push_back(argv[++i]);
        }
        else if (a.size() > 0 && a[0] != '-' && file.empty()) { file = ResolveGooseStem(a); }
        else { fwd.push_back(a); }
    }
    if (file.empty()) {
        std::error_code bec;
        vector<string> bfiles;
        for (const char *bdir : { "bench", "benches" }) {
            if (!filesystem::is_directory(bdir, bec) || bec) continue;
            for (auto &ent : filesystem::directory_iterator(bdir, bec)) {
                std::error_code fec;
                if (ent.is_regular_file(fec) && !fec && ent.path().extension() == ".goose")
                    bfiles.push_back(ent.path().generic_string());
            }
        }
        sort(bfiles.begin(), bfiles.end());
        if (bfiles.size() == 1) {
            file = bfiles[0];
        } else if (FileExists("build.goose")) {
            vector<string> dcmd = { exe, "do", "bench" };
            for (auto &f : fwd) dcmd.push_back(f);
            return RunPassthrough(dcmd);
        }
    }
    if (file.empty() || !FileExists(file)) {
        fprintf(stderr, "usage: goose bench <file.goose> [--filter NAME] [--changed-only] [--alloc] [--deterministic] [--gpu] [--mca] [--save-baseline F] [--baseline F] [--max-regress PCT]\n");
        return 2;
    }
    if (use_mca) {
        if (filter.empty()) {
            fprintf(stderr, "error: goose bench --mca requires --filter <fn>\n");
            return 2;
        }
        vector<string> acmd = { exe, "asm", "--mca", "--opt-remarks", cat("--cpu=", cpu), file, filter };
        if (!stdlibdir.empty()) { acmd.push_back("--stdlib"); acmd.push_back(stdlibdir); }
        return RunPassthrough(acmd);
    }
    // Step 42-0: Per-benchmark-function semantic CAS (`bench_fn1`) under `--changed-only`.
    struct BenchFnEntry { string name, key, cached_line; bool hit = false; };
    vector<BenchFnEntry> bench_entries;
    if (changed_only && !use_callgrind && !has_baseline && cas::Z3CacheEnabled()) {
        try {
            Ast bast;
            auto bsdirs = StdlibDirs(stdlibdir, exe);
            ParseProgram(bast, file, bsdirs, DirOf(exe));
            string fwd_sig;
            for (auto &f : fwd) { fwd_sig += f; fwd_sig.push_back('\0'); }
            for (auto sf : bast.functions) {
                if (!sf || sf->isextern || sf->isthread || !sf->generics.empty() || bast.StdlibFile(sf->line.fileidx))
                    continue;
                bool is_b = false;
                for (auto &nt : sf->notes)
                    if (nt.name == "bench" || nt.name == "bench_zero_alloc" || nt.name == "BenchCfg") { is_b = true; break; }
                if (!is_b) continue;
                string nm(sf->name);
                if (!filter.empty() && nm.find(filter) == string::npos) continue;
                string fhex = HashFnClosureForCas(bast, sf, false);
                if (fhex.empty()) {
                    bench_entries.push_back({ nm, "", "", false });
                    continue;
                }
                const char *gcc_env = getenv("GOOSE_CC");
                auto bfkey = cas::KeyHex2("bench_fn1", fhex,
                    cat(CompilerSemHash(), "|", RuntimeVersion(), "|", bast.target.os, "|", bast.target.arch, "|",
                        gcc_env ? gcc_env : "", "|", cpu, "|",
                        alloc_prof ? "1" : "0", "|", stdlibdir, "|", fwd_sig, "|", sf->qname));
                BenchFnEntry ent { nm, bfkey, "", false };
                if (cas::Get(bfkey, ent.cached_line, "txt") && !ent.cached_line.empty()) ent.hit = true;
                bench_entries.push_back(std::move(ent));
            }
        } catch (...) {
            bench_entries.clear();
        }
        if (!bench_entries.empty()) {
            bool all_hit = true;
            for (auto &e : bench_entries) if (!e.hit) { all_hit = false; break; }
            if (all_hit) {
                printf("bench --changed-only: %zu/%zu cached (0 ran)\n", bench_entries.size(), bench_entries.size());
                for (auto &e : bench_entries) printf("  [cached] %s\n", e.cached_line.c_str());
                return 0;
            }
        }
    }
    // Stage 38B: Content-addressed native benchmark binary CAS (`bench1`).
    string bin;
    string tmpdir;
    std::error_code ec;
    string src_text, lex_hex;
    vector<string> sdirs;
    if (!stdlibdir.empty()) sdirs.push_back(stdlibdir);
    bool can_cas = cas::Z3CacheEnabled() && LoadFile(file, src_text) &&
                   src_text.find("#import_file") == string::npos &&
                   src_text.find("#native") == string::npos &&
                   src_text.find("#link") == string::npos &&
                   HashComptimeSourceGraph(src_text, file, DirOf(file), sdirs, DirOf(exe), lex_hex);
    if (can_cas) {
        auto env_or = [](const char *k) -> string {
            const char *v = getenv(k);
            return v ? string(v) : string();
        };
        auto bkey = cas::KeyHex("bench1", ComptimeHashHex(cat(
            "bench1\n", CompilerSemHash(), '\0', RuntimeVersion(), '\0',
            cpu, '\0', alloc_prof ? "1" : "0", '\0', stdlibdir, '\0',
            BaseName(file), '\0',
            env_or("GOOSE_CC"), '\0', env_or("CC"), '\0',
            env_or("CFLAGS"), '\0', env_or("GOOSE_TOOLCHAIN"), "\n", lex_hex)));
#ifdef _WIN32
        bin = cas::ObjectPath(bkey, "exe");
        string bin_tmp = cas::TempPathFor(bin, ".tmp.exe");
#else
        bin = cas::ObjectPath(bkey);
        string bin_tmp = cas::TempPathFor(bin, ".tmp");
#endif
        if (!FileExists(bin)) {
            filesystem::create_directories(filesystem::path(bin).parent_path(), ec);
            vector<string> bcmd = { exe, "build", "--release", cat("--cpu=", cpu), "-o", bin_tmp };
            if (alloc_prof) { bcmd.push_back("-D"); bcmd.push_back("GS_ALLOC_PROF=1"); }
            if (!stdlibdir.empty()) { bcmd.push_back("--stdlib"); bcmd.push_back(stdlibdir); }
            bcmd.push_back(file);
            int brc = RunPassthrough(bcmd);
            if (brc != 0) { filesystem::remove(filesystem::path(bin_tmp), ec); return brc; }
            if (!cas::PublishFile(bin_tmp, bin)) {
                filesystem::remove(filesystem::path(bin_tmp), ec);
                if (!FileExists(bin)) return 1;
            }
        }
    } else {
        tmpdir = cat(GooseHome(), "/bench_work_", RandomHex16());
        filesystem::create_directories(filesystem::path(tmpdir), ec);
#ifdef _WIN32
        bin = cat(tmpdir, "/bench_bin.exe");
#else
        bin = cat(tmpdir, "/bench_bin");
#endif
        vector<string> bcmd = { exe, "build", "--release", cat("--cpu=", cpu), "-o", bin };
        if (alloc_prof) { bcmd.push_back("-D"); bcmd.push_back("GS_ALLOC_PROF=1"); }
        if (!stdlibdir.empty()) { bcmd.push_back("--stdlib"); bcmd.push_back(stdlibdir); }
        bcmd.push_back(file);
        int brc = RunPassthrough(bcmd);
        if (brc != 0) { filesystem::remove_all(filesystem::path(tmpdir), ec); return brc; }
    }
    if (changed_only && !bench_entries.empty()) {
        int rc = 0;
        size_t n_cached = 0, n_ran = 0;
        for (auto &e : bench_entries) {
            if (e.hit) {
                n_cached++;
                printf("  [cached] %s\n", e.cached_line.c_str());
                continue;
            }
            n_ran++;
            vector<string> rcmd = { bin, "--filter", e.name };
            for (size_t fi = 0; fi < fwd.size(); fi++) {
                if (fwd[fi] == "--filter" && fi + 1 < fwd.size()) { fi++; continue; }
                if (fwd[fi].rfind("--filter=", 0) == 0) continue;
                rcmd.push_back(fwd[fi]);
            }
            auto rres = RunProcess(rcmd);
            fputs(rres.output.c_str(), stdout);
            if (!rres.started || rres.code != 0) { rc = rres.code ? rres.code : 1; break; }
            // Extract benchmark output line matching `e.name` for `bench_fn1` CAS.
            string matched_ln;
            for (size_t pos = 0; pos < rres.output.size(); ) {
                auto nl = rres.output.find('\n', pos);
                if (nl == string::npos) nl = rres.output.size();
                auto ln = rres.output.substr(pos, nl - pos);
                pos = nl + 1;
                if (!ln.empty() && ln.back() == '\r') ln.pop_back();
                auto pfx = cat(e.name, " ");
                auto trim_s = ln.find_first_not_of(" \t");
                if (trim_s != string::npos && ln.compare(trim_s, pfx.size(), pfx) == 0) {
                    matched_ln = ln.substr(trim_s);
                    break;
                }
            }
            if (!e.key.empty() && !matched_ln.empty()) cas::Put(e.key, matched_ln, "txt");
        }
        printf("bench --changed-only: %zu cached, %zu ran\n", n_cached, n_ran);
        if (!tmpdir.empty()) filesystem::remove_all(filesystem::path(tmpdir), ec);
        return rc;
    }
    vector<string> rcmd;
    if (use_callgrind) {
        string vg = FindOnPath("valgrind");
        if (vg.empty()) {
            fprintf(stderr, "error: goose bench --callgrind requires `valgrind` on PATH\n");
            if (!tmpdir.empty()) filesystem::remove_all(filesystem::path(tmpdir), ec);
            return 2;
        }
        string cg_out = cat(PathStem(file), ".callgrind.out");
        rcmd = { vg, "--tool=callgrind", "--cache-sim=yes", cat("--callgrind-out-file=", cg_out), bin };
        fprintf(stderr, "note: writing callgrind profile to %s\n", cg_out.c_str());
    } else {
        rcmd = { bin };
    }
    for (auto &f : fwd) rcmd.push_back(f);
    int rc = RunPassthrough(rcmd);
    if (!tmpdir.empty()) filesystem::remove_all(filesystem::path(tmpdir), ec);
    return rc;
}

static int RunDev(const string &exe, int argc, char **argv, int firstarg) {
    string target;
    string bench_edit_file;
    string stdlib_dir;
    bool once = false;
    bool hot_shared = false;
    int interval_ms = 200;
    [[maybe_unused]] int handoff_port = -1;
    vector<string> dev_args;
    for (int i = firstarg; i < argc; i++) {
        string a = argv[i];
        if (a == "--") {
            for (int j = i + 1; j < argc; j++) dev_args.push_back(argv[j]);
            break;
        }
        if (a == "--once") once = true;
        else if (a == "--hot") hot_shared = true;
        else if (a == "--stdlib" || a == "--bench-edit" || a == "--handoff-port" || a == "--interval-ms") {
            if (i + 1 >= argc) {
                fprintf(stderr, "error: goose dev: %s requires a value\n", a.c_str());
                return 2;
            }
            string val = argv[++i];
            if (a == "--stdlib") stdlib_dir = std::move(val);
            else if (a == "--bench-edit") bench_edit_file = std::move(val);
            else if (a == "--handoff-port") handoff_port = atoi(val.c_str());
            else interval_ms = max(25, atoi(val.c_str()));
        }
        else if (a.rfind("--stdlib=", 0) == 0) stdlib_dir = a.substr(9);
        else if (a.rfind("--bench-edit=", 0) == 0) bench_edit_file = a.substr(13);
        else if (a.rfind("--handoff-port=", 0) == 0) handoff_port = atoi(a.substr(15).c_str());
        else if (a.rfind("--interval-ms=", 0) == 0) interval_ms = max(25, atoi(a.substr(14).c_str()));
        else if (!a.empty() && a[0] == '-') {
            fprintf(stderr, "error: unknown option for goose dev: %s\n", a.c_str());
            return 2;
        }
        else if (target.empty()) target = a;
        else {
            fprintf(stderr, "error: unexpected extra argument for goose dev: %s (use `--` for program args)\n", a.c_str());
            return 2;
        }
    }
    if (!stdlib_dir.empty()) SetEnvVar("GOOSE_STDLIB", stdlib_dir);
    if (target.empty()) {
        if (!ResolveDefaultEntry("dev", target)) {
            if (!FileExists("main.goose") && !FileExists("src/main.goose"))
                fprintf(stderr, "usage: goose dev [--once] [--hot] [--stdlib <dir>] [--bench-edit <file>] [--handoff-port N] [--interval-ms N] <file.goose> [-- args...]\n");
            return 1;
        }
    }
    target = ResolveGooseStem(target);
    std::error_code tec;
    if (!filesystem::is_regular_file(target, tec)) {
        fprintf(stderr, "error: goose dev: file not found: %s\n", target.c_str());
        return 2;
    }
    auto scan_stamp = [&]() -> uint64_t {
        struct Entry { string name; uint64_t mt, sz; };
        vector<Entry> entries;
        set<string> extra_dirs, extra_files;
        std::error_code ec;
        auto root_dir = filesystem::path(target).parent_path();
        if (root_dir.empty()) root_dir = ".";
        auto add_file = [&](const filesystem::path &p) {
            std::error_code fec;
            if (!filesystem::is_regular_file(p, fec) || fec) return;
            auto wt = filesystem::last_write_time(p, fec);
            if (fec) return;
            auto sz = filesystem::file_size(p, fec);
            if (fec) return;
            entries.push_back({
                p.generic_string(),
                (uint64_t)wt.time_since_epoch().count(),
                (uint64_t)sz,
            });
        };
        auto scan_imports = [&](const filesystem::path &gp) {
            string txt;
            if (!LoadFile(gp.string(), txt)) return;
            auto base = gp.parent_path();
            for (const char *kw : { "#import_file", "#import_dir" }) {
                size_t pos = 0, kwlen = strlen(kw);
                bool isdir = kw[8] == 'd';
                while ((pos = txt.find(kw, pos)) != string::npos) {
                    auto nl = txt.find('\n', pos + kwlen);
                    auto q1 = txt.find('"', pos + kwlen);
                    if (q1 == string::npos || (nl != string::npos && q1 > nl)) { pos += kwlen; continue; }
                    auto q2 = txt.find('"', q1 + 1);
                    if (q2 == string::npos || (nl != string::npos && q2 > nl)) { pos = q1 + 1; continue; }
                    auto ref = (base / txt.substr(q1 + 1, q2 - q1 - 1)).lexically_normal();
                    if (isdir) extra_dirs.insert(ref.generic_string());
                    else extra_files.insert(ref.generic_string());
                    pos = q2 + 1;
                }
            }
        };
        for (auto it = filesystem::recursive_directory_iterator(
                 root_dir, filesystem::directory_options::skip_permission_denied, ec);
             !ec && it != filesystem::recursive_directory_iterator(); it.increment(ec)) {
            auto p = it->path();
            auto fn = p.filename().string();
            std::error_code fec;
            if (it->is_directory(fec) && !fec && (fn == ".git" || fn.rfind("build", 0) == 0)) {
                it.disable_recursion_pending();
                continue;
            }
            fec.clear();
            if (it->is_regular_file(fec) && !fec && p.extension() == ".goose") {
                add_file(p);
                scan_imports(p);
            }
        }
        for (auto &f : extra_files) add_file(f);
        for (auto &d : extra_dirs) {
            ec.clear();
            for (auto it = filesystem::recursive_directory_iterator(
                     d, filesystem::directory_options::skip_permission_denied, ec);
                 !ec && it != filesystem::recursive_directory_iterator(); it.increment(ec)) {
                std::error_code fec;
                if (it->is_regular_file(fec) && !fec) add_file(it->path());
            }
        }
        sort(entries.begin(), entries.end(), [](const Entry &x, const Entry &y) { return x.name < y.name; });
        uint64_t h = 14695981039346656037ULL;
        for (auto &e : entries) {
            h = ComptimeHash(h, e.name);
            h = (h ^ e.mt) * 1099511628211ULL;
            h = (h ^ e.sz) * 1099511628211ULL;
        }
        return h;
    };
    auto dev_dir = cas::SubDir("dev");
    std::error_code mkec;
    filesystem::create_directories(dev_dir, mkec);
    auto bin_path = cat(dev_dir, "/", PathStem(target), "_",
                        ComptimeHashHex(AbsolutePath(target)).substr(0, 12),
                        #ifdef _WIN32
                            hot_shared ? ".dll" : ".exe"
                        #elif defined(__APPLE__)
                            hot_shared ? ".dylib" : ""
                        #else
                            hot_shared ? ".so" : ""
                        #endif
                        );
    if (once) {
        if (hot_shared) {
            vector<string> bcmd = { exe, "build", "--shared", "--fast", "-o", bin_path, target };
            fprintf(stderr, "goose dev: building Tier 2 hot-swap library %s\n", bin_path.c_str());
            return RunPassthrough(bcmd);
        }
        vector<string> cmd = { exe, "run", "--no-cache", "--contracts=check", target };
        if (!dev_args.empty()) {
            cmd.push_back("--");
            cmd.insert(cmd.end(), dev_args.begin(), dev_args.end());
        }
        fprintf(stderr, "goose dev: running %s (TinyCC hot-reload)\n", target.c_str());
        return RunPassthrough(cmd);
    }
    // Tier-1 zero-downtime listening socket handoff on POSIX when `--handoff-port N` (or `--port N`) is given.
#ifndef _WIN32
    if (!hot_shared) {
        if (handoff_port < 0) {
            for (size_t di = 0; di + 1 < dev_args.size(); di++)
                if (dev_args[di] == "--port") { handoff_port = atoi(dev_args[di + 1].c_str()); break; }
        }
        if (handoff_port > 0 && handoff_port <= 65535) {
            int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
            if (listen_fd >= 0) {
                int one = 1;
                setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
                setsockopt(listen_fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
                struct sockaddr_in addr {};
                addr.sin_family = AF_INET;
                addr.sin_port = htons((uint16_t)handoff_port);
                addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(listen_fd, 4096) == 0) {
                    int fl = fcntl(listen_fd, F_GETFD, 0);
                    if (fl >= 0) fcntl(listen_fd, F_SETFD, fl & ~FD_CLOEXEC);
                    auto fd_str = to_string(listen_fd);
                    setenv("GOOSE_DEV_LISTEN_FD", fd_str.c_str(), 1);
                    fprintf(stderr, "goose dev: holding listening socket fd=%d on 127.0.0.1:%d (zero-downtime handoff)\n",
                            listen_fd, handoff_port);
                } else {
                    close(listen_fd);
                }
            }
        }
    }
#endif
    if (!bench_edit_file.empty()) {
        // Deterministic resident dev-daemon benchmark:
        //   1. Cold full in-process build -> captures Ast/CodeGen/ShardedProgram in RAM
        //   2. Body-only 1-file edit -> incremental single-shard re-check/emit/compile/link
        //   3. Signature edit -> verifies automatic sound fallback to full rebuild
        ResidentDevSession sess { exe, target, hot_shared };
        bool inc1 = false, inc2 = false, inc3 = false;
        double cold_ms = 0, warm_body_ms = 0, sig_fb_ms = 0;
        auto tmp_path = cat(bin_path, ".bench");
        if (sess.Rebuild(tmp_path, Main, inc1, cold_ms) != 0) return 1;
        string orig;
        if (!LoadFile(bench_edit_file, orig)) {
            fprintf(stderr, "error: --bench-edit cannot read %s\n", bench_edit_file.c_str());
            return 2;
        }
        auto restore_file = [&]() { WriteFileMakingDirs(bench_edit_file, orig); };
        // Find first live, single-spec, non-generic top-level function span in `bench_edit_file`.
        vector<FnBodySpan> spans;
        ScanFileInterface(orig, bench_edit_file, spans);
        if (spans.empty()) {
            fprintf(stderr, "error: --bench-edit found no top-level function in %s\n", bench_edit_file.c_str());
            return 2;
        }
        size_t pick = 0;
        if (sess.cap.valid && sess.cap.ast) {
            for (size_t si = 0; si < spans.size(); si++) {
                bool ok = false;
                for (auto sf : sess.cap.ast->functions) {
                    if (sf && sf->name == spans[si].name && sf->generics.empty() && !sf->isnested &&
                        !sf->iscoro && !sf->isthread && !sf->isextern && sf->specs.size() == 1 &&
                        sf->specs[0]->live && !sf->specs[0]->incycle) {
                        ok = true; break;
                    }
                }
                if (ok) { pick = si; break; }
            }
        }
        size_t bo = spans[pick].open_off, bc = spans[pick].close_off;
        string body_edited = orig;
        auto p_plus1 = body_edited.find("+ 1", bo);
        if (p_plus1 != string::npos && p_plus1 < bc) {
            body_edited.replace(p_plus1, 3, "+ 2");
        } else {
            body_edited.insert(bo + 1, " let _dev_noop: i64 = 1; ");
        }
        WriteFileMakingDirs(bench_edit_file, body_edited);
        int rc2 = sess.Rebuild(tmp_path, Main, inc2, warm_body_ms, bench_edit_file);
        double scan_ms = sess.last_scan_ms, ptc_ms = sess.last_ptc_ms, cg_ms = sess.last_cg_ms,
               cc_ms = sess.last_cc_ms, link_ms = sess.last_link_ms;
        // Verify signature-change fallback (append a dummy unused function).
        string sig_edited = orig + "\nfn __dev_sig_probe() -> i64 { return 0; }\n";
        WriteFileMakingDirs(bench_edit_file, sig_edited);
        int rc3 = sess.Rebuild(tmp_path, Main, inc3, sig_fb_ms, bench_edit_file);
        restore_file();
        std::error_code rmec;
        filesystem::remove(tmp_path, rmec);
        double speedup = warm_body_ms > 0.01 ? cold_ms / warm_body_ms : 0.0;
        printf("dev-resident: cold=%.1fms warm_body=%.1fms (incremental=%s, %.2fx; scan=%.1f ptc=%.1f cg=%.1f cc=%.1f link=%.1f) sig_fallback=%.1fms (incremental=%s)\n",
               cold_ms, warm_body_ms, inc2 ? "yes" : "no", speedup,
               scan_ms, ptc_ms, cg_ms, cc_ms, link_ms,
               sig_fb_ms, inc3 ? "yes" : "no");
        return (rc2 == 0 && rc3 == 0 && inc2 && !inc3) ? 0 : 1;
    }
    intptr_t child = 0;
    intptr_t ready_rfd = -1;
    bool child_opted_in_ready = false;
    int bin_slot = 0;
    string active_bin_path;
    auto close_ready_rfd = [](intptr_t &rfd) {
        if (rfd < 0) return;
#ifdef _WIN32
        CloseHandle((HANDLE)rfd);
#else
        close((int)rfd);
#endif
        rfd = -1;
    };
    auto create_ready_pipe = [](intptr_t &rfd_out, intptr_t &wfd_out) -> bool {
        rfd_out = -1; wfd_out = -1;
#ifdef _WIN32
        SECURITY_ATTRIBUTES sa {};
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;
        HANDLE rh = NULL, wh = NULL;
        if (!CreatePipe(&rh, &wh, &sa, 0)) return false;
        SetHandleInformation(rh, HANDLE_FLAG_INHERIT, 0);
        rfd_out = (intptr_t)rh;
        wfd_out = (intptr_t)wh;
        return true;
#else
        int fds[2] = { -1, -1 };
        if (pipe(fds) != 0) return false;
        int rf = fcntl(fds[0], F_GETFD, 0);
        if (rf >= 0) fcntl(fds[0], F_SETFD, rf | FD_CLOEXEC);
        int wf = fcntl(fds[1], F_GETFD, 0);
        if (wf >= 0) fcntl(fds[1], F_SETFD, wf & ~FD_CLOEXEC);
        rfd_out = (intptr_t)fds[0];
        wfd_out = (intptr_t)fds[1];
        return true;
#endif
    };
    // Returns 1 if 'R' byte arrived, 0 if still waiting, -1 if pipe closed/EOF or error.
    auto poll_ready_byte = [](intptr_t rfd, int timeout_ms) -> int {
        if (rfd < 0) return -1;
#ifdef _WIN32
        auto deadline = chrono::steady_clock::now() + chrono::milliseconds(std::max(0, timeout_ms));
        for (;;) {
            DWORD avail = 0;
            if (!PeekNamedPipe((HANDLE)rfd, NULL, 0, NULL, &avail, NULL)) return -1;
            if (avail > 0) {
                char c = 0; DWORD nr = 0;
                if (ReadFile((HANDLE)rfd, &c, 1, &nr, NULL) && nr == 1 && c == 'R') return 1;
                return -1;
            }
            if (timeout_ms <= 0 || chrono::steady_clock::now() >= deadline) return 0;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
#else
        struct pollfd pfd {};
        pfd.fd = (int)rfd;
        pfd.events = POLLIN;
        int pr = poll(&pfd, 1, timeout_ms < 0 ? 0 : timeout_ms);
        if (pr == 0) return 0;
        if (pr < 0) return (errno == EINTR) ? 0 : -1;
        if (pfd.revents & POLLIN) {
            char c = 0;
            ssize_t n;
            do {
                n = read((int)rfd, &c, 1);
            } while (n < 0 && errno == EINTR);
            if (n == 1 && c == 'R') return 1;
            return -1;
        }
        return -1;
#endif
    };
    auto spawn_with_ready = [&](const string &launch_bin, double compile_ms, intptr_t &rfd_out) -> intptr_t {
        rfd_out = -1;
        intptr_t rfd = -1, wfd = -1;
        bool has_pipe = create_ready_pipe(rfd, wfd);
        if (has_pipe) SetEnvVar("GOOSE_DEV_READY_FD", cat((uint64_t)(uintptr_t)wfd));
        SetEnvVar("GOOSE_DEV_COMPILE_MS", cat((long long)(compile_ms + 0.5)));
        vector<string> rcmd = { launch_bin };
        rcmd.insert(rcmd.end(), dev_args.begin(), dev_args.end());
        intptr_t ch = SpawnPassthrough(rcmd);
        UnsetEnvVar("GOOSE_DEV_READY_FD");
        if (has_pipe) {
#ifdef _WIN32
            CloseHandle((HANDLE)wfd);
#else
            close((int)wfd);
#endif
            if (ch) rfd_out = rfd;
            else close_ready_rfd(rfd);
        }
        return ch;
    };

    ResidentDevSession sess { exe, target, hot_shared };
    auto rebuild_and_spawn = [&](const string &changed_hint = {}) {
        // Build to a sibling temp path first so syntax errors keep the previous server running
        // and `--hot` shared libraries are never overwritten in-place while mmap'd.
        auto tmp_path = cat(bin_path, ".tmp");
        bool was_inc = false;
        double ms = 0;
        int brc = sess.Rebuild(tmp_path, Main, was_inc, ms, changed_hint);
        if (brc == 2) return;  // Duplicate OS event or whitespace-only edit; nothing to republish.
        if (brc != 0) {
            std::error_code rmec;
            filesystem::remove(tmp_path, rmec);
            fprintf(stderr, "goose dev: build failed (exit %d), keeping previous build and waiting...\n", brc);
            return;
        }
        if (hot_shared) {
            if (auto ec = RenamePath(tmp_path, bin_path)) {
                fprintf(stderr, "goose dev: failed to publish %s: %s\n", bin_path.c_str(), ec.message().c_str());
                return;
            }
            fprintf(stderr, "goose dev: rebuilt Tier 2 hot-swap library %s in %.1f ms (%s)\n",
                    bin_path.c_str(), ms, was_inc ? "incremental" : "full");
            return;
        }
        // Check if current child signaled `'R'` on `GOOSE_DEV_READY_FD` since launch (opting into overlapped handoff).
        if (ready_rfd >= 0) {
            int pr = poll_ready_byte(ready_rfd, 0);
            if (pr == 1) { child_opted_in_ready = true; close_ready_rfd(ready_rfd); }
            else if (pr < 0) close_ready_rfd(ready_rfd);
        }
        // Overlapped handoff ONLY when child previously opted in via `'R'` AND is still alive (`<= 2` children max!).
        if (child_opted_in_ready && child && IsChildAlive(child)) {
            int next_slot = bin_slot ^ 1;
            auto cand_bin = cat(bin_path, next_slot ? ".b" : ".a"
#ifdef _WIN32
                                ".exe"
#endif
                                );
            if (auto ec = RenamePath(tmp_path, cand_bin)) {
                std::error_code rmec;
                filesystem::remove(tmp_path, rmec);
                fprintf(stderr, "goose dev: failed to stage %s: %s\n", cand_bin.c_str(), ec.message().c_str());
                return;
            }
            intptr_t cand_rfd = -1;
            intptr_t cand = spawn_with_ready(cand_bin, ms, cand_rfd);
            if (!cand) {
                std::error_code rmec;
                filesystem::remove(cand_bin, rmec);
                fprintf(stderr, "goose dev: failed to launch candidate %s, keeping previous child\n", cand_bin.c_str());
                return;
            }
            // Wait up to 2000 ms for candidate `'R'` byte; crash-before-`'R'` restores previous child cleanly!
            auto t_wait0 = chrono::steady_clock::now();
            int got_ready = 0;
            bool cand_crashed = false;
            while (chrono::duration_cast<chrono::milliseconds>(chrono::steady_clock::now() - t_wait0).count() < 2000) {
                got_ready = poll_ready_byte(cand_rfd, 10);
                if (got_ready == 1) break;
                if (!IsChildAlive(cand)) { cand_crashed = true; break; }
                if (got_ready < 0) {
                    // Resolve pipe-close vs child-exit race (up to 50 ms).
                    for (int k = 0; k < 5; k++) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(10));
                        if (!IsChildAlive(cand)) { cand_crashed = true; break; }
                    }
                    break;
                }
            }
            if (cand_crashed) {
                close_ready_rfd(cand_rfd);
                StopChild(cand);
                std::error_code rmec;
                filesystem::remove(cand_bin, rmec);
                fprintf(stderr, "goose dev: candidate exited before ready, keeping previous child alive\n");
                return;
            }
            // Retire previous child on `'R'` or 2s timeout, promoting candidate as active (`<= 2` children invariant).
            close_ready_rfd(ready_rfd);
            StopChild(child);
            if (!active_bin_path.empty() && active_bin_path != cand_bin) {
                std::error_code rmec;
                filesystem::remove(active_bin_path, rmec);
            }
            child = cand;
            bin_slot = next_slot;
            active_bin_path = cand_bin;
            child_opted_in_ready = (got_ready == 1);
            if (got_ready == 0) ready_rfd = cand_rfd;
            else close_ready_rfd(cand_rfd);
            fprintf(stderr, "goose dev: handoff %s in %.1f ms (%s, %s)\n",
                    target.c_str(), ms, was_inc ? "incremental" : "full",
                    got_ready == 1 ? "ready-fd" : "2s-timeout");
            return;
        }
        // Default 95% path: strict stop-before-spawn (zero port/SQLite lock conflicts).
        close_ready_rfd(ready_rfd);
        child_opted_in_ready = false;
        StopChild(child); child = 0;
        if (auto ec = RenamePath(tmp_path, bin_path)) {
            fprintf(stderr, "goose dev: failed to publish %s: %s\n", bin_path.c_str(), ec.message().c_str());
            return;
        }
        active_bin_path = bin_path;
        child = spawn_with_ready(bin_path, ms, ready_rfd);
        if (!child) fprintf(stderr, "goose dev: failed to launch %s\n", bin_path.c_str());
        else fprintf(stderr, "goose dev: restarted %s in %.1f ms (%s)\n",
                     target.c_str(), ms, was_inc ? "incremental" : "full");
    };
    auto stamp = scan_stamp();
    auto watch_root = filesystem::path(target).parent_path();
    if (watch_root.empty()) watch_root = ".";
    DevDirWatcher watcher;
    bool use_watcher = watcher.Init(watch_root.string());
    fprintf(stderr, "goose dev: watching %s (%s%s%s)\n", target.c_str(),
            hot_shared ? "Tier 2 --shared --fast hot-swap" : "Tier 1 sharded --fast reload",
            use_watcher ? ", " : "",
            use_watcher ? watcher.BackendName() : "");
    rebuild_and_spawn();
    for (;;) {
        if (ready_rfd >= 0) {
            int pr = poll_ready_byte(ready_rfd, 0);
            if (pr == 1) { child_opted_in_ready = true; close_ready_rfd(ready_rfd); }
            else if (pr < 0) close_ready_rfd(ready_rfd);
        }
        if (use_watcher) {
            string hint;
            auto wr = watcher.Wait(interval_ms, hint);
            if (wr == DevDirWatcher::W_FAILED) {
                watcher.Close();
                use_watcher = false;
            } else if (wr == DevDirWatcher::W_CHANGED && !hint.empty()) {
                rebuild_and_spawn(hint);
                stamp = scan_stamp();
                continue;
            }
        } else {
            std::this_thread::sleep_for(std::chrono::milliseconds(interval_ms));
        }
        auto ns = scan_stamp();
        if (ns != stamp) {
            stamp = ns;
            fprintf(stderr, "goose dev: change detected, reloading %s...\n", target.c_str());
            rebuild_and_spawn();
        }
    }
}

// Step 43-0 (CP-012) + `53C-FAST-DEV-BUILD-CAS`: Deterministic `B_PRINT` stdout capture state
// shared by `test_fn1` per-fn CAS and `test_pass2` whole-program Pre-TC CAS.
struct TestFn1CaptureState {
    string bprefix, eprefix;
    vector<string> keys;
    vector<string> bufs;
    vector<bool> ran;
    int cur_slot = -1;
    bool capture_whole = false;
    bool whole_overflow = false;
    string whole_buf;
};
static TestFn1CaptureState *g_test_fn1_cap = nullptr;
static void TestFn1OutBytes(const void *p, int64_t len) {
    auto *st = g_test_fn1_cap;
    if (st && p && len > 0) {
        string_view sv((const char *)p, (size_t)len);
        if (!st->bprefix.empty() && sv.size() > st->bprefix.size() + 1 && sv.back() == '\n' &&
            sv.compare(0, st->bprefix.size(), st->bprefix) == 0) {
            int slot = atoi(string(sv.substr(st->bprefix.size(), sv.size() - st->bprefix.size() - 1)).c_str());
            if (slot >= 0 && slot < (int)st->bufs.size()) {
                st->cur_slot = slot;
                st->bufs[slot].clear();
                st->ran[slot] = false;
            }
            return;
        }
        if (!st->eprefix.empty() && sv.size() > st->eprefix.size() + 1 && sv.back() == '\n' &&
            sv.compare(0, st->eprefix.size(), st->eprefix) == 0) {
            int slot = atoi(string(sv.substr(st->eprefix.size(), sv.size() - st->eprefix.size() - 1)).c_str());
            if (slot >= 0 && slot < (int)st->ran.size()) st->ran[slot] = true;
            if (st->cur_slot == slot) st->cur_slot = -1;
            return;
        }
        if (st->cur_slot >= 0 && st->cur_slot < (int)st->bufs.size()) {
            auto &b = st->bufs[st->cur_slot];
            if (b.size() <= 65536) b.append(sv.data(), sv.size());
        }
        if (st->capture_whole && !st->whole_overflow) {
            if (st->whole_buf.size() + sv.size() > 65536 || sv.find('\0') != string_view::npos)
                st->whole_overflow = true;
            else
                st->whole_buf.append(sv.data(), sv.size());
        }
    }
    if (p && len > 0) {
        fwrite(p, 1, (size_t)len, stdout);
        fflush(stdout);
    }
}

static thread_local int g_main_depth = 0;

#if defined(__SANITIZE_ADDRESS__)
    #define GOOSE_ASAN 1
#elif defined(__has_feature)
    #if __has_feature(address_sanitizer)
        #define GOOSE_ASAN 1
    #endif
#endif

int Main(int argc, char **argv) {
    struct MainDepthGuard {
        MainDepthGuard() { g_main_depth++; }
        ~MainDepthGuard() { g_main_depth--; }
    } main_depth_guard;
    // Hidden Windows parallel libtcc shard worker (`CP-138`):
    // `goose --tcc-worker <libpath> <incdir> <debug 0|1> <batch_file>`
    if (argc >= 6 && strcmp(argv[1], "--tcc-worker") == 0) {
        string libpath = argv[2], incdir = argv[3], bfile = argv[5];
        bool dbg = (argv[4][0] == '1');
        string raw;
        if (!LoadFile(bfile, raw)) {
            fprintf(stderr, "tcc-worker: cannot read %s\n", bfile.c_str());
            return 1;
        }
        auto read_str = [&](size_t &pos, string &out) -> bool {
            if (pos + 4 > raw.size()) return false;
            uint32_t len = 0;
            for (int k = 0; k < 4; k++) len |= ((uint32_t)(uint8_t)raw[pos + k]) << (8 * k);
            pos += 4;
            if (pos + len > raw.size()) return false;
            out.assign(raw.data() + pos, len);
            pos += len;
            return true;
        };
        size_t pos = 0;
        string csrc, tmp, dst, err;
        std::error_code ec;
        while (pos < raw.size()) {
            if (!read_str(pos, csrc) || !read_str(pos, tmp) || !read_str(pos, dst)) {
                fprintf(stderr, "tcc-worker: truncated batch record\n");
                return 1;
            }
            if (!CompileJitObject(csrc, libpath, tmp, dbg, incdir, err, true)) {
                filesystem::remove(filesystem::path(tmp), ec);
                if (!err.empty()) {
                    fwrite(err.data(), 1, err.size(), stderr);
                    if (err.back() != '\n') fputc('\n', stderr);
                }
                return 1;
            }
            if (!cas::PublishFile(tmp, dst) && !PathExists(dst)) {
                filesystem::remove(filesystem::path(tmp), ec);
                fprintf(stderr, "tcc-worker: failed to publish %s\n", dst.c_str());
                return 1;
            }
            filesystem::remove(filesystem::path(tmp), ec);
        }
        return 0;
    }
    auto exe = ExePath(argv[0]);
    if (!getenv("GOOSE_BIN") || !*getenv("GOOSE_BIN")) SetEnvVar("GOOSE_BIN", exe);
    // The verb forms, `goose run|build|check|doc|fetch|format|toolchain|version|help ...`.
    // A first argument that is none of them is read as an option or a file,
    // as it always was, so `goose foo.goose` is `goose run foo.goose`.
    string verb;
    auto firstarg = 1;
    if (argc > 1) {
        string v = argv[1];
        for (auto known : VERBS)
            if (v == known) {
                verb = v;
                firstarg = 2;
            }
    }
    // Errors and warnings in color on a terminal (--color changes it).
    stderrcolor = StderrColor(false);
    auto wantsdeps = false;
    // --help anywhere before a `--` is the help on the command given, or on
    // all of them when none is; --version likewise prints the version.
    // Delegated Goose tools (`store`, `init`, `bindgen`, `sdlc`) own their own `--help` (with HelpText fallback).
    bool delegated_help = (verb == "store" || verb == "init" || verb == "bindgen" || verb == "sdlc");
    for (int i = firstarg; i < argc; i++) {
        string arg = argv[i];
        if (arg == "--") break;
        if (arg == "--depfile") wantsdeps = true;
        if ((arg == "--help" || arg == "-h") && !delegated_help) {
            fputs(HelpText(verb).c_str(), stdout);
            return 0;
        }
        if (arg == "--version" && (verb.empty() || verb == "version")) verb = "version";
    }
    // A first word that is no command, no option and no file is a command
    // mistyped, not a program: `goose biuld x.goose`.
    if (verb.empty() && argc > 1 && argv[1][0] != '-') {
        string v = argv[1];
        if (v.find_first_of("/\\.") == string::npos && !PathExists(v) && !FileExists(v + ".goose")) {
            string near;
            for (auto known : VERBS)
                if (EditDistance(v, known) <= 2 && near.empty()) near = known;
            fprintf(stderr, "goose: unknown command %s%s (goose help lists the commands)\n", v.c_str(),
                    near.empty() ? "" : cat(": did you mean ", near, "?").c_str());
            return 1;
        }
    }
    if (verb == "completion") {
        auto shell = argc > 2 ? string(argv[2]) : string();
        auto script = CompletionScript(shell);
        if (script.empty() || argc > 3) {
            fprintf(stderr, "goose completion takes bash, zsh, fish or powershell%s\n",
                    shell.empty() ? "" : cat(", not ", shell).c_str());
            return 1;
        }
        fputs(script.c_str(), stdout);
        return 0;
    }
    if (verb == "help") {
        auto topic = argc > 2 ? string(argv[2]) : string();
        if (topic == "--man") {
            fputs(ManPage().c_str(), stdout);
            return 0;
        }
        auto help = HelpText(topic);
        if (help.empty()) {
            fprintf(stderr, "no help on %s: goose help lists the commands\n", topic.c_str());
            return 1;
        }
        fputs(help.c_str(), stdout);
        return 0;
    }
    if (verb == "version") {
        printf("goose %s (runtime %s)\n", CompilerVersion(), RuntimeVersion().c_str());
        return 0;
    }
    if (verb == "init") return RunGooseTool(exe, "tools/init.goose", "init", argc, argv, firstarg);
    if (verb == "dev") return RunDev(exe, argc, argv, firstarg);
    if (verb == "asm") return RunAsm(exe, argc, argv, firstarg);
    if (verb == "bench") return RunBench(exe, argc, argv, firstarg);
    if (verb == "tla") return RunTla(exe, argc, argv, firstarg);
    if (verb == "sdlc") return RunGooseTool(exe, "tools/sdlc_verify.goose", "sdlc", argc, argv, firstarg);
    if (verb == "store") return RunGooseTool(exe, "tools/store.goose", "store", argc, argv, firstarg);
    if (verb == "bindgen") return RunGooseTool(exe, "tools/bindgen.goose", "bindgen", argc, argv, firstarg);
    if (verb == "doc") {
        for (int i = firstarg; i < argc; i++) {
            string_view a = argv[i];
            if (a == "--") break;
            if (a == "--serve" || a == "--build" || a == "--selftest") {
                return RunGooseTool(exe, "tools/doc_serve.goose", "doc", argc, argv, firstarg);
            }
        }
    }
    if (verb == "explain") {
        string efmt = "text";
        if (auto ef = getenv("GOOSE_FORMAT"); ef && *ef) efmt = ef;
        return RunExplain(vector<string>(argv + firstarg, argv + argc), efmt, stdout);
    }
    if (verb == "lsp") return RunLsp(exe, vector<string>(argv + firstarg, argv + argc));
    // Deep nesting recurses as compiling does: on the compiler thread's stack too.
    if (verb == "format")
        return RunOnCompilerStack([&] { return RunFormat(vector<string>(argv + firstarg, argv + argc)); });
    string outname, headername, stdlibdir, shaderfile, shadersource, dumpfile, dumpcomptime, auditpolicy, depfile;
    string docmodule, docsource;
    string simtrace, simtla, simreplay_sched, codemodfile;
    bool simtrace_auto = false, simtla_auto = false, sim_check_cov = true, sim_verify_det = false;
    bool apply_proven = false;
    uint64_t simseed = 1;
    int64_t simsteps = 1000, sim_explore_n = 0, sim_explore_depth = 8;
    string query_kind, query_fn, query_sources, query_invalidators, query_require, query_tables;
    bool has_query_tables = false;
    bool query_assumptions = false;
    UnslopReport *unslop_collect = nullptr;
    vector<pair<string, string>> overlays_raw;
    string dump_smt_dir;
    double comptimelimit = 0;
    int64_t comptimesteps = 0;
    int64_t comptimemem = -1;
    int64_t comptimestackdepth = 4096;
    auto comptimetrace = false;
    auto comptimeopt = false;
    auto comptimestrict = false;
    auto comptimepure = false;
    auto scriptcache = false, noscriptcache = false, runexpects = false;
    auto contractsprop = false;
    PropOptions propopts;
    auto dump = false, dumpdocs = false, tokens = false, parseonly = false, specs = false, audit = false;
    auto nocgen = false;
    auto roundtrip = false, multitest = false;
    auto nobce = false, explicit_nobce = false, bcetest = false, bcelines = false, bcehot = false, norfcheck = false;
    auto reverseindep = false;
    auto simdreport = false;
    auto claims = false, claimsjson = false;
    string claimssince;
    // --simd: the instruction-set level the program is built for and the
    // highest it has versions for (ParseSimdLevels).
    auto simdmin = 0, simdmax = 2;
    auto noz3 = false, contractsreport = false, contractstest = false, contractsmutate = false;
    auto fast_check_mode = false, fast_build_skip_z3 = false, fast_build_skip_bce = false, explicit_z3_rlimit = false, explicit_z3_quake = false;
    int z3bounds = 0;
    unsigned z3_rlimit = 2000000;
    bool z3_stats = false;
    int z3_stats_top = 0;
    unsigned z3_quake = 0;
    auto contracts_require_proved = false, contracts_off = false, verdict = false;
    bool check_deep = false, check_deep_full = false;
    auto strict_no_extern_bce = false;
    auto extern_check_ensures = false;
    string verdict_format = "text";
    string verdict_mode;
    string spec_lock_expected;
    bool unslop = false, unslop_fail_on_proven = false, allow_todo = false, allow_debug_trace = false;
    string unslop_fn = "*", unslop_diff_base, unslop_level = "proven";
    int unslop_budget = -1;
    string tla_spacer_file;
    string tla_prove_file;
    unsigned tla_spacer_rlimit = 2000000;
    unsigned tla_prove_k = 4;
    unsigned tla_prove_bmc = 16;
    auto noelide = false;
    auto stacks = false;
    auto stats = false;
    auto forcejit = false, standalone = false, shared = false, staticlib = false;
    auto flat_c_abi = false;
    string symbol_prefix;
    auto fastbuild = false, noshards = false, releasebuild = false, checkedbuild = false, optremarks = false;
    string optremarks_flt;
    string profilename;
    size_t splitn = 1;    // Compile generated C in up to this many parallel units.
    bool splitoption = false;
    auto json = false, refresh = false, debug = false, verbose = false, dryrun = false;
    if (auto ef = getenv("GOOSE_FORMAT"); ef && *ef) {
        string ev(ef);
        if (ev == "text" || ev == "json" || ev == "sarif") {
            verdict_format = ev;
            if (ev == "json") json = true;
        }
    }
    auto debuginfo = false;   // -g: --debug, and the C built for stepping the Goose source.
    auto jsondiag = false;
    string ccrequest, docname, targettriple, cpuarch, ltomode, pgogen, pgouse, fp_contract, hw_leaves_receipt;
    bool jcc_align = false;
    bool wasm_tail_call = false;
    // The inlining at its highest: what a run or build defaults to
    // (DEFAULTOPTLEVEL, optimize.h). The C compiler optimizes whatever the
    // level, unless --debug (Builder::CFlags).
    // -g keeps every function as a frame of its own: no inlining,
    // unless an -O asks for it.
    auto optlevel = -1;
    int opt_limit = -1;
    vector<string> cdefines, progargs, includenames, files, raw_opt_tokens;
    for (int i = firstarg; i < argc; i++) {
        int i_start = i;
        size_t files_before = files.size();
        string arg = argv[i];
        if (verb == "doc" && !arg.empty() && arg[0] == '-' &&
            arg != "--stdlib" && arg != "--offline" && arg != "--color") {
            fprintf(stderr, "unknown option for goose doc: %s (goose help doc lists them)\n", arg.c_str());
            return 1;
        }
        // Everything past `--` belongs to the program being run, not here.
        if (arg == "--") {
            for (int j = i + 1; j < argc; j++) progargs.push_back(argv[j]);
            break;
        }
        // These actions return from the argument loop itself, even if
        // --depfile would have come later.
        if (wantsdeps && (arg == "--emit-runtime" || arg == "--gen-runtime-header" ||
                          (arg.starts_with("--") && arg.ends_with("-link")))) {
            fprintf(stderr, "--depfile requires C output (-o out.c) for a single program\n");
            return 1;
        }
        if (arg == "--dump") dump = true;
        else if (arg == "--tokens") tokens = true;
        else if (arg == "--parse") parseonly = true;
        else if (arg == "--roundtrip") roundtrip = true;
        else if (arg == "--dump-file" && i + 1 < argc) dumpfile = argv[++i];
        else if (arg == "--dump-comptime" && i + 1 < argc) dumpcomptime = argv[++i];
        else if (arg == "--comptime-strict") comptimestrict = true;
        else if (arg == "--comptime-limit" && i + 1 < argc) {
            char *end = nullptr;
            const char *val = argv[++i];
            comptimelimit = strtod(val, &end);
            if (!end || end == val || *end || !std::isfinite(comptimelimit) || !(comptimelimit >= 0)) {
                fprintf(stderr, "--comptime-limit takes a number of CPU seconds, 0 for none: %s\n", val);
                return 1;
            }
        }
        else if (arg == "--comptime-steps" && i + 1 < argc) {
            char *end = nullptr;
            const char *val = argv[++i];
            comptimesteps = strtoll(val, &end, 10);
            if (!end || end == val || *end || comptimesteps < 0) {
                fprintf(stderr, "--comptime-steps takes a non-negative integer step budget (0 for none): %s\n", val);
                return 1;
            }
        }
        else if (arg == "--comptime-mem" && i + 1 < argc) {
            char *end = nullptr;
            const char *val = argv[++i];
            comptimemem = strtoll(val, &end, 10);
            if (!end || end == val || *end || comptimemem < 0) {
                fprintf(stderr, "--comptime-mem takes a non-negative MiB cap (0 for unlimited): %s\n", val);
                return 1;
            }
        }
        else if (arg == "--comptime-stack-depth" && i + 1 < argc) {
            char *end = nullptr;
            const char *val = argv[++i];
            comptimestackdepth = strtoll(val, &end, 10);
            if (!end || end == val || *end || comptimestackdepth < 0) {
                fprintf(stderr, "--comptime-stack-depth takes a non-negative call depth (0 for unlimited): %s\n", val);
                return 1;
            }
        }
        else if (arg == "--comptime-trace") comptimetrace = true;
        else if (arg == "--comptime-opt") comptimeopt = true;
        else if (arg == "--comptime-pure") comptimepure = true;
        else if (arg == "--cache") scriptcache = true;
        else if (arg == "--no-cache") noscriptcache = true;
        else if (arg == "--contracts-prop") contractsprop = true;
        else if (arg == "--seed" && i + 1 < argc) propopts.seed = strtoull(argv[++i], nullptr, 10);
        else if (arg == "--replay" && i + 1 < argc) { propopts.seed = strtoull(argv[++i], nullptr, 10); propopts.replay = true; }
        else if (arg == "--repeat" && i + 1 < argc) propopts.repeat = atoi(argv[++i]);
        else if (arg == "--prop-cases" && i + 1 < argc) propopts.cases = atoi(argv[++i]);
        else if (arg == "--filter" && i + 1 < argc) propopts.filters.push_back(argv[++i]);
        else if (arg == "--specs") specs = true;
        else if (arg == "--audit") audit = true;
        else if (arg == "--deep" || arg.rfind("--deep=", 0) == 0) {
            check_deep = true;
            if (arg.rfind("--deep=", 0) == 0) {
                string dm = arg.substr(7);
                if (dm == "full") check_deep_full = true;
                else {
                    fprintf(stderr, "--deep takes no value or =full, not %s\n", dm.c_str());
                    return 1;
                }
            }
        }
        else if (arg == "--verdict" || arg.rfind("--verdict=", 0) == 0) {
            verdict = true; nocgen = true;
            if (arg.rfind("--verdict=", 0) == 0) {
                verdict_mode = arg.substr(10);
                if (verdict_mode != "audit" && verdict_mode != "claims" && verdict_mode != "full") {
                    fprintf(stderr, "--verdict takes audit, claims, or full, not %s\n", verdict_mode.c_str());
                    return 1;
                }
            }
        }
        else if (arg == "--spec-audit") { verdict = true; nocgen = true; verdict_mode = "audit"; }
        else if (arg.rfind("--spec-lock=", 0) == 0 || (arg == "--spec-lock" && i + 1 < argc)) {
            spec_lock_expected = arg.rfind("--spec-lock=", 0) == 0 ? arg.substr(12) : string(argv[++i]);
            bool hex_ok = spec_lock_expected.size() == 64;
            for (char ch : spec_lock_expected)
                if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) hex_ok = false;
            if (!hex_ok) {
                fprintf(stderr, "--spec-lock requires a 64-char lowercase hex BLAKE3 digest, not %s\n",
                        spec_lock_expected.c_str());
                return 1;
            }
            verdict = true; nocgen = true;
        }
        else if (arg.rfind("--format=", 0) == 0 || (arg == "--format" && i + 1 < argc)) {
            verdict_format = arg.rfind("--format=", 0) == 0 ? arg.substr(9) : string(argv[++i]);
            if (verdict_format != "text" && verdict_format != "json" && verdict_format != "sarif" &&
                verdict_format != "jsonl" && verdict_format != "slab") {
                fprintf(stderr, "--format takes text, json, sarif, jsonl, or slab, not %s\n", verdict_format.c_str());
                return 1;
            }
            if (verdict_format == "json") json = true;
        }
        else if (arg == "--audit-policy" && i + 1 < argc) auditpolicy = argv[++i];
        else if (arg.rfind("--audit-policy=", 0) == 0) auditpolicy = arg.substr(15);
        else if (arg == "--unslop") unslop = true;
        else if (arg == "--fail-on-proven") unslop_fail_on_proven = true;
        else if (arg == "--allow-todo") allow_todo = true;
        else if (arg == "--allow-debug-trace") allow_debug_trace = true;
        else if (arg.rfind("--level=", 0) == 0 || (arg == "--level" && i + 1 < argc)) {
            unslop_level = arg.rfind("--level=", 0) == 0 ? arg.substr(8) : string(argv[++i]);
            if (unslop_level != "proven" && unslop_level != "advisory" &&
                unslop_level != "structural" && unslop_level != "deep") {
                fprintf(stderr, "--level takes proven, advisory, structural, or deep, not %s\n",
                        unslop_level.c_str());
                return 1;
            }
        }
        else if (arg.rfind("--fn=", 0) == 0 || (arg == "--fn" && i + 1 < argc)) {
            unslop_fn = arg.rfind("--fn=", 0) == 0 ? arg.substr(5) : string(argv[++i]);
        } else if (arg.rfind("--budget=", 0) == 0 || (arg == "--budget" && i + 1 < argc)) {
            string v = arg.rfind("--budget=", 0) == 0 ? arg.substr(9) : string(argv[++i]);
            errno = 0;
            char *end = nullptr;
            long long bv = strtoll(v.c_str(), &end, 10);
            if (errno == ERANGE || !end || end == v.c_str() || *end || bv < 0 || bv > INT_MAX) {
                fprintf(stderr, "--budget takes a non-negative 32-bit integer: %s\n", v.c_str());
                return 1;
            }
            unslop_budget = (int)bv;
        } else if (arg.rfind("--diff-base=", 0) == 0 || (arg == "--diff-base" && i + 1 < argc)) {
            unslop_diff_base = arg.rfind("--diff-base=", 0) == 0 ? arg.substr(12) : string(argv[++i]);
        } else if (arg.rfind("--overlay=", 0) == 0 || (arg == "--overlay" && i + 1 < argc)) {
            string ov = arg.rfind("--overlay=", 0) == 0 ? arg.substr(10) : string(argv[++i]);
            auto eq = ov.find('=');
            if (eq == string::npos || eq == 0 || eq + 1 >= ov.size()) {
                fprintf(stderr, "--overlay requires REL=PATH, not %s\n", ov.c_str());
                return 1;
            }
            overlays_raw.emplace_back(ov.substr(0, eq), ov.substr(eq + 1));
        }
        else if (arg == "--expects") runexpects = true;
        else if (arg == "--steps" && i + 1 < argc) {
            char *end = nullptr;
            const char *val = argv[++i];
            simsteps = strtoll(val, &end, 10);
            if (!end || end == val || *end || simsteps < 0) {
                fprintf(stderr, "--steps takes a non-negative integer: %s\n", val);
                return 1;
            }
        }
        else if (arg == "--trace" && i + 1 < argc) simtrace = argv[++i];
        else if (arg == "--verify-tla") {
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                string nxt = argv[i + 1];
                if (nxt.size() >= 4 && nxt.compare(nxt.size() - 4, 4, ".tla") == 0) {
                    simtla = argv[++i];
                } else if (!files.empty()) {
                    simtla = argv[++i];
                } else {
                    simtla_auto = true;
                }
            } else {
                simtla_auto = true;
            }
        }
        else if (arg == "--check-coverage") sim_check_cov = true;
        else if (arg == "--no-coverage") sim_check_cov = false;
        else if (arg == "--verify-determinism") sim_verify_det = true;
        else if (arg == "--explore-schedules" && i + 1 < argc) {
            char *end = nullptr;
            const char *val = argv[++i];
            sim_explore_n = strtoll(val, &end, 10);
            if (!end || end == val || *end || sim_explore_n < 0) {
                fprintf(stderr, "--explore-schedules takes a non-negative integer: %s\n", val);
                return 1;
            }
        }
        else if (arg == "--explore-depth" && i + 1 < argc) {
            char *end = nullptr;
            const char *val = argv[++i];
            sim_explore_depth = strtoll(val, &end, 10);
            if (!end || end == val || *end || sim_explore_depth <= 0) {
                fprintf(stderr, "--explore-depth takes a positive integer: %s\n", val);
                return 1;
            }
        }
        else if (arg == "--replay-schedule" && i + 1 < argc) simreplay_sched = argv[++i];
        else if (arg == "--codemod" && i + 1 < argc) codemodfile = argv[++i];
        else if (arg == "--apply-proven") apply_proven = true;
        else if (arg.rfind("--require=", 0) == 0) {
            if (!query_require.empty()) query_require += ',';
            query_require += arg.substr(10);
        } else if (arg == "--require" && i + 1 < argc) {
            if (!query_require.empty()) query_require += ',';
            query_require += argv[++i];
        } else if (arg.rfind("--table=", 0) == 0) {
            has_query_tables = true;
            if (!query_tables.empty()) query_tables += ',';
            query_tables += arg.substr(8);
        } else if (arg == "--table" && i + 1 < argc) {
            has_query_tables = true;
            if (!query_tables.empty()) query_tables += ',';
            query_tables += argv[++i];
        }
        else if (arg == "--stacks") stacks = true;
        else if (arg == "--stack-reserve" && i + 1 < argc) {
            uint64_t size;
            // A whole page at least, 64 KB being the largest a platform
            // uses: the runtime rounds a reservation down to whole pages.
            if (!ParseSize(argv[++i], size) || size < (64ull << 10) || size > (1ull << 48)) {
                fprintf(stderr, "--stack-reserve takes a size from 64 KB to 256 TB (2^48, "
                                "goose_spec.md 10.4), with an optional K, M, G or T suffix: %s\n",
                        argv[i]);
                return 1;
            }
            cdefines.push_back(cat("GS_STACK_RESERVE=", size, "ull"));
        }
        else if (arg == "--check") nocgen = true;
        else if (arg == "--diagnostics" && i + 1 < argc) {
            string how = argv[++i];
            if (how != "json" && how != "text") {
                fprintf(stderr, "--diagnostics takes json or text, not %s\n", how.c_str());
                return 1;
            }
            jsondiag = how == "json";
        }
        else if (arg == "--no-bce") { nobce = true; explicit_nobce = true; }
        else if (arg == "--strict-no-extern-bce") strict_no_extern_bce = true;
        else if (arg == "--extern-check-ensures") extern_check_ensures = true;
        else if (arg == "--reverse-independent") reverseindep = true;
        else if (arg == "--no-z3") noz3 = true;
        else if (arg == "--contracts=prove") { noz3 = false; contracts_require_proved = true; contracts_off = false; }
        else if (arg == "--contracts=check") { noz3 = true; contracts_require_proved = false; contracts_off = false; }
        else if (arg == "--contracts=off") { noz3 = true; contracts_require_proved = false; contracts_off = true; }
        else if (arg == "--contracts-report") contractsreport = true;
        else if (arg == "--contracts-test") contractstest = true;
        else if (arg == "--contracts-mutate") contractsmutate = true;
        else if (arg == "--tla-spacer" && i + 1 < argc) tla_spacer_file = argv[++i];
        else if (arg == "--tla-prove" && i + 1 < argc) tla_prove_file = argv[++i];
        else if ((arg == "--k" || arg == "--bmc" || arg == "--rlimit") && i + 1 < argc) {
            char *end = nullptr;
            const char *val = argv[++i];
            errno = 0;
            long long v = strtoll(val, &end, 10);
            if (!end || end == val || *end || errno == ERANGE || v < 0 || v > UINT_MAX || (arg == "--k" && v == 0)) {
                fprintf(stderr, "%s takes a %s integer: %s\n", arg.c_str(),
                        arg == "--k" ? "positive" : "non-negative", val);
                return 1;
            }
            if (arg == "--k") tla_prove_k = (unsigned)v;
            else if (arg == "--bmc") tla_prove_bmc = (unsigned)v;
            else tla_spacer_rlimit = (unsigned)v;
        } else if (arg == "--assumptions") {
            query_assumptions = true;
        } else if (arg.rfind("--dump-smt=", 0) == 0) {
            dump_smt_dir = arg.substr(11);
        } else if (arg == "--dump-smt" && i + 1 < argc) {
            dump_smt_dir = argv[++i];
        } else if (arg == "--z3-bounds") z3bounds = 1;
        else if (arg == "--z3-bounds=hot") z3bounds = 2;
        else if (arg == "--z3-stats") z3_stats = true;
        else if (arg.rfind("--top=", 0) == 0 || (arg == "--top" && i + 1 < argc)) {
            const char *val = arg.rfind("--top=", 0) == 0 ? arg.c_str() + 6 : argv[++i];
            char *end = nullptr; errno = 0;
            long long v = strtoll(val, &end, 10);
            if (!end || end == val || *end || errno == ERANGE || v < 0 || v > INT_MAX) {
                fprintf(stderr, "--top takes a non-negative integer: %s\n", val);
                return 1;
            }
            z3_stats_top = (int)v;
        }
        else if (arg.rfind("--fp-contract=", 0) == 0 || (arg == "--fp-contract" && i + 1 < argc)) {
            fp_contract = arg.rfind("--fp-contract=", 0) == 0 ? arg.substr(14) : string(argv[++i]);
            if (fp_contract != "off" && fp_contract != "fast") {
                fprintf(stderr, "--fp-contract takes off or fast, not %s\n", fp_contract.c_str());
                return 1;
            }
        }
        else if (arg.rfind("--hw-leaves-receipt=", 0) == 0 || (arg == "--hw-leaves-receipt" && i + 1 < argc)) {
            hw_leaves_receipt = arg.rfind("--hw-leaves-receipt=", 0) == 0 ? arg.substr(20) : string(argv[++i]);
            bool hok = hw_leaves_receipt.size() == 64;
            for (char ch : hw_leaves_receipt)
                if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) hok = false;
            if (!hok) {
                fprintf(stderr, "--hw-leaves-receipt requires a 64-char lowercase hex BLAKE3 digest\n");
                return 1;
            }
        }
        else if (arg == "--jcc-align") jcc_align = true;
        else if (arg == "--tail-call") wasm_tail_call = true;
        else if ((arg == "--z3-rlimit" || arg == "--z3-quake") && i + 1 < argc) {
            char *end = nullptr; const char *val = argv[++i]; errno = 0;
            long long v = strtoll(val, &end, 10);
            bool bad = !end || end == val || *end || errno == ERANGE || v > UINT_MAX ||
                       (arg == "--z3-rlimit" ? v <= 0 : v < 0);
            if (bad) {
                fprintf(stderr, "%s takes a %s integer: %s\n", arg.c_str(),
                        arg == "--z3-rlimit" ? "positive" : "non-negative", val);
                return 1;
            }
            if (arg == "--z3-rlimit") { z3_rlimit = (unsigned)v; explicit_z3_rlimit = true; } else { z3_quake = (unsigned)v; explicit_z3_quake = true; }
        }
        else if (arg.rfind("--z3-rlimit=", 0) == 0 || arg.rfind("--z3-quake=", 0) == 0) {
            bool is_rl = arg[5] == 'r';
            const char *val = arg.c_str() + (is_rl ? 12 : 11);
            char *end = nullptr; errno = 0;
            long long v = strtoll(val, &end, 10);
            bool bad = !end || end == val || *end || errno == ERANGE || v > UINT_MAX ||
                       (is_rl ? v <= 0 : v < 0);
            if (bad) {
                fprintf(stderr, "%s takes a %s integer: %s\n", is_rl ? "--z3-rlimit" : "--z3-quake",
                        is_rl ? "positive" : "non-negative", val);
                return 1;
            }
            if (is_rl) { z3_rlimit = (unsigned)v; explicit_z3_rlimit = true; } else { z3_quake = (unsigned)v; explicit_z3_quake = true; }
        }
        else if (arg == "--bce-test") bcetest = true;
        else if (arg == "--bce-lines") bcelines = true;
        else if (arg == "--bce-hot") bcehot = true;
        else if (arg == "--simd-report") simdreport = true;
        else if (arg == "--claims") claims = true;
        else if (arg == "--claims-json") claims = claimsjson = true;
        else if (arg == "--claims-since") {
            if (i + 1 >= argc || !*argv[i + 1]) {
                fprintf(stderr, "--claims-since takes a file that --claims-json wrote\n");
                return 1;
            }
            claimssince = argv[++i];
        }
        else if (arg == "--simd") {
            if (i + 1 >= argc || !ParseSimdLevels(argv[i + 1], simdmin, simdmax)) {
                fprintf(stderr, "--simd takes sse2, avx2, avx512 or native, with a + after it for "
                                "that instruction set and the ones above it%s%s\n",
                        i + 1 < argc ? ": " : "", i + 1 < argc ? argv[i + 1] : "");
                return 1;
            }
            i++;
        }
        // Unsound; a measurement aid only (see CodeGen::norfcheck).
        else if (arg == "--unsafe-no-rf-check") norfcheck = true;
        // A reference for testing (see CodeGen::noelide).
        else if (arg == "--no-copy-elision") noelide = true;
        else if (arg == "--jit") forcejit = true;
        else if (arg == "--standalone") standalone = true;
        else if (arg == "--shared") shared = true;
        else if (arg == "--static-lib") staticlib = true;
        else if (arg == "--flat-c-abi") flat_c_abi = true;
        else if (arg == "--symbol-prefix" && i + 1 < argc) symbol_prefix = argv[++i];
        else if (arg.rfind("--symbol-prefix=", 0) == 0) symbol_prefix = arg.substr(16);
        else if (arg == "--fast") fastbuild = true;
        else if (arg == "--release") releasebuild = true;
        else if (arg == "--opt-remarks") optremarks = true;
        else if (arg.rfind("--opt-remarks=", 0) == 0) {
            optremarks = true;
            optremarks_flt = arg.substr(14);
        }
        else if (arg.rfind("--profile=", 0) == 0 || (arg == "--profile" && i + 1 < argc)) {
            string prof = arg.rfind("--profile=", 0) == 0 ? arg.substr(10) : string(argv[++i]);
            if (prof != "fast" && prof != "default" && prof != "checked" && prof != "release") {
                fprintf(stderr, "--profile takes fast, default, checked, or release, not %s\n", prof.c_str());
                return 1;
            }
            if (!profilename.empty() && profilename != prof) {
                fprintf(stderr, "conflicting --profile values: %s and %s\n", profilename.c_str(), prof.c_str());
                return 1;
            }
            profilename = prof;
        }
        else if (arg == "--cpu" && i + 1 < argc) cpuarch = argv[++i];
        else if (arg.rfind("--cpu=", 0) == 0) {
            cpuarch = arg.substr(6);
            if (cpuarch.empty()) { fprintf(stderr, "--cpu= requires a target architecture\n"); return 1; }
        }
        else if (arg == "--lto") ltomode = "thin";
        else if (arg == "--no-lto") ltomode = "off";
        else if (arg.rfind("--lto=", 0) == 0) {
            ltomode = arg.substr(6);
            if (ltomode.empty()) { fprintf(stderr, "--lto= requires thin, full, or off\n"); return 1; }
        }
        else if (arg == "--pgo-gen") pgogen = "pgo-data";
        else if (arg.rfind("--pgo-gen=", 0) == 0) {
            pgogen = arg.substr(10);
            if (pgogen.empty()) { fprintf(stderr, "--pgo-gen= requires a directory path\n"); return 1; }
        }
        else if (arg == "--pgo-use" && i + 1 < argc) pgouse = argv[++i];
        else if (arg.rfind("--pgo-use=", 0) == 0) {
            pgouse = arg.substr(10);
            if (pgouse.empty()) { fprintf(stderr, "--pgo-use= requires a profile path\n"); return 1; }
        }
        else if (arg == "--no-shards") noshards = true;
        else if (arg == "--split") {
            splitoption = true;
            if (i + 1 >= argc) {
                fprintf(stderr, "--split takes a number of C units from 1 to 32\n");
                return 1;
            }
            string_view n = argv[++i];
            auto [end, ec] = std::from_chars(n.data(), n.data() + n.size(), splitn);
            if (ec != std::errc() || end != n.data() + n.size() || splitn < 1 || splitn > 32) {
                fprintf(stderr, "--split takes a number of C units from 1 to 32\n");
                return 1;
            }
        }
        else if (arg == "--multi-test") multitest = true;
        else if (arg == "--gen-runtime-header") {
            try {
                GenRuntimeHeader(exe.c_str());
            } catch (CompileError &e) {
                PrintDiagnosticText(e.msg);
                return 1;
            }
            return 0;
        }
        else if (arg == "--test-macho-codesig") {
            return RunMachoCodeSigSelfTest(stdout);
        }
        else if (arg == "--emit-runtime" && i + 1 < argc) {
            auto path = argv[++i];
            auto src = RuntimeObjectSource();
            if (!WriteFileChecked(path, src)) {
                fprintf(stderr, "cannot write output file: %s\n", path);
                return 1;
            }
            printf("wrote %s (%d bytes)\n", path, (int)src.size());
            return 0;
        }
        // Hidden: what a shader compiles to, without a program around it.
        else if (arg == "--compile-shader" && i + 1 < argc) shaderfile = argv[++i];
        else if (arg == "--shader-source" && i + 1 < argc) shadersource = argv[++i];
        // `--<name>-link msvc|cc`: the response file of a blessed package
        // compiled into this compiler (builtin.h).
        else if (arg.size() > 7 && arg.rfind("--", 0) == 0 &&
                 arg.compare(arg.size() - 5, 5, "-link") == 0 && i + 1 < argc) {
            try {
                auto style = argv[++i];
                auto path = BuiltinLinkFile(arg.substr(2, arg.size() - 7), style, DirOf(exe));
                printf("%s\n", path.c_str());
            } catch (CompileError &e) {
                PrintDiagnosticText(e.msg);
                return 1;
            }
            return 0;
        }
        else if (arg == "-O0") optlevel = 0;
        else if (arg == "-O1") optlevel = 1;
        else if (arg == "-O2") optlevel = 2;
        else if (arg == "--opt-limit" && i + 1 < argc) {
            char *ep = nullptr;
            long long v = strtoll(argv[++i], &ep, 10);
            if (!ep || *ep || v < -1 || v > INT_MAX) { fprintf(stderr, "--opt-limit takes an integer >= -1\n"); return 1; }
            opt_limit = (int)v;
        }
        else if (arg.rfind("--opt-limit=", 0) == 0) {
            auto sv = arg.substr(12);
            char *ep = nullptr;
            long long v = strtoll(sv.c_str(), &ep, 10);
            if (sv.empty() || !ep || *ep || v < -1 || v > INT_MAX) { fprintf(stderr, "--opt-limit takes an integer >= -1\n"); return 1; }
            opt_limit = (int)v;
        }
        else if (arg == "-o" || arg == "--header" || arg == "--include" || arg == "--stdlib" ||
                 arg == "--cc" || arg == "--target" || arg == "--color" || arg == "-D") {
            if (i + 1 >= argc) {
                fprintf(stderr, "option %s requires a value\n", arg.c_str());
                return 2;
            }
            string val = argv[++i];
            if (arg == "-o") outname = val;
            else if (arg == "--header") headername = val;
            else if (arg == "--include") includenames.push_back(val);
            else if (arg == "--stdlib") stdlibdir = val;
            else if (arg == "--cc") ccrequest = val;
            else if (arg == "--target") targettriple = val;
            else if (arg == "-D") cdefines.push_back(val);
            else if (arg == "--color") {
                if (val != "auto" && val != "always" && val != "never") {
                    fprintf(stderr, "--color takes auto, always or never, not %s\n", val.c_str());
                    return 2;
                }
                stderrcolor = val == "always" ? StderrColor(true) : val == "auto" && StderrColor(false);
            }
        }
        else if (arg.rfind("--cc=", 0) == 0) {
            ccrequest = arg.substr(5);
            if (ccrequest.empty()) { fprintf(stderr, "option --cc= requires a value\n"); return 2; }
        }
        else if (arg.rfind("--stdlib=", 0) == 0) {
            stdlibdir = arg.substr(9);
            if (stdlibdir.empty()) { fprintf(stderr, "option --stdlib= requires a value\n"); return 2; }
        }
        else if (arg.rfind("--target=", 0) == 0) {
            targettriple = arg.substr(9);
            if (targettriple.empty()) { fprintf(stderr, "option --target= requires a value\n"); return 2; }
        }
        else if (arg.rfind("--color=", 0) == 0) {
            string val = arg.substr(8);
            if (val != "auto" && val != "always" && val != "never") {
                fprintf(stderr, "--color takes auto, always or never, not %s\n", val.c_str());
                return 2;
            }
            stderrcolor = val == "always" ? StderrColor(true) : val == "auto" && StderrColor(false);
        }
        else if (arg.rfind("-o=", 0) == 0) {
            outname = arg.substr(3);
            if (outname.empty()) { fprintf(stderr, "option -o= requires a value\n"); return 2; }
        }
        else if (arg == "--depfile") {
            if (!depfile.empty() || i + 1 == argc || !*argv[i + 1] || *argv[i + 1] == '-') {
                fprintf(stderr, "--depfile takes one output path, once\n");
                return 2;
            }
            depfile = argv[++i];
        }
        else if (arg == "--json") { json = true; verdict_format = "json"; }
        else if (arg == "--refresh") refresh = true;
        else if (arg == "--debug" || arg == "-g" || arg == "--debug-info") {
            if (arg != "--debug") debuginfo = true;
            debug = true;
        }
        else if (arg == "-v") verbose = true;
        else if (arg == "--stats") stats = true;
        else if (arg == "--dry-run") dryrun = true;
        else if (arg == "--update") package_update = true;
        else if (arg == "--offline") package_nofetch = true;
        else if (arg == "--dump-docs") dumpdocs = true;
        // A -D lands in the generated C itself rather than on some backend's
        // command line, so a JIT run and a compiled one see the same source.
        else if (arg.rfind("-D", 0) == 0 && arg.size() > 2) cdefines.push_back(arg.substr(2));
        else if (!arg.empty() && arg[0] == '-') {
            string near;
            int best = 3;
            bool exact_known = false;
            for (auto &opt : HelpOptions(verb.empty() ? "run" : verb)) {
                int d = EditDistance(arg, opt);
                if (d == 0) { exact_known = true; break; }
                if (d > 0 && d < best) { best = d; near = opt; }
            }
            if (exact_known) {
                fprintf(stderr, "option %s requires a value\n", arg.c_str());
                return 2;
            }
            fprintf(stderr, "unknown option: %s%s (goose --help lists them)\n", arg.c_str(),
                    near.empty() ? "" : cat(": did you mean ", near, "?").c_str());
            return 2;
        }
        else files.push_back(arg);
        if (files.size() == files_before) {
            for (int k = i_start; k <= i; k++) raw_opt_tokens.push_back(argv[k]);
        }
    }
    if (check_deep) {
        if (!verb.empty() && verb != "check") {
            fprintf(stderr, "--deep is an option of goose check\n");
            return 1;
        }
        if (noz3 || contracts_off) {
            fprintf(stderr, "error: --deep cannot be combined with %s\n",
                    contracts_off ? "--contracts=off" : "--no-z3 / --contracts=check");
            return 1;
        }
        verdict = true;
        nocgen = true;
        if (verdict_mode.empty()) verdict_mode = check_deep_full ? "full" : "claims";
        if (z3bounds == 0) z3bounds = 2;
        contracts_require_proved = true;
        if (!explicit_z3_rlimit) z3_rlimit = 4000000;
        if (check_deep_full) {
            if (!explicit_z3_quake) z3_quake = 3;
            contractsmutate = true;
        }
    }
    if (extern_check_ensures && contracts_off) {
        fprintf(stderr, "error: --extern-check-ensures cannot be combined with --contracts=off\n");
        return 1;
    }
    if (!tla_spacer_file.empty())
        return Z3CheckChcFile(tla_spacer_file.c_str(), tla_spacer_rlimit, stdout);
    if (!tla_prove_file.empty())
        return Z3ProveTlaFile(tla_prove_file.c_str(), tla_prove_k, tla_prove_bmc, tla_spacer_rlimit,
                              verdict_format, stdout);
    if (dryrun && verb != "build") {
        fprintf(stderr, "--dry-run is an option of goose build\n");
        return 1;
    }
    if (splitoption && verb != "build") {
        fprintf(stderr, "--split is an option of goose build\n");
        return 1;
    }
    if (!depfile.empty() && (!verb.empty() || outname.empty() || files.size() != 1 ||
        multitest || forcejit || nocgen || tokens || parseonly || dump || dumpdocs ||
        !dumpfile.empty() || !shaderfile.empty())) {
        fprintf(stderr, "--depfile requires C output (-o out.c) for a single program\n");
        return 1;
    }
    if (verbose || dryrun) ProgressPlain();
    // `goose do [step] [args...]`: runs `./build.goose` (or `-f <file.goose>`) cached with step args.
    if (verb == "do") {
        string buildfile = "build.goose";
        vector<string> stepargs;
        for (size_t fi = 0; fi < files.size(); fi++) stepargs.push_back(files[fi]);
        for (auto &a : progargs) stepargs.push_back(a);
        if (!FileExists(buildfile)) {
            fprintf(stderr, "error: `goose do` expects build.goose in the current directory\n");
            return 1;
        }
        verb = "run";
        scriptcache = true;
        files = { buildfile };
        progargs = std::move(stepargs);
    }
    TargetSpec targetspec;
    try {
        targetspec = ParseTargetSpec(targettriple);
    } catch (CompileError &e) {
        PrintDiagnosticText(e.msg);
        return 1;
    }
    if (verb == "toolchain") {
        try {
            auto tools = FindTools(ccrequest, refresh);
            // The modules a program can import without a build: those of
            // the blessed packages compiled in.
            vector<string> builtin;
            for (auto &e : BlessedTable())
                if (BuiltinLookup(e.package)) builtin.push_back(e.import);
            fputs(ToolsReport(tools, json, builtin).c_str(), stdout);
            return tools.havecc ? 0 : 1;
        } catch (CompileError &e) {
            PrintDiagnosticText(e.msg);
            return 1;
        }
    }
    if (shared && verb != "build") {
        fprintf(stderr, "--shared is an option of goose build\n");
        return 1;
    }
    if (staticlib && verb != "build") {
        fprintf(stderr, "--static-lib is an option of goose build\n");
        return 1;
    }
    if (shared && staticlib) {
        fprintf(stderr, "--shared and --static-lib cannot be combined\n");
        return 1;
    }
    // What `goose build` builds with; its -o names the executable or shared
    // library, and the C goes to the program's build directory (build.h).
    BuildOptions buildopts;
    buildopts.target = targetspec;
    buildopts.fp_contract = fp_contract;
    string builddir;
    if (profilename == "fast") fastbuild = true;
    else if (profilename == "release") releasebuild = true;
    else if (profilename == "checked") { checkedbuild = true; releasebuild = true; }
    if (debug || checkedbuild) {
        bool has_gs_debug = false;
        for (auto &d : cdefines) {
            if (d == "GS_DEBUG" || d.rfind("GS_DEBUG=", 0) == 0) {
                if (checkedbuild && d == "GS_DEBUG=0") {
                    fprintf(stderr, "--profile checked cannot be combined with -DGS_DEBUG=0\n");
                    return 1;
                }
                has_gs_debug = true;
            }
        }
        if (!has_gs_debug) cdefines.push_back("GS_DEBUG=1");
    }
    if (verdict_mode == "audit" || verdict_mode == "full") {
        contractsmutate = true;
        audit = true;
    }
    // Stage 48A: Single-shot `goose build --verdict=full` compiles & embeds `.note.gfork.cert`
    // directly after full verification passes (eliminating check-vs-build TOCTOU!).
    bool build_with_cert = (verb == "build" && verdict && verdict_mode == "full");
    if (build_with_cert) {
        nocgen = false;
        // CP-172: default `--fp-contract=off` under certified builds to prevent cross-OS Clang-vs-GCC FMA drift.
        if (fp_contract.empty()) fp_contract = "off";
    }
    if ((verdict_format == "jsonl" || verdict_format == "slab") &&
        !(verb == "query" && !files.empty() && files[0] == "tables")) {
        fprintf(stderr, "--format=%s is only supported for `goose query tables`\n", verdict_format.c_str());
        return 1;
    }
    bool explicit_z3 = contracts_require_proved || contractsreport || contractstest || contractsmutate ||
                       verdict || z3bounds > 0 || explicit_z3_rlimit || z3_stats || z3_quake > 0 ||
                       !dump_smt_dir.empty() || !auditpolicy.empty() || !spec_lock_expected.empty();
    if (audit && !verdict && verdict_format == "sarif") {
        fprintf(stderr, "--audit supports --format=text or json, not sarif\n");
        return 1;
    }
    if (verb != "build" && (!profilename.empty() || releasebuild || checkedbuild || optremarks || !cpuarch.empty() || !ltomode.empty() || !pgogen.empty() || !pgouse.empty() || jcc_align || wasm_tail_call)) {
        fprintf(stderr, "--release/--profile/--cpu/--lto/--pgo-*/--opt-remarks/--jcc-align/--tail-call are only supported with `goose build`\n");
        return 1;
    }
    // Stage 36B: Smart Zero-Ceremony CLI Defaults — resolve bare `.goose` stems & zero-arg workspaces.
    if (verb != "query") {
        for (auto &f : files) f = ResolveGooseStem(f);
    }
    auto run_tests_parallel = [&](const vector<string> &tfiles) -> int {
        auto t_start = chrono::steady_clock::now();
        unsigned hw = thread::hardware_concurrency();
        if (!hw) hw = 1u;
        size_t nworkers = EffectiveCompilerJobs(tfiles.size(), 8u);
        // Prevent 8x8=64 nested thread oversubscription across child `goose test` processes.
        bool set_child_jobs = false;
        if (nworkers > 1) {
            const char *cur_j = getenv("GOOSE_JOBS");
            if (!cur_j || !*cur_j) {
                unsigned per_child = std::max<unsigned>(1u, hw / (unsigned)nworkers);
                SetEnvVar("GOOSE_JOBS", cat(per_child));
                set_child_jobs = true;
            }
        }
        struct ChildJobsGuard {
            bool active;
            ~ChildJobsGuard() { if (active) UnsetEnvVar("GOOSE_JOBS"); }
        } child_jobs_guard { set_child_jobs };
        vector<ProcessResult> results(tfiles.size());
        atomic<size_t> next_idx{0};
        vector<thread> pool;
        pool.reserve(nworkers);
        for (size_t w = 0; w < nworkers; w++) {
            pool.emplace_back([&]() {
                for (;;) {
                    size_t idx = next_idx.fetch_add(1);
                    if (idx >= tfiles.size()) break;
                    vector<string> tcmd = { exe, "test" };
                    for (auto &tok : raw_opt_tokens) tcmd.push_back(tok);
                    tcmd.push_back(tfiles[idx]);
                    if (!progargs.empty()) {
                        tcmd.push_back("--");
                        for (auto &pa : progargs) tcmd.push_back(pa);
                    }
                    results[idx] = RunProcess(tcmd);
                }
            });
        }
        for (auto &th : pool) th.join();
        double wall_s = chrono::duration<double>(chrono::steady_clock::now() - t_start).count();
        int failed = 0;
        for (size_t i = 0; i < tfiles.size(); i++) {
            if (!results[i].output.empty()) {
                fwrite(results[i].output.data(), 1, results[i].output.size(),
                       results[i].code == 0 ? stdout : stderr);
            } else if (!results[i].started) {
                fprintf(stderr, "error: failed to launch goose test for %s\n", tfiles[i].c_str());
            }
            if (!results[i].started || results[i].code != 0) failed++;
        }
        int passed = (int)tfiles.size() - failed;
        fprintf(failed ? stderr : stdout, "goose test: %d passed, %d failed (%zu files, %.2fs)\n",
                passed, failed, tfiles.size(), wall_s);
        fflush(stdout);
        fflush(stderr);
        return failed ? 1 : 0;
    };
    if (verb == "test" && !multitest && files.size() > 1) {
        return run_tests_parallel(files);
    }
    if (files.empty() && (verb == "check" || verb == "build" || verb == "run")) {
        string def_entry;
        if (ResolveDefaultEntry(verb.c_str(), def_entry)) files.push_back(def_entry);
        else if (FileExists("main.goose") && FileExists("src/main.goose")) return 1;
    } else if (files.empty() && verb == "test") {
        std::error_code tec;
        if (filesystem::is_directory("test", tec) && !tec) {
            vector<string> tfiles;
            filesystem::directory_iterator it("test", tec), end;
            for (; !tec && it != end; it.increment(tec)) {
                std::error_code fec;
                if (it->is_regular_file(fec) && !fec && it->path().extension() == ".goose")
                    tfiles.push_back(it->path().generic_string());
            }
            sort(tfiles.begin(), tfiles.end());
            if (tfiles.size() == 1) {
                files.push_back(tfiles[0]);
            } else if (tfiles.size() > 1) {
                return run_tests_parallel(tfiles);
            }
        }
        if (files.empty() && FileExists("build.goose")) {
            vector<string> dcmd = { exe, "do", "test" };
            return RunPassthrough(dcmd);
        }
    }
    if (verb == "sim" && simtla_auto && !files.empty()) {
        if (!ResolveDefaultTla(files[0], simtla)) return 1;
    }
    if (verb == "run" || verb == "sim" || verb == "test") {
        if (!outname.empty()) {
            fprintf(stderr, "goose %s takes no -o: it compiles and runs the program in this "
                            "process\n", verb.c_str());
            return 1;
        }
        forcejit = true;
        if (verb == "test") runexpects = true;
        if (verb == "sim") {
            runexpects = true;
            if (optlevel < 0 && !debuginfo) optlevel = 1;
            simseed = propopts.seed;
            if (sim_explore_n < 0 || sim_explore_depth <= 0) {
                fprintf(stderr, "goose sim: --explore-schedules must be >= 0 and --explore-depth >= 1\n");
                return 1;
            }
            if (sim_explore_n > 0 && !simtla.empty()) {
                fprintf(stderr, "goose sim: --verify-tla cannot be combined with --explore-schedules\n");
                return 1;
            }
            if (simtrace.empty() && !simtla.empty()) {
                simtrace = cat(GooseHome(), "/sim_trace_", RandomHex16(), ".jsonl");
                simtrace_auto = true;
            }
            SetEnvVar("GOOSE_SIM_SEED", cat(simseed));
            SetEnvVar("GOOSE_SIM_STEPS", cat(simsteps));
            if (!simtrace.empty()) SetEnvVar("GOOSE_SIM_TRACE", simtrace);
            SetEnvVar("GOOSE_SIM_CHECK_COV", sim_check_cov ? "1" : "0");
            if (!simreplay_sched.empty()) SetEnvVar("GOOSE_SIM_SCHEDULE", simreplay_sched);

            // Multi-run modes (`--verify-determinism`, `--explore-schedules N`): build once into a
            // fast temporary executable so child `abort()`s are caught cleanly without killing us.
            if (sim_verify_det || sim_explore_n > 0) {
                if (files.size() != 1) {
                    fprintf(stderr, "goose sim --verify-determinism/--explore-schedules takes exactly one .goose file\n");
                    return 1;
                }
                string tmpdir = cat(GooseHome(), "/sim_work_", RandomHex16());
                std::error_code ec;
                filesystem::create_directories(filesystem::path(tmpdir), ec);
                #ifdef _WIN32
                    string sim_bin = cat(tmpdir, "/sim_bin.exe");
                #else
                    string sim_bin = cat(tmpdir, "/sim_bin");
                #endif
                vector<string> bcmd = { exe, "build", debug ? "--debug" : "--fast", "-o", sim_bin };
                if (!debug && optlevel > 0) bcmd.push_back(cat("-O", optlevel));
                if (debuginfo) bcmd.push_back("-g");
                if (!stdlibdir.empty()) { bcmd.push_back("--stdlib"); bcmd.push_back(stdlibdir); }
                if (noz3) bcmd.push_back("--no-z3");
                if (nobce) bcmd.push_back("--no-bce");
                for (auto &d : cdefines) { bcmd.push_back("-D"); bcmd.push_back(d); }
                bcmd.push_back(files[0]);
                SetEnvVar("GOOSE_SIM_BUILD", "1");
                auto bres = RunProcess(bcmd);
                UnsetEnvVar("GOOSE_SIM_BUILD");
                if (!bres.started || bres.code != 0) {
                    if (!bres.output.empty()) fputs(bres.output.c_str(), stderr);
                    filesystem::remove_all(filesystem::path(tmpdir), ec);
                    if (simtrace_auto) filesystem::remove(filesystem::path(simtrace), ec);
                    return 1;
                }
                vector<string> rcmd = { sim_bin };
                for (auto &a : progargs) rcmd.push_back(a);

                auto fmt_sched = [](const vector<int64_t> &v) -> string {
                    string s;
                    for (size_t k = 0; k < v.size(); k++) {
                        if (k > 0) s.push_back(',');
                        Append(s, v[k]);
                    }
                    return s;
                };

                int final_rc = 0;
                if (sim_verify_det) {
                    string h1p = cat(tmpdir, "/h1.txt"), h2p = cat(tmpdir, "/h2.txt");
                    SetEnvVar("GOOSE_SIM_HASH_OUT", h1p);
                    auto r1 = RunProcess(rcmd);
                    string h1; LoadFile(h1p, h1);
                    SetEnvVar("GOOSE_SIM_HASH_OUT", h2p);
                    auto r2 = RunProcess(rcmd);
                    string h2; LoadFile(h2p, h2);
                    UnsetEnvVar("GOOSE_SIM_HASH_OUT");
                    if (!r1.started || !r2.started || r1.code != r2.code || r1.output != r2.output || h1 != h2) {
                        fprintf(stderr, "sim determinism: NON-DETERMINISTIC (seed=%llu)\n"
                                        "  run1: code=%d hash=%s\n  run2: code=%d hash=%s\n",
                                (unsigned long long)simseed, r1.code, h1.c_str(), r2.code, h2.c_str());
                        final_rc = 1;
                    } else if (r1.code != 0) {
                        if (!r1.output.empty()) fputs(r1.output.c_str(), stderr);
                        final_rc = r1.code;
                    } else {
                        printf("sim determinism: VERIFIED (seed=%llu, hash=%s)\n",
                               (unsigned long long)simseed, h1.empty() ? "stdout-exact" : h1.c_str());
                    }
                    if (final_rc == 0 && !simtla.empty()) {
                        final_rc = RunVerifyTlaTrace(exe, simtrace, simtla);
                    }
                }

                if (final_rc == 0 && sim_explore_n > 0) {
                    string exp_path = cat(tmpdir, "/explore.txt");
                    SetEnvVar("GOOSE_SIM_EXPLORE_OUT", exp_path);
                    deque<vector<int64_t>> q;
                    set<vector<int64_t>> queued;
                    q.push_back({});
                    queued.insert({});
                    int64_t explored = 0;
                    bool bug_found = false;
                    vector<int64_t> bug_sched;
                    string bug_out;

                    auto run_sched = [&](const vector<int64_t> &sc, vector<pair<int64_t, int64_t>> &realized) -> ProcessResult {
                        realized.clear();
                        filesystem::remove(filesystem::path(exp_path), ec);
                        if (sc.empty()) UnsetEnvVar("GOOSE_SIM_SCHEDULE");
                        else SetEnvVar("GOOSE_SIM_SCHEDULE", fmt_sched(sc));
                        auto pr = RunProcess(rcmd);
                        string etxt;
                        if (LoadFile(exp_path, etxt) && !etxt.empty()) {
                            size_t pos = 0;
                            while (pos < etxt.size()) {
                                size_t comma = etxt.find(',', pos);
                                string tok = comma == string::npos ? etxt.substr(pos) : etxt.substr(pos, comma - pos);
                                size_t sl = tok.find('/');
                                if (sl != string::npos) {
                                    int64_t tk = strtoll(tok.substr(0, sl).c_str(), nullptr, 10);
                                    int64_t ar = strtoll(tok.substr(sl + 1).c_str(), nullptr, 10);
                                    realized.push_back({ tk, ar });
                                }
                                if (comma == string::npos) break;
                                pos = comma + 1;
                            }
                        }
                        return pr;
                    };

                    while (!q.empty() && explored < sim_explore_n) {
                        auto cur = std::move(q.front());
                        q.pop_front();
                        explored++;
                        vector<pair<int64_t, int64_t>> realized;
                        auto pr = run_sched(cur, realized);
                        if (!pr.started || pr.code != 0) {
                            bug_found = true;
                            bug_sched = cur;
                            bug_out = pr.output;
                            break;
                        }
                        int64_t lim = min((int64_t)realized.size(), sim_explore_depth);
                        for (int64_t d = (int64_t)cur.size(); d < lim; d++) {
                            int64_t ar = realized[d].second;
                            int64_t tk = realized[d].first;
                            if (ar <= 1) continue;
                            for (int64_t alt = 0; alt < ar; alt++) {
                                if (alt == tk) continue;
                                vector<int64_t> child;
                                child.reserve((size_t)d + 1);
                                for (int64_t k = 0; k < d; k++) child.push_back(realized[k].first);
                                child.push_back(alt);
                                if (queued.insert(child).second) q.push_back(std::move(child));
                            }
                        }
                    }

                    if (bug_found) {
                        vector<pair<int64_t, int64_t>> dummy;
                        while (!bug_sched.empty()) {
                            vector<int64_t> shorter(bug_sched.begin(), bug_sched.end() - 1);
                            auto pr = run_sched(shorter, dummy);
                            if (pr.started && pr.code != 0) bug_sched = std::move(shorter);
                            else break;
                        }
                        string csv = fmt_sched(bug_sched);
                        if (csv.empty()) {
                            printf("sim schedule explorer: BUG FOUND after %lld schedule(s)\n"
                                   "  minimal schedule: (default)\n"
                                   "  reproduce: goose sim %s --seed %llu\n",
                                   (long long)explored, files[0].c_str(), (unsigned long long)simseed);
                        } else {
                            printf("sim schedule explorer: BUG FOUND after %lld schedule(s)\n"
                                   "  minimal schedule: %s\n"
                                   "  reproduce: goose sim %s --seed %llu --replay-schedule '%s'\n",
                                   (long long)explored, csv.c_str(), files[0].c_str(),
                                   (unsigned long long)simseed, csv.c_str());
                        }
                        if (!bug_out.empty()) fputs(bug_out.c_str(), stderr);
                        final_rc = 1;
                    } else {
                        printf("sim schedule explorer: PASS (%lld schedule(s) explored, max_depth=%lld, 0 failures)\n",
                               (long long)explored, (long long)sim_explore_depth);
                    }
                    UnsetEnvVar("GOOSE_SIM_EXPLORE_OUT");
                    UnsetEnvVar("GOOSE_SIM_SCHEDULE");
                }
                if (simtrace_auto) filesystem::remove(filesystem::path(simtrace), ec);
                filesystem::remove_all(filesystem::path(tmpdir), ec);
                return final_rc;
            }
        }
    } else if (verb == "query") {
        if (verdict_format == "sarif" && (files.empty() || files[0] != "unslop")) {
            fprintf(stderr, "goose query supports --format=text or json (sarif supported for query unslop)\n");
            return 1;
        }
        if (!files.empty() && files[0] == "validity" && files.size() == 5) {
            query_kind = "validity";
            string qfile = ResolveGooseStem(files[1]);
            query_fn = files[2];
            query_sources = files[3];
            query_invalidators = files[4];
            files = { qfile };
            nocgen = true;
            nobce = true;
            noz3 = true;
        } else if (!files.empty() && files[0] == "effects" && (files.size() == 2 || files.size() == 3)) {
            query_kind = "effects";
            string qfile = ResolveGooseStem(files[1]);
            query_fn = files.size() == 3 ? files[2] : "*";
            files = { qfile };
            nocgen = true;
            // Run BCE + Z3 when nopanic/noabort is requested so EF_ABORT reflects post-Z3 surviving traps.
            string rlow = query_require;
            for (auto &ch : rlow) if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
            bool need_traps = (rlow.find("panic") != string::npos || rlow.find("abort") != string::npos);
            if (!need_traps) { nobce = true; noz3 = true; }
        } else if (!files.empty() && files[0] == "cache" && (files.size() == 1 || files.size() == 2)) {
            query_kind = "cache";
            if (files.size() == 1) {
                return RunQueryCache(nullptr, "", verdict_format, stdout);
            }
            string qfile = ResolveGooseStem(files[1]);
            files = { qfile };
            nocgen = true;
            nobce = true;
            noz3 = true;
        } else if (!files.empty() && files[0] == "goals" && files.size() == 2) {
            query_kind = "goals";
            string qfile = ResolveGooseStem(files[1]);
            files = { qfile };
            nocgen = true;
            nobce = true;
            noz3 = true;
        } else if (!files.empty() && files[0] == "unslop" && files.size() >= 2) {
            query_kind = "unslop";
            vector<string> qfiles;
            qfiles.reserve(files.size() - 1);
            for (size_t qi = 1; qi < files.size(); qi++) qfiles.push_back(ResolveGooseStem(files[qi]));
            files = std::move(qfiles);
            nocgen = true;
            nobce = true;
            noz3 = true;
        } else if (!files.empty() && files[0] == "tables" && files.size() == 2) {
            query_kind = "tables";
            string qfile = filesystem::path(ResolveGooseStem(files[1])).lexically_normal().generic_string();
            while (qfile.rfind("./", 0) == 0) qfile.erase(0, 2);
            files = { qfile };
            if (verdict_format == "text") verdict_format = "jsonl";
            if (verdict_format != "jsonl" && verdict_format != "slab") {
                fprintf(stderr, "goose query tables supports --format=jsonl or slab\n");
                return 1;
            }
            nocgen = true;
            nobce = true;
            noz3 = true;
        } else {
            fprintf(stderr,
                    "usage:\n"
                    "  goose query validity <file.goose> <Fn|*> <sources> <invalidators> [--format=text|json]\n"
                    "  goose query effects <file.goose> [Fn|*] [--require ...] [--assumptions] [--format=text|json]\n"
                    "  goose query goals <file.goose> [--format=text|json]\n"
                    "  goose query tables <file.goose> [--table=<csv|all>] [--format=jsonl|slab]\n"
                    "  goose query unslop <file.goose> [file2.goose ...] [--fn=<pat>] [--level=proven|advisory|structural|deep] [--budget=15] [--diff-base=<ref>] [--fail-on-proven] [--format=text|json|sarif]\n"
                    "  goose query cache [file.goose] [--format=text|json]\n");
            return 1;
        }
    } else if (verb == "check") {
        nocgen = true;
        // Stage 53B (`53B-FAST-ITER`): Plain `goose check` defaults to fast `-O0 --no-bce --no-z3`
        // (with sound post-TC auto-escalation for user `checkfree`, `@monoid`/`@associative`/`@commutative`,
        // live `#gpu::kernel`, `deferred_effect_asserts`, and `#secret`), leaving explicit flags 100% strict!
        if (!explicit_z3 && !contracts_off && !nobce && !noz3 && optlevel < 0 && opt_limit < 0 &&
            !audit && !bcetest && !bcelines && !bcehot && !strict_no_extern_bce && !specs && !stacks && !simdreport &&
            !claims && claimssince.empty() && !reverseindep) {
            fast_check_mode = true;
            optlevel = 0;
            nobce = true;
            noz3 = true;
        }
    } else if (verb == "doc") {
        package_nofetch = true;
        if (files.size() > 2 || (files.size() == 2 && files.back().empty())) {
            fprintf(stderr, "goose doc takes a file and optionally one qualified name\n");
            return 1;
        }
        if (files.size() == 2) {
            docname = files.back();
            files.pop_back();
        }
    } else if (verb == "fetch") {
        // Parsing is what fetches: every package the root declares is
        // fetched as its entry is reached.
        parseonly = true;
    } else if (verb == "build") {
        if (dryrun) package_nofetch = true;
        if (multitest || (!headername.empty() && !shared && !staticlib)) {
            fprintf(stderr, "goose build takes one program, and --header only with --shared or --static-lib; "
                            "the flag form (-o out.c) writes the C for a C host\n");
            return 1;
        }
        if (!cpuarch.empty() && !IsValidCpuArch(cpuarch)) {
            fprintf(stderr, "invalid --cpu architecture: %s\n", cpuarch.c_str());
            return 1;
        }
        if (!ltomode.empty() && ltomode != "thin" && ltomode != "full" && ltomode != "off") {
            fprintf(stderr, "--lto takes thin, full, or off, not %s\n", ltomode.c_str());
            return 1;
        }
        if (!pgogen.empty() && !pgouse.empty()) {
            fprintf(stderr, "--pgo-gen and --pgo-use cannot be used together\n");
            return 1;
        }
        if (checkedbuild && contracts_off) {
            fprintf(stderr, "--profile checked cannot be combined with --contracts=off\n");
            return 1;
        }
        if ((releasebuild || checkedbuild || !cpuarch.empty() || (!ltomode.empty() && ltomode != "off") || !pgogen.empty() || !pgouse.empty()) &&
            (debug || fastbuild)) {
            fprintf(stderr, "--release/--profile checked/--cpu/--lto/--pgo cannot be combined with --debug or --fast\n");
            return 1;
        }
        string pgou_hash;
        if (!pgogen.empty()) {
            pgogen = ForwardSlashes(AbsolutePath(pgogen));
            noshards = true; // Deterministic single-TU paths keep GCC .gcda and Clang profiles consistent.
        }
        if (!pgouse.empty()) {
            pgouse = ForwardSlashes(AbsolutePath(pgouse));
            pgou_hash = HashPgoProfile(pgouse);
            noshards = true;
        }
        if (shared || staticlib) standalone = true;
        if (!symbol_prefix.empty()) {
            bool ok_pfx = isalpha((unsigned char)symbol_prefix[0]) || symbol_prefix[0] == '_';
            for (unsigned char c : symbol_prefix)
                if (!(isalnum(c) || c == '_')) ok_pfx = false;
            if (!ok_pfx) {
                fprintf(stderr, "invalid --symbol-prefix '%s' (must match [A-Za-z_][A-Za-z0-9_]*)\n",
                        symbol_prefix.c_str());
                return 1;
            }
        }
        if (fastbuild && optlevel < 0) optlevel = 0;
        if (fastbuild && optlevel == 0 && !bcetest && !bcelines && !bcehot && !nobce) {
            fast_build_skip_bce = true;
            nobce = true;
        }
        if (fastbuild && optlevel == 0 && !explicit_z3 && !contracts_off && !noz3) {
            fast_build_skip_z3 = true;
            noz3 = true;
        }
        buildopts = BuildOptions { debug, verbose, dryrun, standalone, shared, fastbuild, noshards,
                                   outname, targetspec, releasebuild, checkedbuild, optremarks, optremarks_flt, cpuarch, ltomode, pgogen, pgouse, pgou_hash, staticlib, fp_contract, jcc_align, simdmin, "", wasm_tail_call };
        outname.clear();
    }
    // --simd reaches the C as runtime.h's two macros, whoever compiles it:
    // the highest level with versions, and the level its flags must give.
    if (simdmax < 2) cdefines.push_back(cat("GS_SIMD=", simdmax));
    if (simdmin > 0) cdefines.push_back(cat("GS_SIMD_MIN=", simdmin));
    if (splitn > 1 && (standalone || shared || forcejit ||
                       nocgen || multitest || parseonly || tokens || dump || dumpdocs)) {
        fprintf(stderr, "--split requires a goose build with a separate runtime\n");
        return 1;
    }
    if (splitn > 1) {
        for (auto &d : cdefines) {
            auto name = d.substr(0, d.find('='));
            if (name == "GS_SPLIT_OWNER" || name == "GS_PROGRAM_SHARED") {
                fprintf(stderr, "--split reserves the C define %s\n", name.c_str());
                return 1;
            }
        }
    }
    if (files.size() > 1 && !multitest && !(verb == "query" && query_kind == "unslop")) {
        fprintf(stderr, "multiple input files given\n");
        return 1;
    }
    if (!shaderfile.empty()) {
        try {
            auto blob = CompileShaderFile(shaderfile);
            if (optlevel > 0) {
                auto tool = FindSpirvOpt();
                if (!tool.path.empty()) {
                    ShaderOptStats st;
                    if (!OptimizeShaderBlob(blob, tool, st) && !st.warn.empty())
                        fprintf(stderr, "warning: spirv-opt failed on %s (%s); keeping unoptimized SPIR-V\n",
                                shaderfile.c_str(), st.warn.c_str());
                }
            }
            DumpShaderBlob(blob, shadersource);
        } catch (CompileError &e) {
            PrintDiagnosticText(e.msg);
            return 1;
        }
        return 0;
    }
    if (files.empty()) {
        auto help = HelpText(verb);
        fprintf(stderr, "%s\n%s\n", help.substr(0, help.find("\n\n") + 1).c_str(),
                verb.empty() ? "goose --help lists the commands and common options."
                             : cat("goose ", verb, " --help lists its options.").c_str());
        return 1;
    }
    if (verb == "doc" && !FileExists(files[0]) && !files[0].ends_with(".goose")) {
        docmodule = files[0];
        docsource = cat("import ", docmodule, ";\n");
    }
    // With no output file the program is compiled into this process and run,
    // which is what --jit asks for explicitly; a build writes the C to its
    // build directory instead.
    auto jit = verb != "build" && (forcejit || outname.empty());
    if (!headername.empty() && (jit || multitest)) {
        fprintf(stderr, "--header requires C output for a single input file\n");
        return 1;
    }
    // A header is for a C host, which supplies its own main and starts the
    // program through goose_init (and may end it through goose_exit).
    auto library = !headername.empty() || shared || staticlib;
    if (multitest && (tokens || !dumpfile.empty() || !progargs.empty() ||
                      (!outname.empty() && outname.find('%') == string::npos) ||
                      (jit && !nocgen && !parseonly && !dump))) {
        fprintf(stderr, "--multi-test runs no programs and writes no dump files: it takes "
                        "--check, --parse, --dump or an -o with a %%, and no --tokens, "
                        "--dump-file, --jit or program arguments\n");
        return 1;
    }
    // Reserve stdout for program output or JSON when either is requested.
    auto msgs = jit || jsondiag || claimsjson ? stderr : stdout;
    auto claimsout = (jit && !nocgen) || jsondiag ? stderr : stdout;
    // The file being compiled, the C file it goes to, if any, and the
    // --include headers as that C file names them.
    string filename, outfile;
    vector<string> includes;
    vector<string> cfiles;  // The C units of this build, including the owner first.
    PrehashedC prehash;
    // What a JIT run compiles and starts, once the compile produced it.
    string program;
    // Sharded C TUs when `goose build` compiles across multiple objects.
    optional<ShardedProgram> sharded;
    // The program's Ast outlives the compile: a build and a JIT run read
    // its packages, for the native parts the program needs (native.h).
    unique_ptr<Ast> astp;
    unique_ptr<CodeGen> cgp;
    vector<int> nativepkgs;
    // The compile's diagnostics as data (--diagnostics json): the warnings
    // as they come, then the error's.
    vector<Diagnostic> found;
    struct StageTimings {
        double parse_ms = 0, resolve_ms = 0, tc_ms = 0, purity_ms = 0, unslop_ms = 0;
        double opt_ms = 0, bce_ms = 0, z3_ms = 0, cg_ms = 0;
        double shard_ms = 0, rt_ms = 0, hash_ms = 0, cc_ms = 0, link_ms = 0;
        chrono::steady_clock::time_point start = chrono::steady_clock::now();
    };
    StageTimings st;
    auto ms_since = [](chrono::steady_clock::time_point t0) {
        return chrono::duration<double, milli>(chrono::steady_clock::now() - t0).count();
    };
    auto print_stages = [&] {
        if (!stats) return;
        double total = ms_since(st.start);
        double rss_mb = (double)ProcessPeakRssBytes() / (1024.0 * 1024.0);
        fprintf(msgs, "stages: parse=%.1fms resolve=%.1fms tc=%.1fms purity=%.1fms unslop=%.1fms opt=%.1fms "
                      "bce=%.1fms z3=%.1fms cg=%.1fms shard=%.1fms rt=%.1fms hash=%.1fms cc=%.1fms link=%.1fms "
                      "total=%.1fms rss=%.1fMB\n",
                st.parse_ms, st.resolve_ms, st.tc_ms, st.purity_ms, st.unslop_ms, st.opt_ms,
                st.bce_ms, st.z3_ms, st.cg_ms, st.shard_ms, st.rt_ms, st.hash_ms,
                st.cc_ms, st.link_ms, total, rss_mb);
    };
    bool build_script_cache = false;
    bool main_hermetic = false;
    bool test_had_warnings = false;
    string test_pass2_key;
    bool test_pass2_hit = false;
    TestFn1CaptureState test_fn1_cap;
    int test_fn_cached = 0;
    auto compile = [&]() -> int {
        main_hermetic = false;
        test_had_warnings = false;
        test_pass2_key.clear();
        test_pass2_hit = false;
        test_fn1_cap = TestFn1CaptureState {};
        test_fn_cached = 0;
        st = StageTimings {};
        if (tokens) {
            DumpTokens(filename);
            return 0;
        }
        if (!files.empty()) cas::SetTargetHint(files[0]);
        astp = make_unique<Ast>();
        if (!depfile.empty() || scriptcache || verb == "run" || verb == "test" || (!outfile.empty() && !nocgen) || !dumpfile.empty())
            astp->embeddedinputs = make_unique<set<string>>();
        if (jsondiag) {
            astp->sink = [&](const Diagnostic &d) { found.push_back(d); };
        } else if (verb == "test") {
            astp->sink = [&](const Diagnostic &d) {
                if (d.warning) test_had_warnings = true;
                PrintDiagnosticText(d.text);
            };
        }
        auto stdlibdirs = StdlibDirs(stdlibdir, exe);
        // `54A-0B-DEVLOOP-FAST`: Single-file virtual overlay `--overlay REL=PATH` (thread-safe read-only map).
        unordered_map<string, shared_ptr<const string>> overlay_by_key;
        auto overlay_key = [](const string &p) -> string {
            std::error_code ec1, ec2;
            auto abs_p = filesystem::absolute(filesystem::path(p), ec1);
            auto can_p = ec1 ? filesystem::path(p) : filesystem::weakly_canonical(abs_p, ec2);
            string s = ForwardSlashes((ec1 || ec2) ? p : can_p.generic_string());
            #ifdef _WIN32
            for (auto &ch : s) ch = (char)tolower((unsigned char)ch);
            #endif
            return s;
        };
        if (!overlays_raw.empty()) {
            for (auto &[rel_raw, tmp_path] : overlays_raw) {
                auto buf = make_shared<string>();
                if (!LoadFile(tmp_path, *buf)) {
                    fprintf(stderr, "--overlay: cannot open replacement file: %s\n", tmp_path.c_str());
                    return 1;
                }
                string rel = ForwardSlashes(rel_raw);
                while (rel.rfind("./", 0) == 0) rel.erase(0, 2);
                auto bind = [&](const string &cand) {
                    overlay_by_key[PathKey(cand)] = buf;
                    overlay_by_key[overlay_key(cand)] = buf;
                };
                bind(rel);
                if (rel.rfind("stdlib/", 0) == 0) {
                    string tail = rel.substr(7);
                    for (auto &sd : stdlibdirs) bind(cat(sd, tail));
                } else if (rel.rfind("packages/", 0) == 0) {
                    for (auto &sd : stdlibdirs) bind(cat(sd, "../", rel));
                }
            }
        }
        SourceProvider overlay_fn;
        if (!overlay_by_key.empty()) {
            overlay_fn = [&](const string &p) -> const string * {
                if (auto it = overlay_by_key.find(PathKey(p)); it != overlay_by_key.end()) return it->second.get();
                if (auto it = overlay_by_key.find(overlay_key(p)); it != overlay_by_key.end()) return it->second.get();
                return nullptr;
            };
        }
        ComptimeStats ctstats;
        struct ComptimeTraceGuard {
            bool on;
            const ComptimeStats &st;
            ~ComptimeTraceGuard() { if (on) PrintComptimeTraceSummary(st); }
        } ct_trace_guard { comptimetrace, ctstats };
        auto make_ctenv = [&](ComptimeStats *s) {
            return ComptimeEnv { stdlibdirs, exe, dumpcomptime, s, astp.get(),
                                 comptimelimit, comptimesteps, false, comptimestrict, comptimepure,
                                 comptimemem, comptimestackdepth, comptimetrace, comptimeopt, nullptr, cdefines, overlay_fn };
        };
        auto ctenv = make_ctenv(&ctstats);
        astp->target.os = targetspec.os;
        astp->target.arch = targetspec.arch;
        astp->target.ptr_bits = targetspec.ptr_bits;
        astp->target.debug = debug || checkedbuild;
        astp->target.release = releasebuild && !checkedbuild;
        astp->target.mode = verb == "test" ? "test" :
                          verb == "sim" ? "sim" :
                          verb == "build" ? "build" :
                          (verb == "check" || nocgen) ? "check" : "run";
        if (auto sb = getenv("GOOSE_SIM_BUILD"); sb && *sb) astp->target.mode = "sim";
        if (verb == "test") astp->platform_mode = "test";
        else if (verb == "sim" || getenv("GOOSE_SIM_BUILD")) {
            astp->platform_mode = "sim";
            if (getenv("GOOSE_SIM_BUILD")) runexpects = true;
        }
        astp->comptime = [&](Ast::ComptimeRequest &rq, string &name) {
            return RunComptime(rq, name, ctenv);
        };
        astp->comptime_batch = [&](vector<Ast::BatchBakeItem> &items) {
            RunComptimeBatch(items, ctenv);
        };
        // Skip Stage-0 note eval in read-only `query unslop` only when no `#platform` / whole-program `#insert` needs it.
        astp->eval_notes_fn = [&](Ast &a) {
            if (verb == "query" && query_kind == "unslop" && !a.has_platform && a.whole_program_inserts.empty())
                return;
            EvaluateComptimeNotes(a, ctenv);
        };
        SourceProvider propsrc;
        string proptext;
        if (contractsprop) {
            // The file's text with the harness after it, as the file itself (propgen.h).
            if (optlevel < 0) optlevel = 0;
            nobce = noz3 = true;
            string text;
            if (auto otext = overlay_fn ? overlay_fn(filename) : nullptr) text = *otext;
            else if (!LoadFile(filename, text)) throw CompileError { cat("cannot read ", filename) };
            Ast tmp;
            tmp.sink = [](const Diagnostic &) {};
            ParseProgram(tmp, filename, stdlibdirs, DirOf(exe), {}, overlay_fn);
            if (tmp.errors.empty()) {
                PropHarness h(tmp, filename, propopts);
                proptext = h.SpliceMain(tmp, std::move(text));
                auto abs = AbsolutePath(filename);
                propsrc = [&proptext, abs](const string &p) -> const string * {
                    return AbsolutePath(p) == abs ? &proptext : nullptr;
                };
                astp->propmode = true;
            }
        }
        if (verb == "fix" && codemodfile.empty()) {
            auto &ast = *astp;
            (void)apply_proven;
            vector<Diagnostic> fix_diags;
            ast.sink = [&](const Diagnostic &d) { fix_diags.push_back(d); };
            ast.keep_parsed_bodies = true;
            unique_ptr<Purity> fix_purity;
            try {
                ParseProgram(ast, filename, stdlibdirs, DirOf(exe), propsrc, overlay_fn);
                if (ast.errors.empty()) {
                    ResolveTypeNames(ast);
                    if (ast.errors.empty()) TypeCheckProgram(ast, library, true);
                    if (ast.errors.empty()) {
                        fix_purity = std::make_unique<Purity>(ast);
                        fix_purity->Run();
                    }
                }
            } catch (CompileError &e) {
                if (e.diags.empty() && !e.msg.empty()) {
                    PrintDiagnosticText(e.msg);
                    return 1;
                }
                for (auto d : e.diags) { ast.Classify(d); fix_diags.push_back(std::move(d)); }
            }
            bool had_zero_errors = ast.errors.empty() && fix_purity;
            vector<UnslopSpanEdit> extra_edits;
            if (had_zero_errors) {
                ast.SnapshotPreOptFnHashes(true);
                UnslopConfig fcfg { unslop_fn, 0, 0, unslop_diff_base, "text", false, false, "fix" };
                auto urep = RunUnslopPreOpt(ast, *fix_purity, fcfg, library);
                extra_edits = CollectUnslopSpanEdits(ast, urep);
            }
            map<string, string> pre_snapshots;
            int frc = ApplyProvenFixes(ast, fix_diags, nocgen, msgs,
                                       extra_edits.empty() ? nullptr : &extra_edits,
                                       &pre_snapshots);
            if (frc != 0 && !nocgen && !pre_snapshots.empty()) {
                for (auto &[fpath, orig] : pre_snapshots) WriteFileAtomic(fpath, orig);
                fprintf(stderr, "goose fix: rolled back %zu partially modified file(s)\n", pre_snapshots.size());
                return frc;
            }
            if (frc == 0 && !nocgen && had_zero_errors && !pre_snapshots.empty()) {
                vector<string> vcmd = { exe, "check" };
                if (!stdlibdir.empty()) { vcmd.push_back("--stdlib"); vcmd.push_back(stdlibdir); }
                if (!targettriple.empty()) { vcmd.push_back("--target"); vcmd.push_back(targettriple); }
                if (contracts_off) vcmd.push_back("--contracts=off");
                else if (noz3) vcmd.push_back("--no-z3");
                for (auto &d : cdefines) { vcmd.push_back("-D"); vcmd.push_back(d); }
                if (!spec_lock_expected.empty()) vcmd.push_back(cat("--spec-lock=", spec_lock_expected));
                vcmd.push_back(filename);
                auto vres = RunProcess(vcmd);
                if (!vres.started || vres.code != 0) {
                    for (auto &[fpath, orig] : pre_snapshots) WriteFileAtomic(fpath, orig);
                    fprintf(stderr, "goose fix: rolled back %zu file(s) after post-edit verification failed\n",
                            pre_snapshots.size());
                    if (!vres.output.empty()) fputs(vres.output.c_str(), stderr);
                    return 1;
                }
            }
            return frc;
        }
        auto t_parse = chrono::steady_clock::now();
        if (!docmodule.empty() && !propsrc)
            propsrc = [&](const string &path) -> const string * {
                return path == filename ? &docsource : nullptr;
            };
        ParseProgram(*astp, filename, stdlibdirs, DirOf(exe), propsrc, overlay_fn);
        st.parse_ms = ms_since(t_parse);
        if (stats && ctstats.runs + ctstats.hits)
            fprintf(msgs, "comptime: %d run(s), %d cache hit(s), %.1f ms, %d with a pure generator\n",
                    ctstats.runs, ctstats.hits, ctstats.ms, ctstats.pure);
        if (verb == "query" && query_kind == "cache") {
            return RunQueryCache(astp.get(), filename, verdict_format, stdout);
        }
        // The parser reported what it recovered from as it went; nothing
        // further is asked of a program with a syntax error.
        if (!astp->errors.empty()) return 1;
        if (verb == "doc") {
            auto s = DescribeApi(*astp, docname, docmodule.empty() ? 0 : 1,
                                 !docmodule.empty());
            if (!docname.empty() && s.empty())
                throw CompileError { cat("no declaration named ", docname, " in ",
                                         docmodule.empty() ? filename : docmodule,
                                         " or its imports") };
            fputs(s.c_str(), stdout);
            return 0;
        }
        if (dumpdocs) {
            string s;
            DumpDocs(*astp, s);
            fputs(s.c_str(), stdout);
            return 0;
        }
        if (dump) {
            // Dump is parse-level output: no name resolution or typecheck,
            // so parse-only test files can roundtrip, and every name shows
            // as written.
            string s;
            astp->Dump(s);
            fputs(s.c_str(), stdout);
            return 0;
        }
        // Check all destinations together before writing any of them.
        string mapfile;
        vector<pair<string, string>> outputs;
        if (!outfile.empty() && !parseonly && !nocgen) {
            if (debuginfo) {
                mapfile = outfile.size() > 2 && outfile.ends_with(".c")
                              ? outfile.substr(0, outfile.size() - 2) : outfile;
                mapfile += ".debug.json";
            }
            outputs = { { "C output", outfile }, { "--header", headername },
                        { "debug map", mapfile }, { "--depfile", depfile } };
            if (verb == "build")
                outputs.emplace_back("build output", BuildOutput(filename, buildopts, astp->packages[0].output));
        }
        // The dump as --dump prints it, taken before resolution. The checker
        // discovers embedded inputs that the dump must leave intact.
        string dumped;
        if (roundtrip || !dumpfile.empty()) astp->Dump(dumped);
        if (!dumpfile.empty()) outputs.emplace_back("--dump-file", dumpfile);
        auto prepareoutputs = [&] {
            CheckOutputs(*astp, includes, outputs);
            if (!dryrun && !dumpfile.empty() && !WriteFileChecked(dumpfile, dumped))
                throw CompileError { cat("cannot write dump file: ", dumpfile) };
        };
        // Ahead of the work, for a path that is wrong.
        auto earlier = claimssince.empty() ? Json() : LoadClaimsReport(claimssince);
        auto t_res = chrono::steady_clock::now();
        ResolveTypeNames(*astp);
        st.resolve_ms = ms_since(t_res);
        // As after the parse, which an unknown type name is part of.
        if (!astp->errors.empty()) return 1;
        // With --stats, printed by every run that gets this far, so that one
        // which goes on to fail says by itself which side of resolution it
        // failed on.
        if (stats) fprintf(msgs, "parsed ok: %d top-level declarations, %d file(s)\n",
                (int)astp->topdecls.size(), (int)astp->sources.size());
        // After resolution, so that a program that does not resolve fails as
        // it would without --roundtrip.
        if (roundtrip) {
            CheckRoundtrip(dumped, dumpfile.empty() ? cat(filename, ".dump") : dumpfile,
                           stdlibdirs, DirOf(exe), overlay_fn);
            if (stats) fprintf(msgs, "roundtrip ok: %d bytes of dump\n", (int)dumped.size());
        }
        if (parseonly) { prepareoutputs(); print_stages(); return 0; }
        // Step 42-0: Pre-TypeCheck `unslop1` fast-hit for read-only `query unslop`!
        // Only clean typechecked programs ever publish into `unslop1`, so an exact hit over
        // all loaded post-comptime sources + target + `--lib` skips TypeCheck/Purity.
        if (verb == "query" && query_kind == "unslop") {
            UnslopConfig ucfg { unslop_fn, unslop_collect ? 0 : unslop_budget, unslop_collect ? 0 : -1,
                                unslop_diff_base, verdict_format, unslop_fail_on_proven, true, unslop_level };
            UnslopReport urep;
            if (TryUnslopCasPreTc(*astp, ucfg, urep, library)) {
                if (unslop_collect) {
                    for (auto &f : urep.findings) unslop_collect->findings.push_back(std::move(f));
                    return 0;
                }
                return EmitUnslopReport(urep, ucfg, stdout);
            }
        }
        // `53C-FAST-DEV-BUILD-CAS`: Pre-TC `B_PRINT`-hermetic `test_pass2` CAS (supersedes `test_pass1`).
        // Soundness: hashes full post-comptime verbatim sources + embedded inputs + flags + CompilerSemHash;
        // only clean, warning-free, B_PRINT-only, native-free, rc==0 runs (with no late TC `embed_file`
        // / `embed_shader` additions) publish into `test_pass2`.
        size_t pre_tc_emb_count = astp->embeddedinputs ? astp->embeddedinputs->size() : 0;
        if (verb == "test" && jit && !nocgen && progargs.empty() && !debuginfo && opt_limit < 0 &&
            !noscriptcache && cas::Z3CacheEnabled() && !explicit_z3 && !audit && auditpolicy.empty() &&
            !bcetest && !bcelines &&
            !bcehot && !reverseindep && !noelide && !norfcheck && !specs && !stacks && !simdreport &&
            !claims && claimssince.empty() && !contractsprop && !unslop && !jsondiag &&
            astp->check_requests.empty()) {
            Blake3 tkh;
            tkh.Update("test_pass2\nv1\n");
            tkh.Update(CompilerSemHash()); tkh.UpdateByte(0);
            tkh.Update(RuntimeVersion()); tkh.UpdateByte(0);
            tkh.Update(cat(astp->target.os, "|", astp->target.arch, "|", astp->target.ptr_bits, "|",
                           debug ? 1 : 0, "|", optlevel, "|", explicit_nobce ? 1 : 0, "|",
                           nobce ? 1 : 0, "|", noz3 ? 1 : 0, "|", contracts_off ? 1 : 0, "|",
                           allow_todo ? 1 : 0, "|", allow_debug_trace ? 1 : 0, "|", strict_no_extern_bce ? 1 : 0, "|",
                           extern_check_ensures ? 1 : 0, "\n"));
            for (auto &d : cdefines) { tkh.Update(d); tkh.UpdateByte(0); }
            tkh.UpdateByte('\n');
            for (size_t fi = 0; fi < astp->sources.size(); fi++) {
                tkh.Update(cat(fi, ":", astp->sources[fi].first, ":"));
                if (astp->sources[fi].second) {
                    tkh.Update(cat(astp->sources[fi].second->size(), ":"));
                    tkh.Update(*astp->sources[fi].second);
                }
                tkh.UpdateByte('\n');
            }
            bool emb_ok = true;
            if (astp->embeddedinputs) {
                for (auto &ep : *astp->embeddedinputs) {
                    string eb;
                    if (auto otext = overlay_fn ? overlay_fn(ep) : nullptr) eb = *otext;
                    else if (!LoadFile(ep, eb)) { emb_ok = false; break; }
                    tkh.Update(cat("E:", ep, ":", eb.size(), ":"));
                    tkh.Update(eb);
                    tkh.UpdateByte('\n');
                }
            }
            if (emb_ok) {
                test_pass2_key = cas::KeyHex("test_pass2", tkh.Hex());
                string cached_tp;
                if (cas::Get(test_pass2_key, cached_tp, "ok") && cached_tp.rfind("ok\n", 0) == 0) {
                    string_view out_sv(cached_tp.data() + 3, cached_tp.size() - 3);
                    if (!out_sv.empty()) {
                        SetBinaryStdio();
                        fwrite(out_sv.data(), 1, out_sv.size(), stdout);
                        fflush(stdout);
                    }
                    if (stats) fprintf(msgs, "test_pass2: cached hermetic pass\n");
                    test_pass2_hit = true;
                    print_stages();
                    return 0;
                }
            }
        }
        // Preserve parsed function bodies when verdict, `--unslop`, daily `check`, `#check` directives, or resident dev daemon need them.
        bool auto_check_unslop = (verb == "check" && !verdict && !audit && !jsondiag && !specs &&
                                  !contractsreport && !contractstest && !bcetest && !bcelines &&
                                  !bcehot && !unslop && !stacks && !simdreport && !claims && claimssince.empty());
        bool deliver_full = verdict && verdict_mode == "full";
        bool want_unslop = unslop || deliver_full || auto_check_unslop || (verb == "query" && query_kind == "unslop");
        if (verdict || want_unslop || !astp->check_requests.empty() || (g_resident_capture && g_resident_capture->active))
            astp->keep_parsed_bodies = true;
        auto t_tc = chrono::steady_clock::now();
        auto &ast = TypeCheckProgram(astp, library, nocgen);
        st.tc_ms = ms_since(t_tc);
        // A split build knows its full set of output paths only after
        // code generation has grouped the specializations into units.
        if (splitn == 1 || !ast.errors.empty()) prepareoutputs();
        // The checker reported the errors it went on past, root by root.
        if (!ast.errors.empty()) return 1;
        if (optlevel < 0) optlevel = debuginfo ? 0 : DEFAULTOPTLEVEL;
        // What the bodies of par for and simd for loops touch (par.h): on the checked bodies,
        // before the optimizer inlines the functions whose parameters' roots tell their arrays apart.
        RunParCheck(ast);
        if (!ast.errors.empty()) return 1;
        // Before the optimizer, on the bodies as written; the Z3 tier asks it about calls.
        auto purity = std::make_unique<Purity>(ast);
        auto puritystart = chrono::steady_clock::now();
        purity->Run();
        st.purity_ms = ms_since(puritystart);
        if (stats) fprintf(msgs, "purity: %d of %d function body(ies) pure, %d declared, %.1f ms\n",
                           purity->npure, purity->nbodies, purity->ndeclared, st.purity_ms);
        if (!ast.errors.empty()) return 1;
        purity->EvalDeferredEffectAsserts(false);
        if (!ast.errors.empty()) return 1;
        if (verb == "query" && query_kind == "validity") {
            return RunQueryValidity(ast, query_fn, query_sources, query_invalidators, verdict_format, stdout);
        }
        if (verb == "query" && query_kind == "goals") {
            return RunQueryGoals(ast, verdict_format, stdout);
        }
        if (verb == "query" && query_kind == "tables") {
            purity->RefreshTrapEffects();
            return RunQueryTables(ast, *purity, query_tables, has_query_tables, verdict_format, stdout);
        }
        if (verb == "query" && query_kind == "effects" && nobce && noz3) {
            purity->RefreshTrapEffects();
            return RunQueryEffects(ast, *purity, query_fn, query_require, verdict_format, stdout, query_assumptions);
        }
        if (verb == "query" && query_kind == "unslop") {
            UnslopConfig ucfg { unslop_fn, unslop_collect ? 0 : unslop_budget, unslop_collect ? 0 : -1,
                                unslop_diff_base, verdict_format, unslop_fail_on_proven, true, unslop_level };
            auto urep = RunUnslopPreOpt(ast, *purity, ucfg, library);
            if (unslop_collect) {
                for (auto &f : urep.findings) unslop_collect->findings.push_back(std::move(f));
                return 0;
            }
            return EmitUnslopReport(urep, ucfg, stdout);
        }
        if (verb == "fix") {
            auto cenv = make_ctenv(&ctstats);
            return RunCodemod(ast, *purity, codemodfile, cenv, nocgen, msgs);
        }
        RunConstChecks(ast, make_ctenv(&ctstats));
        if (!ast.errors.empty()) return 1;
        if (runexpects) {
            auto nexp = RunExpects(ast, make_ctenv(&ctstats));
            if (!ast.errors.empty()) return 1;
            if (stats && nexp) fprintf(msgs, "expects: %d passed\n", nexp);
        }
        if (!ast.check_requests.empty()) {
            auto cenv = make_ctenv(&ctstats);
            set<size_t> mutated_checks;
            if (RunCheckDirectives(ast, *purity, cenv, false, &mutated_checks)) {
                if (!ast.errors.empty()) return 1;
                ResetTypeCheckState(ast);
                ast.deferred_effect_asserts.clear();
                TypeCheckProgram(ast, library, nocgen);
                if (!ast.errors.empty()) return 1;
                RunParCheck(ast);
                if (!ast.errors.empty()) return 1;
                purity = std::make_unique<Purity>(ast);
                purity->Run();
                if (!ast.errors.empty()) return 1;
                purity->EvalDeferredEffectAsserts(false);
                if (!ast.errors.empty()) return 1;
                // One-Way Phase Ratchet (Synthesize -> Freeze -> Verify): re-snapshot reflection
                // tables and run read-only verification directives against the post-edit AST,
                // forbidding any further AST mutation.
                RunCheckDirectives(ast, *purity, cenv, true, &mutated_checks);
            }
            if (!ast.errors.empty()) return 1;
        }
        // The clauses are read as written, before the optimizer rewrites the bodies (z3prove.h).
        if (verdict && (noz3 || contracts_off)) {
            fprintf(stderr, "error: --verdict cannot be combined with %s\n",
                    contracts_off ? "--contracts=off" : "--no-z3 / --contracts=check");
            return 1;
        }
        // Stage 53B (`53B-FAST-ITER` + `53B-COMP-PERF`): Sound post-TC auto-escalation BEFORE
        // `Z3SnapshotContracts()`, tracking `fast_build_skip_bce` independently of `--no-z3`.
        if (g_resident_capture && g_resident_capture->active && purity) {
            g_resident_capture->pure_specs.clear();
            for (auto sp : ast.fnspecs)
                if (sp && purity->IsPure(sp)) g_resident_capture->pure_specs.insert(sp);
        }
        bool has_user_checkfree = false, has_user_checkfree_req = false;
        bool has_user_abortfree = false, has_user_promise = false, has_user_clause = false;
        bool has_user_z3_contracts = false, has_user_sealed_inv = false;
        bool has_live_gpu = !ast.gpu_reqs.empty();
        bool has_user_alg_notes = false;
        bool has_user_secret_contract = purity && !purity->secret_trap_specs.empty();
        bool has_deferred_effects = false;
        for (auto &da : ast.deferred_effect_asserts)
            if (da.ca && da.has_abort) { has_deferred_effects = true; break; }
        for (auto si : ast.structinsts) {
            if (si && si->st && !si->invariants.empty() &&
                (si->st->line.fileidx == 0 || !ast.StdlibFile(si->st->line.fileidx))) {
                has_user_sealed_inv = true;
                break;
            }
        }
        for (auto sp : ast.fnspecs) {
            if (!sp || !sp->sf) continue;
            int sfi = sp->sf->line.fileidx;
            bool is_user_fn = (sfi == 0 || !ast.StdlibFile(sfi));
            if (sp->sf->isextern &&
                ((is_user_fn && (!sp->sf->requires_.empty() || !sp->sf->ensures_.empty())) ||
                 (!is_user_fn && !sp->sf->requires_.empty() && purity &&
                  purity->callers.count(sp) > 0 && !purity->callers.at(sp).empty()))) {
                has_user_z3_contracts = true;
            }
            if (!sp->body) continue;
            if (sp->live && Ast::IsGpuKernel(sp->sf)) has_live_gpu = true;
            if (is_user_fn && sp->sf->checkfree) {
                has_user_checkfree = true;
                if (!sp->sf->requires_.empty() || sp->sf->clause) has_user_checkfree_req = true;
            } else if (!is_user_fn && sp->sf->checkfree && (!sp->sf->requires_.empty() || sp->sf->clause) &&
                       purity && purity->callers.count(sp) > 0 && !purity->callers.at(sp).empty()) {
                has_user_checkfree = true;
                has_user_checkfree_req = true;
            }
            if (is_user_fn && sp->sf->abortfree) has_user_abortfree = true;
            if (is_user_fn && sp->sf->promise) has_user_promise = true;
            if (is_user_fn && sp->sf->clause) has_user_clause = true;
            if (is_user_fn && (!sp->sf->requires_.empty() || !sp->sf->ensures_.empty()))
                has_user_z3_contracts = true;
            if (is_user_fn && !has_user_z3_contracts) {
                function<void(Node *)> scan_linv = [&](Node *n) {
                    if (!n || has_user_z3_contracts) return;
                    if (auto ie = Is<IfExpr>(n); ie && ie->contract == 3) {
                        has_user_z3_contracts = true;
                        return;
                    }
                    n->Children(scan_linv);
                };
                scan_linv(sp->body);
            }
            if (is_user_fn && (HasNote(sp->sf->notes, "associative") ||
                               HasNote(sp->sf->notes, "commutative") ||
                               HasNote(sp->sf->notes, "monoid")))
                has_user_alg_notes = true;
        }
        auto reports = claims || !claimssince.empty();
        bool was_fast_check = fast_check_mode;
        if (fast_check_mode && (has_user_abortfree || has_user_promise || has_user_clause ||
                                has_user_checkfree || has_live_gpu || has_user_z3_contracts || has_user_sealed_inv)) {
            fast_check_mode = false;
            optlevel = debuginfo ? 0 : DEFAULTOPTLEVEL;
            nobce = false;
        }
        if (was_fast_check || fast_build_skip_z3 || fast_build_skip_bce) {
            if (has_user_checkfree || has_user_abortfree || has_user_promise || has_user_clause ||
                has_user_z3_contracts || has_user_sealed_inv ||
                has_live_gpu || has_deferred_effects || has_user_secret_contract)
                nobce = false;
            if ((was_fast_check || fast_build_skip_z3) &&
                (has_user_alg_notes || has_live_gpu || has_user_checkfree_req ||
                 has_deferred_effects || has_user_secret_contract ||
                 has_user_z3_contracts || has_user_sealed_inv || has_user_abortfree ||
                 has_user_promise || has_user_clause))
                noz3 = false;
        }
        // Upstream BCE::RefuteAll ahead of Optimizer so verdicts on promises/always-failing checks
        // and stdlib `requires` clauses are independent of -O level (skipped on explicit `--no-bce` or `--contracts=off`).
        map<FnSpec *, BceEffects> written;
        if (!explicit_nobce && !contracts_off) {
            auto t_ref = chrono::steady_clock::now();
            written = RunBceRefuteAll(ast, strict_no_extern_bce, was_fast_check || fast_build_skip_bce);
            st.bce_ms += ms_since(t_ref);
        }
        Z3SessionPtr prover;
        if (!noz3) prover = Z3SnapshotContracts(ast, *purity, contractsreport, msgs, z3_rlimit);
        if (!noz3 || verdict || !ast.spec_badges.empty())
            ast.SnapshotPreOptFnHashes(verdict);
        UnslopConfig ucfg { unslop_fn, unslop_budget, -1, unslop_diff_base, verdict_format,
                            unslop_fail_on_proven, false, unslop_level };
        UnslopReport urep;
        if (unslop || deliver_full || auto_check_unslop) {
            auto t_unslop = chrono::steady_clock::now();
            UnslopConfig run_ucfg = ucfg;
            if (deliver_full || auto_check_unslop) {
                if (!unslop) run_ucfg.level = "proven";
                run_ucfg.budget = 0;
                run_ucfg.per_file_cap = 0;
            }
            urep = RunUnslopPreOpt(ast, *purity, run_ucfg, library);
            st.unslop_ms = ms_since(t_unslop);
        }
        string audit_json;
        if (audit) {
            if (verdict && verdict_format == "json") audit_json = RunAuditReportJson(ast);
            else if (!(verdict && verdict_format == "sarif")) RunAuditReport(ast, msgs, verdict_format);
        }
        AuditSnapshot pre_opt_audit;
        if (!auditpolicy.empty()) pre_opt_audit = CaptureAuditSnapshot(ast);
        // Step 42-0 (G6): When `-DGS_KEEP_VERIFIED_SYMS=1` is passed (by `goose asm --verify-gates`),
        // pin `checkfree`, `@constant_time`, & `#secret` fns with `#inline("never")` so the optimizer
        // never inlines them away and `GS_NOINLINE` expands to `__attribute__((noinline, used))`
        // — ZERO edits to `optimize.h` or `codegen*.h`, ZERO normal `--release` tax!
        {
            bool keep_vs = false;
            for (auto &def : cdefines) {
                if (def == "GS_KEEP_VERIFIED_SYMS" ||
                    (def.rfind("GS_KEEP_VERIFIED_SYMS=", 0) == 0 && def != "GS_KEEP_VERIFIED_SYMS=0")) {
                    keep_vs = true; break;
                }
            }
            if (keep_vs) {
                set<const SStruct *> sec_st;
                set<const SEnum *> sec_en;
                for (auto st : ast.structs) {
                    if (!st) continue;
                    for (auto &nt : st->notes) if (nt.name == "secret") sec_st.insert(st);
                    for (auto &fl : st->fields)
                        for (auto &nt : fl.notes) if (nt.name == "secret") sec_st.insert(st);
                }
                for (auto en : ast.enums)
                    if (en) for (auto &nt : en->notes) if (nt.name == "secret") sec_en.insert(en);
                function<bool(TypeExpr *, int)> has_sec_ty = [&](TypeExpr *t, int depth) -> bool {
                    if (!t || depth > 16 || (sec_st.empty() && sec_en.empty())) return false;
                    if (t->kind == TY_REF && t->ref) return has_sec_ty(t->ref->sub, depth + 1);
                    if (t->kind == TY_SLICE) return has_sec_ty(t->sub, depth + 1);
                    if (t->kind == TY_ARRAY && t->arr) return has_sec_ty(t->arr->sub, depth + 1);
                    if (t->kind == TY_STRUCT && t->struc) {
                        if (sec_st.count(t->struc->st)) return true;
                        for (auto bt : t->struc->args) if (has_sec_ty(bt, depth + 1)) return true;
                    }
                    if (t->kind == TY_ENUM && t->enu) {
                        if (sec_en.count(t->enu->en)) return true;
                        for (auto bt : t->enu->args) if (has_sec_ty(bt, depth + 1)) return true;
                    }
                    if ((t->kind == TY_UNRESOLVED || t->kind == TY_GENERIC) && t->named) {
                        for (auto ta : t->named->args) if (has_sec_ty(ta, depth + 1)) return true;
                    }
                    return false;
                };
                // Fixpoint-propagate transitive secret structs/enums so nested carriers stay pinned too.
                bool prop = true;
                while (prop) {
                    prop = false;
                    for (auto st : ast.structs) {
                        if (!st || sec_st.count(st)) continue;
                        for (auto &fl : st->fields)
                            if (has_sec_ty(fl.type, 0)) { sec_st.insert(st); prop = true; break; }
                    }
                    for (auto en : ast.enums) {
                        if (!en || sec_en.count(en)) continue;
                        bool hit = false;
                        for (auto &vr : en->variants)
                            for (auto &fl : vr.fields) if (has_sec_ty(fl.type, 0)) { hit = true; break; }
                        if (hit) { sec_en.insert(en); prop = true; }
                    }
                }
                for (auto sf : ast.functions) {
                    if (!sf || sf->isextern || sf->isnested) continue;
                    bool is_std = ast.StdlibFile(sf->line.fileidx);
                    bool pin = !is_std && sf->checkfree;
                    for (auto &nt : sf->notes) {
                        if (nt.name == "constant_time" && (!is_std || !sf->specs.empty())) pin = true;
                        if (!is_std && nt.name == "secret") pin = true;
                    }
                    if (!is_std && !pin) {
                        for (auto &pm : sf->params) if (has_sec_ty(pm.type, 0)) { pin = true; break; }
                        for (auto rt : sf->rets) if (has_sec_ty(rt, 0)) { pin = true; break; }
                    }
                    if (!is_std && !pin && sf->body) {
                        function<void(Node *)> scan_sz = [&](Node *nd) {
                            if (pin || !nd) return;
                            if (auto cl = Is<Call>(nd); cl && cl->builtin == B_SECURE_ZERO) { pin = true; return; }
                            RunChildren(nd, scan_sz);
                        };
                        scan_sz(sf->body);
                    }
                    if (pin) {
                        bool updated = false;
                        for (auto &nt : sf->notes) {
                            if (nt.name == "inline") { nt.args = "never"; updated = true; }
                        }
                        if (!updated) {
                            Note nn;
                            nn.name = "inline";
                            nn.args = "never";
                            nn.line = sf->line;
                            sf->notes.push_back(std::move(nn));
                        }
                    }
                }
            }
        }
        // Step 42-0: Per-`test_*` semantic CAS (`test_fn1`) for `#platform test;` suites!
        // Skips bodies of unchanged hermetic 0-arg `test_*` functions called solely from `main`,
        // while `main` still prints `PASS: <nm>` and runs any modified or impure tests.
        // Stage 38B + Step 43-0 (CP-012): Per-function `test_fn1` CAS for `goose test` JIT runs
        // (supports deterministic `B_PRINT`-only stdout capture/replay via `gs_out_bytes` override).
        if (verb == "test" && jit && !nocgen && progargs.empty() && !debuginfo && opt_limit < 0 &&
            !noscriptcache && cas::Z3CacheEnabled() && purity &&
            !verdict && !audit && auditpolicy.empty() && !contracts_require_proved &&
            !contractstest && !contractsreport && !contractsmutate &&
            !bcetest && !bcelines && !bcehot && z3bounds == 0 && ast.deferred_effect_asserts.empty()) {
            FnSpec *main_sp = nullptr;
            bool has_dylib = false;
            for (auto sp : ast.fnspecs) {
                if (!sp || !sp->sf) continue;
                if (!sp->sf->dylib.empty()) has_dylib = true;
                if (sp->sf->qname == "main") main_sp = sp;
            }
            constexpr uint32_t kNonHermeticStrict = EF_FS | EF_NET | EF_OS_TIME | EF_EXTERN |
                                                    EF_THREAD | EF_BLOCKING | EF_DEBUG;
            constexpr uint32_t kNonHermetic = kNonHermeticStrict | EF_IMPURE;
            bool globals_hermetic = !has_dylib;
            if (globals_hermetic) {
                function<void(Node *)> check_gl = [&](Node *n) {
                    if (!n || !globals_hermetic) return;
                    if (Is<InlineBlock>(n)) { globals_hermetic = false; return; }
                    if (auto c = Is<Call>(n)) {
                        if (c->fvbody || !c->dispatch.empty()) { globals_hermetic = false; return; }
                        if (c->builtin >= 0) {
                            if (!Purity::BuiltinOk(c->builtin)) { globals_hermetic = false; return; }
                        } else if (!c->spec || (purity->EffectsOf(c->spec) & kNonHermetic) != 0) {
                            globals_hermetic = false; return;
                        }
                        for (auto &fs : c->fmtspecs) {
                            if (!fs.second || (purity->EffectsOf(fs.second) & kNonHermetic) != 0) {
                                globals_hermetic = false; return;
                            }
                        }
                    }
                    RunChildren(n, check_gl);
                };
                for (auto g : ast.globals)
                    if (g) for (auto in : g->inits) check_gl(in);
            }
            if (globals_hermetic && main_sp && main_sp->body) {
                // Find any `test_*` spec called from outside `main_sp` (including global initializers).
                set<FnSpec *> called_outside_main;
                function<void(Node *)> scan_ext = [&](Node *n) {
                    if (!n) return;
                    if (auto c = Is<Call>(n)) {
                        if (c->spec) called_outside_main.insert(c->spec);
                        for (auto d : c->dispatch) if (d) called_outside_main.insert(d);
                    }
                    if (auto id = Is<Ident>(n); id && id->fnref) {
                        for (auto dsp : id->fnref->specs) if (dsp) called_outside_main.insert(dsp);
                    }
                    RunChildren(n, scan_ext);
                };
                for (auto sp : ast.fnspecs) {
                    if (!sp || !sp->body || sp == main_sp) continue;
                    scan_ext(sp->body);
                }
                for (auto g : ast.globals)
                    if (g) for (auto in : g->inits) scan_ext(in);
                set<FnSpec *> main_test_calls;
                function<void(Node *)> scan_main = [&](Node *n) {
                    if (!n) return;
                    if (auto c = Is<Call>(n); c && c->builtin < 0 && c->spec && c->spec->sf &&
                        c->spec->body && c->spec->params.empty() && c->spec->rets.empty() &&
                        c->spec->sf->name.rfind("test_", 0) == 0) {
                        main_test_calls.insert(c->spec);
                    }
                    RunChildren(n, scan_main);
                };
                scan_main(main_sp->body);
                if (!main_test_calls.empty()) {
                    ast_hash::AstSemanticHasher thasher(ast);
                    unordered_map<const VarDef *, const VarDecl *> gl_by_def;
                    for (auto g : ast.globals)
                        if (g) for (auto vd : g->defs) if (vd) gl_by_def[vd] = g;
                    string cdef_sig;
                    for (auto &cd : cdefines) { cdef_sig += cd; cdef_sig.push_back('\0'); }
                    auto cu8slice = ast.ConstOf(ast.SliceOf(ast.inttypes[IS_U8], Line {}));
                    auto make_print_lit = [&](Line ln, string txt) -> Call * {
                        auto sl = ast.New<StrLit>(ln, std::move(txt));
                        sl->exprtype = cu8slice;
                        auto id = ast.New<Ident>(ln, ast.Intern("print"));
                        id->exprtype = ast.voidtype;
                        auto cl = ast.New<Call>(ln, id);
                        cl->builtin = B_PRINT;
                        cl->args.push_back(sl);
                        cl->exprtype = ast.voidtype;
                        return cl;
                    };
                    auto nonce = Blake3::HashHex(cat((uint64_t)chrono::steady_clock::now().time_since_epoch().count(),
                                                     ":", (uintptr_t)&ast)).substr(0, 16);
                    test_fn1_cap.bprefix = cat("\x1dGS_TFN_", nonce, "_B");
                    test_fn1_cap.eprefix = cat("\x1dGS_TFN_", nonce, "_E");
                    for (auto tsp : main_test_calls) {
                        if (called_outside_main.count(tsp) || tsp->sf->isnested) continue;
                        if (tsp->sf->checkfree || !tsp->sf->requires_.empty() || !tsp->sf->ensures_.empty()) continue;
                        uint32_t teff = purity->EffectsOf(tsp);
                        if ((teff & kNonHermeticStrict) != 0) continue;
                        bool need_print_audit = (teff & EF_IMPURE) != 0;
                        bool det_print_ok = true;
                        // Hash concrete FnSpec + ALL transitively referenced globals (incl. global inits & callees),
                        // and when EF_IMPURE is set verify the ONLY side effect is deterministic `B_PRINT`.
                        Blake3 gh;
                        gh.Update(thasher.HashFnSpec(tsp));
                        gh.UpdateByte('\n');
                        set<const VarDecl *> seen_g;
                        set<const FnSpec *> seen_sp;
                        vector<string> ghashes;
                        function<void(Node *, bool)> scan_g = [&](Node *n, bool in_gl_init) {
                            if (!n || !det_print_ok) return;
                            if (need_print_audit && Is<InlineBlock>(n)) { det_print_ok = false; return; }
                            if (auto id = Is<Ident>(n); id && id->vdef && id->vdef->isglobal) {
                                if (need_print_audit && id->vdef->isvar) { det_print_ok = false; return; }
                                if (auto git = gl_by_def.find(id->vdef); git != gl_by_def.end() && seen_g.insert(git->second).second) {
                                    ghashes.push_back(thasher.HashGlobal(git->second));
                                    for (auto in : git->second->inits) scan_g(in, true);
                                }
                            } else if (auto c = Is<Call>(n)) {
                                if (need_print_audit) {
                                    if (c->builtin >= 0) {
                                        if (!Purity::BuiltinOk(c->builtin) && c->builtin != B_PRINT) {
                                            det_print_ok = false; return;
                                        }
                                    } else if (!c->spec && c->dispatch.empty() && !c->fvbody) {
                                        det_print_ok = false; return;
                                    }
                                }
                                auto visit_cal = [&](FnSpec *csp, bool hash_spec) {
                                    if (!csp) return;
                                    if (need_print_audit) {
                                        bool pure_ext = !csp->body && csp->sf && csp->sf->isextern &&
                                                        (csp->sf->ispure || Purity::IsSimSafePureIntrinsic(csp->sf->cname));
                                        if ((!csp->body && !pure_ext) || (purity->EffectsOf(csp) & kNonHermeticStrict) != 0) {
                                            det_print_ok = false; return;
                                        }
                                    }
                                    if (!csp->body || !seen_sp.insert(csp).second) return;
                                    if (hash_spec) ghashes.push_back(thasher.HashFnSpec(csp));
                                    scan_g(csp->body, in_gl_init);
                                };
                                if (c->builtin < 0) {
                                    visit_cal(c->spec, in_gl_init);
                                    for (auto d : c->dispatch) visit_cal(d, in_gl_init);
                                }
                                for (auto &fsp : c->fmtspecs) visit_cal(fsp.second, true);
                                if (c->fvbody) scan_g(c->fvbody, in_gl_init);
                                if (c->defaultinit) scan_g(c->defaultinit, in_gl_init);
                            }
                            RunChildren(n, [&](Node *ch) { scan_g(ch, in_gl_init); });
                        };
                        seen_sp.insert(tsp);
                        scan_g(tsp->body, false);
                        if (!det_print_ok) continue;
                        std::sort(ghashes.begin(), ghashes.end());
                        for (auto &s : ghashes) { gh.Update(s); gh.UpdateByte('\n'); }
                        auto tkey = cas::KeyHex2("test_fn1", gh.Hex(),
                            cat(CompilerSemHash(), "|", RuntimeVersion(), "|",
                                debug ? "D" : "R", "|", optlevel, "|", ast.target.os, "|", ast.target.arch, "|",
                                extern_check_ensures ? 1 : 0, "|", cdef_sig));
                        string cached_ok;
                        if (cas::Get(tkey, cached_ok, "ok") && cached_ok.rfind("ok\n", 0) == 0) {
                            string replay = cached_ok.substr(3);
                            tsp->body->stmts.clear();
                            tsp->body->tail = nullptr;
                            if (!replay.empty()) {
                                if (replay.back() == '\n') replay.pop_back();
                                tsp->body->stmts.push_back(make_print_lit(tsp->sf->line, std::move(replay)));
                            }
                            test_fn_cached++;
                        } else {
                            int slot = (int)test_fn1_cap.keys.size();
                            test_fn1_cap.keys.push_back(std::move(tkey));
                            test_fn1_cap.bufs.emplace_back();
                            test_fn1_cap.ran.push_back(false);
                            auto bcall = make_print_lit(tsp->sf->line, cat(test_fn1_cap.bprefix, slot));
                            auto eblk = ast.New<Block>(tsp->sf->line);
                            eblk->stmts.push_back(make_print_lit(tsp->sf->line, cat(test_fn1_cap.eprefix, slot)));
                            eblk->exprtype = ast.voidtype;
                            auto edef = ast.New<Defer>(tsp->sf->line, eblk);
                            edef->exprtype = ast.voidtype;
                            tsp->body->stmts.insert(tsp->body->stmts.begin(), { bcall, edef });
                        }
                    }
                }
            }
        }
        string dumpspecs;
        auto t_opt = chrono::steady_clock::now();
        int opt_used = 0;
        auto opt = RunOptimizer(ast, optlevel, specs ? &dumpspecs : nullptr,
                                (fastbuild || fast_check_mode) && optlevel == 0 && nobce && opt_limit < 0,
                                opt_limit, &opt_used);
        st.opt_ms = ms_since(t_opt);
        // `53B-COMP-PERF`: Filter `ast.gpu_reqs` to live-caller specs/globals post-opt (0 Principle #9
        // header edits!) so dead `gpu_wgsl(...)` helpers never force BCE/Z3/VerifyGpuAbortFree.
        if (!library && !ast.gpu_reqs.empty()) {
            unordered_set<const string *> live_blobs;
            function<void(Node *)> collect_blobs = [&](Node *n) {
                if (!n) return;
                if (auto cl = Is<Call>(n); cl && cl->shaderblob) live_blobs.insert(cl->shaderblob);
                n->Children(collect_blobs);
            };
            ast.ForEachRootTree(collect_blobs);
            for (auto sp : ast.fnspecs)
                if (sp && sp->live && sp->body) collect_blobs(sp->body);
            ast.gpu_reqs.erase(
                std::remove_if(ast.gpu_reqs.begin(), ast.gpu_reqs.end(), [&](const Ast::GpuEmitReq &rq) {
                    auto it = ast.shaders.find(rq.key);
                    return it == ast.shaders.end() || !live_blobs.count(&it->second);
                }),
                ast.gpu_reqs.end());
        }
        // Recompute `has_live_gpu` after dead `gpu_reqs` filtering so `fast_check_mode` /
        // `fast_build_skip_bce` only escalate BCE/Z3 for genuinely live GPU kernels.
        has_live_gpu = !ast.gpu_reqs.empty();
        if (!has_live_gpu) {
            for (auto sp : ast.fnspecs)
                if (sp && sp->live && sp->body && sp->sf && Ast::IsGpuKernel(sp->sf)) { has_live_gpu = true; break; }
        }
        bool has_live_user_cf = false;
        bool has_live_cf_req = false;
        for (auto sp : ast.fnspecs) {
            if (sp && sp->live && sp->body && sp->sf && sp->sf->checkfree) {
                bool is_u = (sp->sf->line.fileidx == 0 || !ast.StdlibFile(sp->sf->line.fileidx));
                if (is_u) has_live_user_cf = true;
                if (!sp->sf->requires_.empty() || sp->sf->clause) {
                    has_live_user_cf = true;
                    has_live_cf_req = true;
                }
            }
        }
        if ((was_fast_check || fast_build_skip_bce) && !bcetest && !bcelines && !bcehot && !verdict &&
            auditpolicy.empty() && z3bounds == 0 && !contractsreport && !contractstest && !contractsmutate &&
            !reports && !reverseindep && !has_live_user_cf && !has_user_abortfree && !has_user_promise &&
            !has_user_clause && !has_user_z3_contracts && !has_user_sealed_inv &&
            !has_live_gpu && !has_deferred_effects && !has_user_secret_contract) {
            nobce = true;
        }
        if ((was_fast_check || fast_build_skip_z3) && !verdict && !contracts_require_proved &&
            auditpolicy.empty() && z3bounds == 0 && !contractsreport && !contractstest && !contractsmutate &&
            !has_user_alg_notes && !has_live_gpu && !has_live_cf_req &&
            !has_deferred_effects && !has_user_secret_contract &&
            !has_user_z3_contracts && !has_user_sealed_inv && !has_user_abortfree &&
            !has_user_promise && !has_user_clause) {
            noz3 = true;
        }
        if (specs) fputs(dumpspecs.c_str(), claimsjson || jsondiag ? stderr : stdout);
        if (stats) fprintf(msgs, "typechecked ok: %d specialization(s), %d struct/%d enum instance(s); "
                "optimized -O%d: %d inlined, %d base case(s), %d folded, %d propagated, "
                "%d tail loop(s), %d reassociated\n",
                (int)ast.fnspecs.size(), (int)ast.structinsts.size(),
                (int)ast.enuminsts.size(), optlevel, opt.inlined, opt.basecases,
                opt.folded, opt.propagated, opt.tailloops, opt.reassociated);
        BceSummary bce;
        BceSessionPtr bce_sess;
        // Step 42-0: plain `goose check` BCE fast-skip when no downstream pass consumes BCE!
        bool need_bce = !nocgen || bcetest || bcelines || bcehot || verdict || stats ||
                        reports || reverseindep || has_user_abortfree || has_user_promise || has_user_clause ||
                        z3bounds > 0 || stacks || contractsreport || contractstest ||
                        contractsmutate || contracts_require_proved || has_user_secret_contract ||
                        (prover != nullptr && !noz3 && !contracts_off) ||
                        has_deferred_effects || !auditpolicy.empty() ||
                        (verb == "query" && query_kind == "effects") ||
                        !ast.gpu_reqs.empty();
        if (!need_bce) {
            for (auto sp : ast.fnspecs) {
                if (sp && sp->body && sp->sf &&
                    ((sp->sf->checkfree && (sp->sf->line.fileidx == 0 || !ast.StdlibFile(sp->sf->line.fileidx))) ||
                     (sp->live && Ast::IsGpuKernel(sp->sf)))) {
                    need_bce = true;
                    break;
                }
            }
        }
        // S1: Strip contracts BEFORE BCE on `--contracts=off` so BCE never consumes elided `requires` as live abort guards!
        if (contracts_off) {
            if (verdict) {
                fprintf(stderr, "error: --contracts=off cannot be combined with --verdict\n");
                return 1;
            }
            function<void(Node *)> drop_contracts = [&](Node *n) {
                if (!n) return;
                if (auto ife = Is<IfExpr>(n); ife && ife->contract && ife->cond) {
                    auto b = ast.New<BoolLit>(ife->cond->line, true);
                    b->exprtype = ife->cond->exprtype;
                    ife->cond = b;
                } else if (auto cl = Is<Call>(n); cl && cl->req && cl->builtin == B_ASSERT && !cl->args.empty()) {
                    auto b = ast.New<BoolLit>(cl->line, true);
                    b->exprtype = cl->args[0]->exprtype;
                    cl->args[0] = b;
                    cl->nobc = true;
                }
                n->Children(drop_contracts);
            };
            for (auto sp : ast.fnspecs)
                if (sp->live && sp->body) drop_contracts(sp->body);
            ast.ForEachRootTree(drop_contracts);
        }
        bool defer_cf = (!noz3 || has_user_checkfree || has_user_abortfree) && !contracts_off;
        bool bce_ran = (!nobce && need_bce);
        bool keep_bce_sess = reports || has_user_abortfree;
        if (bce_ran) {
            auto t_bce = chrono::steady_clock::now();
            bool want_bce_claims = verdict && (verdict_mode == "claims" || verdict_mode == "full");
            unordered_set<FnSpec *> bce_scope;
            bool use_bce_scope = (was_fast_check || fast_build_skip_bce) && !explicit_z3 && !verdict &&
                                 !bcetest && !bcelines && !bcehot && !contracts_require_proved &&
                                 !reports && !reverseindep && !has_user_abortfree &&
                                 !has_deferred_effects && auditpolicy.empty() && z3bounds == 0 &&
                                 !(verb == "query" && query_kind == "effects");
            if (use_bce_scope) {
                deque<pair<FnSpec *, bool>> q;
                unordered_set<FnSpec *> expanded_std;
                auto add_scope = [&](FnSpec *sp, bool need_std = false) {
                    if (!sp) return;
                    bool is_new = bce_scope.insert(sp).second;
                    bool promoted = need_std && expanded_std.insert(sp).second;
                    if (sp->body && (is_new || promoted)) q.push_back({ sp, need_std });
                };
                auto has_fn_contract = [](const SFunction *sf, const FnSpec *sp) -> bool {
                    return sf && (!sf->requires_.empty() || !sf->ensures_.empty() || sf->clause ||
                                  sf->promise || (sp && !sp->promises.empty()));
                };
                auto is_sealed_inv_ty = [](TypeExpr *t) -> bool {
                    if (!t) return false;
                    if (t->kind == TY_REF && t->ref) t = t->ref->sub;
                    return t && t->kind == TY_STRUCT && t->struc && t->struc->inst &&
                           t->struc->inst->st && t->struc->inst->st->issealed &&
                           !t->struc->inst->invariants.empty();
                };
                auto sp_uses_sealed_inv = [&](FnSpec *sp) -> bool {
                    if (!sp || !sp->sf) return false;
                    for (auto *p : sp->params) if (p && is_sealed_inv_ty(p->type)) return true;
                    for (auto *rt : sp->rets) if (is_sealed_inv_ty(rt)) return true;
                    bool hit = false;
                    function<void(Node *)> walk_si = [&](Node *n) {
                        if (!n || hit) return;
                        if (is_sealed_inv_ty(n->exprtype)) { hit = true; return; }
                        if (auto *vd = Is<VarDecl>(n)) {
                            for (auto *d : vd->defs) if (d && is_sealed_inv_ty(d->type)) { hit = true; return; }
                        } else if (auto *sl = Is<StructLit>(n)) {
                            if (sl->sinst && sl->sinst->st && sl->sinst->st->issealed && !sl->sinst->invariants.empty()) {
                                hit = true; return;
                            }
                        } else if (auto *cl = Is<Call>(n); cl && cl->builtin == B_TUPLE_CTOR && cl->defaultinit) {
                            if (auto *dsl = Is<StructLit>(cl->defaultinit); dsl && dsl->sinst &&
                                dsl->sinst->st && dsl->sinst->st->issealed && !dsl->sinst->invariants.empty()) {
                                hit = true; return;
                            }
                        }
                        RunChildren(n, walk_si);
                    };
                    if (sp->body) walk_si(sp->body);
                    return hit;
                };
                bool has_any_sealed_inv = false;
                for (auto *si : ast.structinsts) {
                    if (si && si->st && si->st->issealed && !si->invariants.empty()) { has_any_sealed_inv = true; break; }
                }
                bool has_mut_global = false;
                for (auto g : ast.globals) {
                    if (!g) continue;
                    for (auto d : g->defs) if (d && d->isvar) { has_mut_global = true; break; }
                    if (has_mut_global) break;
                }
                unordered_set<FnSpec *> req_targets;
                for (auto sp : ast.fnspecs) {
                    if (!sp || !sp->sf) continue;
                    bool is_user_fn = (sp->sf->line.fileidx == 0 || !ast.StdlibFile(sp->sf->line.fileidx));
                    if ((sp->sf->isextern || sp->sf->checkfree || sp->sf->abortfree || is_user_fn ||
                         (purity && purity->secret_trap_specs.count(sp))) &&
                        (!sp->sf->requires_.empty() || sp->sf->clause)) {
                        req_targets.insert(sp);
                        add_scope(sp, true);
                    }
                }
                for (auto sp : ast.fnspecs) {
                    if (!sp || !sp->live || !sp->body || !sp->sf) continue;
                    bool is_user_fn = (sp->sf->line.fileidx == 0 || !ast.StdlibFile(sp->sf->line.fileidx));
                    bool is_cf_esc = sp->sf->checkfree && (is_user_fn || !sp->sf->requires_.empty() || sp->sf->clause);
                    if (sp->sf->checkfree || Ast::IsGpuKernel(sp->sf)) {
                        add_scope(sp, true);
                        if (purity && is_cf_esc) {
                            if (auto cit = purity->callers.find(sp); cit != purity->callers.end())
                                for (auto &[caller, _] : cit->second) add_scope(caller, true);
                        }
                    }
                    // `54A-0B-DEVLOOP-FAST`: Sound contract & sealed-invariant seeding (strict superset of Z3Prover!).
                    if (is_user_fn) {
                        if (has_fn_contract(sp->sf, sp)) {
                            add_scope(sp, true);
                        } else if (!bce_scope.count(sp)) {
                            bool has_c = false;
                            function<void(Node *)> scan_c = [&](Node *n) {
                                if (!n || has_c) return;
                                if (auto *ie = Is<IfExpr>(n); ie && ie->contract != 0) { has_c = true; return; }
                                if (auto *ib = Is<InlineBlock>(n); ib && ib->spec && has_fn_contract(ib->spec->sf, ib->spec)) {
                                    has_c = true; return;
                                }
                                if (auto *cl = Is<Call>(n)) {
                                    if (cl->req) { has_c = true; return; }
                                    auto wakes = [](FnSpec *cal) -> bool {
                                        if (!cal || !cal->sf) return false;
                                        return !cal->sf->requires_.empty() || cal->sf->clause ||
                                               (!cal->sf->isextern && (!cal->sf->ensures_.empty() || cal->sf->promise || !cal->promises.empty()));
                                    };
                                    if (wakes(cl->spec)) { has_c = true; return; }
                                    for (auto *dsp : cl->dispatch) {
                                        if (wakes(dsp)) { has_c = true; return; }
                                    }
                                }
                                RunChildren(n, scan_c);
                            };
                            scan_c(sp->body);
                            if (has_c) add_scope(sp, false);
                        }
                    }
                    if (has_any_sealed_inv && !expanded_std.count(sp) && sp_uses_sealed_inv(sp)) {
                        add_scope(sp, true);
                    }
                    if (!req_targets.empty() && !bce_scope.count(sp)) {
                        bool calls_req = false;
                        function<void(Node *)> scan_rq = [&](Node *n) {
                            if (!n || calls_req) return;
                            if (auto *cl = Is<Call>(n)) {
                                if (cl->spec && req_targets.count(cl->spec)) { calls_req = true; return; }
                                for (auto *dsp : cl->dispatch) if (req_targets.count(dsp)) { calls_req = true; return; }
                            } else if (auto *ib = Is<InlineBlock>(n); ib && ib->spec && req_targets.count(ib->spec)) {
                                calls_req = true; return;
                            }
                            RunChildren(n, scan_rq);
                        };
                        scan_rq(sp->body);
                        if (calls_req) add_scope(sp, false);
                    }
                    if (has_mut_global && !bce_scope.count(sp)) {
                        bool touches_mut_g = false;
                        function<void(Node *)> scan_mg = [&](Node *n) {
                            if (!n || touches_mut_g) return;
                            if (auto id = Is<Ident>(n); id && id->vdef && id->vdef->isglobal && id->vdef->isvar) {
                                touches_mut_g = true; return;
                            }
                            RunChildren(n, scan_mg);
                        };
                        scan_mg(sp->body);
                        if (touches_mut_g) add_scope(sp, false);
                    }
                }
                if (purity) {
                    for (auto *rt : req_targets) {
                        if (auto cit = purity->callers.find(rt); cit != purity->callers.end())
                            for (auto &[caller, _] : cit->second) add_scope(caller, false);
                    }
                    for (auto sp : purity->secret_trap_specs) add_scope(sp, true);
                }
                for (auto &rq : ast.gpu_reqs) add_scope(rq.spec, true);
                while (!q.empty()) {
                    auto [cur, cur_need_std] = q.front();
                    q.pop_front();
                    bool prop_std = cur_need_std || (cur->sf &&
                        (cur->sf->checkfree || Ast::IsGpuKernel(cur->sf) ||
                         has_fn_contract(cur->sf, cur) ||
                         (purity && purity->secret_trap_specs.count(cur))));
                    auto add_callee = [&](FnSpec *cal) {
                        if (!cal || !cal->sf) return;
                        if (!prop_std && ast.StdlibFile(cal->sf->line.fileidx) &&
                            !cal->sf->isextern && !cal->sf->checkfree && !has_fn_contract(cal->sf, cal)) {
                            return;
                        }
                        add_scope(cal, prop_std);
                    };
                    function<void(Node *)> walk_callees = [&](Node *n) {
                        if (!n) return;
                        if (auto cl = Is<Call>(n)) {
                            if (cl->spec) add_callee(cl->spec);
                            for (auto dsp : cl->dispatch) add_callee(dsp);
                            for (auto &fsp : cl->fmtspecs) add_callee(fsp.second);
                        } else if (auto ib = Is<InlineBlock>(n); ib && ib->spec) {
                            add_callee(ib->spec);
                        }
                        RunChildren(n, walk_callees);
                    };
                    walk_callees(cur->body);
                }
                if (bce_scope.empty()) use_bce_scope = false;
            }
            bce = RunBcePass(ast, bcetest, want_bce_claims, defer_cf, opt_limit, &opt_used,
                             strict_no_extern_bce, use_bce_scope ? &bce_scope : nullptr,
                             reports && !nobce, &written, keep_bce_sess ? &bce_sess : nullptr);
            st.bce_ms += ms_since(t_bce);
            if (stats) fprintf(msgs, "bce: elided %d/%d index and %d/%d slice checks, %d/%d other checks\n",
                    bce.idxelided, bce.idxtotal, bce.slelided, bce.sltotal, bce.abelided, bce.abtotal);
            if ((was_fast_check || fast_build_skip_z3) && !bce.checkfreefails.empty()) noz3 = false;
        } else if (reports) {
            bce = RunBcePass(ast, false, false, true, -1, nullptr, strict_no_extern_bce, nullptr,
                             false, &written, &bce_sess, true);
        }
        if (fast_check_mode && stats)
            fprintf(msgs, "fast-check: -O0%s%s (pass --verdict or -O2 for full static proof)\n",
                    bce_ran ? " +bce[escalated]" : " --no-bce",
                    noz3 ? " --no-z3" : " +z3[escalated]");
        if (opt_limit >= 0 && stats)
            fprintf(msgs, "opt-limit: applied %d/%d\n", opt_used, opt_limit);
        if (!bce_ran && explicit_nobce) {
            set<string_view> warned;
            auto warn = [&](string_view claim) {
                if (!claim.empty() && warned.insert(claim).second)
                    ast.Warn(DiagLoc {}, cat(claim, " is not verified under --no-bce"));
            };
            for (auto sf : ast.functions) {
                if (ast.StdlibFile(sf->line.fileidx)) continue;
                warn(sf->WrittenClaim());
                if (sf->promise) warn("ensures");
            }
        }
        // Contracts, Z3 tier: after the optimizer and BCE (z3prove.h).
        ast.extern_check_ensures = extern_check_ensures;
        string build_cert_json;
        if (!noz3 || contracts_off || verdict) {
            auto t_z3 = chrono::steady_clock::now();
            Z3RunConfig zcfg { z3bounds, contractsreport, contractstest, contractsmutate, stats,
                               contracts_require_proved, contracts_off, verdict, verdict_format, msgs,
                               verdict_mode, audit_json, z3_rlimit, z3_stats, z3_stats_top, z3_quake, spec_lock_expected,
                               dump_smt_dir };
            if (build_with_cert) zcfg.cert_json_out = &build_cert_json;
            zcfg.fp_contract = fp_contract;
            zcfg.hw_leaves_receipt_blake3 = hw_leaves_receipt;
            zcfg.fast_escalated_only = (was_fast_check || fast_build_skip_z3) && !verdict &&
                                       !contracts_require_proved && !has_deferred_effects;
            zcfg.check_refute_user = was_fast_check && !verdict && !contractstest && !contracts_off &&
                                     (has_user_z3_contracts || has_user_sealed_inv || has_user_promise || has_user_clause);
            if (deliver_full) {
                zcfg.unslop_proven = urep.proven;
                for (auto &uf : urep.findings) {
                    if (uf.tier != "proven_lossless") continue;
                    zcfg.extra_items.push_back({ "goose/unslop/proven", "error", uf.fileidx, uf.line, uf.col,
                                                 cat("[", uf.rule, "] ", uf.msg, "; ", uf.suggestion) });
                }
                auto thits = ScanTodoAborts(ast);
                zcfg.todo_dbg_count = (int)thits.size();
                for (auto &th : thits) {
                    zcfg.extra_items.push_back({
                        th.kind == "dbg" ? "goose/debug/reachable" : "goose/todo/reachable",
                        "error", th.fileidx, th.line, th.col,
                        cat(th.detail, " in '", th.fn, "' (forbidden in --verdict=full)") });
                }
            }
            if (Z3VerifyContracts(ast, prover, *purity, bce_ran ? &bce : nullptr, zcfg)) return 1;
            st.z3_ms = ms_since(t_z3);
        } else if (!ast.spec_badges.empty()) {
            ast.SaveSpecBadges();
        }
        // S3: Post-Z3 `#secret` trap check for unproved runtime `assert` & `IfExpr` contracts.
        if (purity && purity->has_any_secret) {
            purity->CheckPostZ3SecretTraps();
            if (!ast.errors.empty()) return 1;
        }
        // Step 42-0 (G3): report any BCE checkfree failures that Z3 did not discharge!
        if (!bce.checkfreefails.empty() && !bce.claims_no_abort) ThrowUnresolvedCheckfree(ast, bce);
        // Stage 36B: refresh post-BCE/Z3 surviving traps into `EF_ABORT`, check trap-sensitive
        // `effects<F>()` & enforce `--audit-policy` (incl. `deny-effect Abort`).
        if (has_deferred_effects || !auditpolicy.empty() ||
            (verb == "query" && query_kind == "effects")) {
            purity->RefreshTrapEffects();
            purity->EvalDeferredEffectAsserts(true);
            if (!ast.errors.empty()) return 1;
            if (!auditpolicy.empty()) {
                RunAuditPolicy(ast, auditpolicy, purity.get(), &pre_opt_audit);
                if (!ast.errors.empty()) return 1;
            }
            if (verb == "query" && query_kind == "effects") {
                return RunQueryEffects(ast, *purity, query_fn, query_require, verdict_format, stdout, query_assumptions);
            }
        }
        // Phase 28B/28C: verify GPU kernels abortfree + emit PTX/GLSL/SPIR-V/reduce blobs.
        bool has_gpu = !ast.gpu_reqs.empty();
        if (!has_gpu) {
            for (auto sp : ast.fnspecs)
                if (sp->live && sp->body && Ast::IsGpuKernel(sp->sf)) { has_gpu = true; break; }
        }
        if (has_gpu) {
            EmitGpuKernels(ast, [](const string &src, const string &path) {
                return CompileShader(src, path, GS_GFX_STAGE_COMPUTE);
            });
            if (!ast.errors.empty()) return 1;
        }
        // Per-line outcomes, for comparing two builds of the pass.
        if (bcelines)
            for (auto &[where, counts] : bce.lineout)
                fprintf(msgs, "bce-line: %s:%d: %d elided, %d kept\n",
                        ast.sources[where.first].first.c_str(), where.second,
                        counts.first, counts.second);
        if (bcehot) {
            struct HotAgg { int file, line, maxdepth, count; const char *kind; };
            map<tuple<int, int, string_view>, HotAgg> agg;
            for (auto &hc : bce.hotchecks) {
                auto key = make_tuple(hc.file, hc.line, string_view(hc.kind));
                auto &a = agg[key];
                if (a.count == 0) a = { hc.file, hc.line, hc.depth, 1, hc.kind };
                else { a.count++; a.maxdepth = max(a.maxdepth, hc.depth); }
            }
            vector<HotAgg> ranked;
            for (auto &[_, a] : agg) ranked.push_back(a);
            sort(ranked.begin(), ranked.end(), [](const HotAgg &x, const HotAgg &y) {
                if (x.maxdepth != y.maxdepth) return x.maxdepth > y.maxdepth;
                if (x.count != y.count) return x.count > y.count;
                return tie(x.file, x.line) < tie(y.file, y.line);
            });
            for (auto &a : ranked) {
                auto fn = a.file >= 0 && a.file < (int)ast.sources.size() ? ast.sources[a.file].first.c_str() : "?";
                fprintf(msgs, "bce-hot: depth=%d count=%d %s %s:%d\n",
                        a.maxdepth, a.count, a.kind, fn, a.line);
            }
        }
        if (bcelines)
            for (auto &l : bce.loops)
                fprintf(msgs, "loop-line: %s:%d: %s\n",
                        ast.sources[l.f->line.fileidx].first.c_str(), l.f->line.line,
                        l.why.empty() ? "independent" : l.why.c_str());
        if (reverseindep)
            for (auto &l : bce.loops) l.f->backwards = l.f->indep;
        if (bcetest) {
            if (bce.annotation_fails) {
                fprintf(stderr, "bce-test: %d annotation failure(s)\n", bce.annotation_fails);
                return 1;
            }
            fprintf(msgs, "bce-test: all annotations verified\n");
        }
        if (unslop) {
            int urc = EmitUnslopReport(urep, ucfg, stdout);
            if (urc) return urc;
        } else if (auto_check_unslop && urep.proven > 0) {
            UnslopConfig adv_cfg = ucfg;
            adv_cfg.format = "text";
            adv_cfg.fail_on_proven = false;
            EmitUnslopReport(urep, adv_cfg, stderr);
        }
        // The C backend decides which fixed values live on data stacks.
        // A check of an outlined loop needs its frame analysis but no C.
        auto checkonly = nocgen && !stacks && !simdreport && !reports && !bce.claims_no_abort;
        if (checkonly && !ast.hasoutlinedloops) { print_stages(); return 0; }
        if (releasebuild && !checkedbuild && (!allow_todo || !allow_debug_trace)) {
            bool blocked = false;
            set<tuple<int, int, int>> reported_dbg;
            auto thits = ScanTodoAborts(ast);
            for (auto &th : thits) {
                if (th.kind == "todo") {
                    if (allow_todo) continue;
                    fprintf(stderr, "%s:%d:%d: error: %s in '%s' is forbidden in --release (pass --allow-todo to override)\n",
                            th.file.c_str(), th.line, th.col, th.detail.c_str(), th.fn.c_str());
                    blocked = true;
                } else {
                    if (allow_todo || allow_debug_trace) continue;
                    reported_dbg.insert({ th.fileidx, th.line, th.col });
                    fprintf(stderr, "%s:%d:%d: error: %s in '%s' is forbidden in --release (pass --allow-debug-trace or --allow-todo to override)\n",
                            th.file.c_str(), th.line, th.col, th.detail.c_str(), th.fn.c_str());
                    blocked = true;
                }
            }
            // Also catch post-optimizer inlined `@debug_trace` (`EF_DEBUG`) calls (`54A-VX-P0-SOUNDNESS-CT`).
            // Checks the direct `@debug_trace` note (not stale pre-opt transitive `EffectsOf`) so dead
            // `if false { dbg(x); }` eliminated by `RunOptimizer` never false-positives, while inlined
            // `InlineBlock` / stdlib-HOF closure `dbg()` calls are always caught.
            if (!allow_todo && !allow_debug_trace) {
                auto is_dbg_spec = [](const FnSpec *sp) -> bool {
                    if (!sp || !sp->sf) return false;
                    for (auto &nt : sp->sf->notes)
                        if (nt.name == "debug_trace") return true;
                    return false;
                };
                auto report_ef_debug = [&](Line ln, int default_fi, const string &owner) {
                    int fi = ln.fileidx >= 0 ? ln.fileidx : default_fi;
                    int lno = max(1, ln.line), col = max(1, ln.col);
                    if (!reported_dbg.insert({ fi, lno, col }).second) return;
                    const char *fnm = (fi >= 0 && fi < (int)ast.sources.size()) ? ast.sources[fi].first.c_str() : "?";
                    fprintf(stderr, "%s:%d:%d: error: reachable EF_DEBUG debug trace in '%s' is forbidden in --release (pass --allow-debug-trace or --allow-todo to override)\n",
                            fnm, lno, col, owner.c_str());
                    blocked = true;
                };
                auto scan_ef_debug = [&](Node *root, int default_fi, const string &owner) {
                    function<void(Node *)> walk = [&](Node *n) {
                        if (!n) return;
                        if (auto *ie = Is<IfExpr>(n)) {
                            if (ie->lowered) { walk(ie->lowered); return; }
                            if (auto *bl = Is<BoolLit>(ie->cond)) {
                                if (bl->val) walk(ie->thenb);
                                else if (ie->elseb) walk(ie->elseb);
                                return;
                            }
                        }
                        if (auto *ib = Is<InlineBlock>(n)) {
                            if (is_dbg_spec(ib->spec)) {
                                report_ef_debug(ib->line, default_fi, owner);
                                return;
                            }
                        } else if (auto *c = Is<Call>(n)) {
                            bool hit = false;
                            if (c->builtin < 0) {
                                if (is_dbg_spec(c->spec)) hit = true;
                                else for (auto *d : c->dispatch) if (is_dbg_spec(d)) { hit = true; break; }
                            }
                            if (hit) report_ef_debug(c->line, default_fi, owner);
                        }
                        RunChildren(n, walk);
                    };
                    walk(root);
                };
                for (auto *sp : ast.fnspecs) {
                    if (!sp || !sp->live || !sp->body || !sp->sf) continue;
                    scan_ef_debug(sp->body, sp->sf->line.fileidx, string(sp->sf->qname));
                }
                for (auto *g : ast.globals) {
                    if (!g) continue;
                    for (auto *in : g->inits) scan_ef_debug(in, g->line.fileidx, "<global>");
                }
            }
            if (blocked) return 1;
        }
        // `54A-ASM-CT-MEM-EXTERN`: `--extern-check-ensures` wraps every reached `extern fn`
        // that declares `ensures` clauses in a runtime postcondition check right before CodeGen
        // (post-Z3/post-BCE so checks can never be elided; 0% overhead when off).
        if (ast.extern_check_ensures) {
            auto *str_ty = ast.SliceOf(ast.ConstOf(ast.inttypes[IS_U8]), Line {});
            // Only wrap extern specs actually referenced by live code (never emit unlinked platform-guarded externs!).
            set<FnSpec *> called_ext;
            function<void(Node *)> find_ext = [&](Node *n) {
                if (!n) return;
                if (auto *c = Is<Call>(n)) {
                    if (c->spec && c->spec->sf && c->spec->sf->isextern && !c->spec->ext_ensures.empty())
                        called_ext.insert(c->spec);
                    for (auto d : c->dispatch)
                        if (d && d->sf && d->sf->isextern && !d->ext_ensures.empty()) called_ext.insert(d);
                }
                RunChildren(n, find_ext);
            };
            size_t orig_specs = ast.fnspecs.size();
            for (size_t si = 0; si < orig_specs; si++)
                if (ast.fnspecs[si] && ast.fnspecs[si]->live && ast.fnspecs[si]->body) find_ext(ast.fnspecs[si]->body);
            ast.ForEachRootTree(find_ext);
            map<FnSpec *, FnSpec *> wrap_map;
            for (size_t si = 0; si < orig_specs; si++) {
                auto *ext_sp = ast.fnspecs[si];
                if (!ext_sp || !called_ext.count(ext_sp)) continue;
                auto ln = ext_sp->sf->line;
                auto *wsf = new SFunction();
                ast.functions.push_back(wsf);
                wsf->name = ast.Intern(cat("__ext_chk_", ext_sp->sf->name, "_", si));
                wsf->qname = ast.Intern(cat("__ext_chk_", ext_sp->sf->qname, "_", si));
                wsf->line = ln;
                wsf->ns = ext_sp->sf->ns;
                wsf->params = ext_sp->sf->params;
                wsf->rets = ext_sp->rets;
                wsf->has_rets = !ext_sp->rets.empty();
                auto *wsp = ast.NewFnSpec();
                wsf->specs.push_back(wsp);
                wsp->sf = wsf;
                wsp->argtypes = ext_sp->argtypes;
                wsp->roots = ext_sp->roots;
                if (wsp->roots.size() < ext_sp->params.size()) wsp->roots.resize(ext_sp->params.size());
                wsp->views = ext_sp->views;
                if (wsp->views.size() < ext_sp->params.size()) wsp->views.resize(ext_sp->params.size());
                wsp->rets = ext_sp->rets;
                wsp->results.resize(ext_sp->rets.size(), nullptr);
                wsp->retsknown = true;
                wsp->live = true;
                wsp->params = ext_sp->params;
                for (auto *pv : wsp->params) if (pv) {
                    pv->isparam = true;
                    pv->assigned = pv->maybeassigned = true;
                    pv->ownerspec = wsp;
                }
                auto *body = ast.New<Block>(ln);
                body->exprtype = ast.voidtype;
                wsp->body = body;
                auto *ic = ast.New<Call>(ln, ast.New<Ident>(ln, ext_sp->sf->name));
                ic->spec = ext_sp;
                ic->rettypes = ext_sp->rets;
                ic->exprtype = ext_sp->rets.empty() ? ast.voidtype : ext_sp->rets[0];
                for (auto *pv : wsp->params) {
                    auto *pid = ast.New<Ident>(ln, pv->name);
                    pid->vdef = pv;
                    pid->exprtype = pv->type;
                    ic->args.push_back(pid);
                }
                VarDef *rvd = ext_sp->ext_result;
                if (!ext_sp->rets.empty()) {
                    if (!rvd) {
                        rvd = ast.NewVarDef();
                        rvd->name = "result";
                        rvd->type = ext_sp->rets[0];
                        rvd->line = ln;
                        rvd->assigned = rvd->maybeassigned = true;
                    }
                    rvd->ownerspec = wsp;
                    auto *decl = ast.New<VarDecl>(ln, false);
                    decl->names.push_back("result");
                    decl->inits.push_back(ic);
                    decl->defs.push_back(rvd);
                    decl->exprtype = ast.voidtype;
                    body->stmts.push_back(decl);
                } else {
                    body->stmts.push_back(ic);
                }
                // Re-home all local VarDefs (incl. MatchExpr::Arm::captures) inside `ext_ensures` to `wsp`
                // and revive `live = true` on any helper FnSpecs transitively called by `ext_ensures`.
                vector<FnSpec *> revive_q;
                auto mark_live = [&](FnSpec *cal) {
                    if (cal && !cal->live) { cal->live = true; revive_q.push_back(cal); }
                };
                function<void(Node *, bool)> walk_ens = [&](Node *nd, bool do_rehome) {
                    if (!nd) return;
                    if (do_rehome) NodeVars(nd, [&](VarDef *d) { if (d && d->ownerspec == ext_sp) d->ownerspec = wsp; });
                    if (auto *cl = Is<Call>(nd)) {
                        mark_live(cl->spec);
                        for (auto *d : cl->dispatch) mark_live(d);
                        for (auto &fm : cl->fmtspecs) mark_live(fm.second);
                    }
                    RunChildren(nd, [&](Node *ch) { walk_ens(ch, do_rehome); });
                };
                for (size_t ei = 0; ei < ext_sp->ext_ensures.size(); ei++) {
                    auto *cond = ext_sp->ext_ensures[ei];
                    walk_ens(cond, true);
                    for (size_t ri = 0; ri < revive_q.size(); ri++)
                        if (revive_q[ri]->body) walk_ens(revive_q[ri]->body, false);
                    revive_q.clear();
                    auto *ab = ast.New<Call>(ln, ast.New<Ident>(ln, "abort"));
                    ab->builtin = B_ABORT;
                    ab->exprtype = ast.voidtype;
                    string src_s = ei < ext_sp->sf->ensures_src.size()
                                       ? string(ext_sp->sf->ensures_src[ei])
                                       : string("ensures");
                    auto *sl = ast.New<StrLit>(ln, cat("extern ensures failed: ", ext_sp->sf->qname, ": ", src_s));
                    sl->exprtype = str_ty;
                    ab->args.push_back(sl);
                    auto *tb = ast.New<Block>(ln);
                    tb->exprtype = ast.voidtype;
                    auto *eb = ast.New<Block>(ln);
                    eb->exprtype = ast.voidtype;
                    eb->stmts.push_back(ab);
                    auto *chk = ast.New<IfExpr>(ln, cond, tb, eb);
                    chk->exprtype = ast.voidtype;
                    chk->contract = 0;
                    chk->nobc = false;
                    body->stmts.push_back(chk);
                }
                auto *ret = ast.New<Return>(ln);
                ret->target = wsf;
                ret->targetspec = wsp;
                ret->exprtype = ast.voidtype;
                if (!ext_sp->rets.empty() && rvd) {
                    auto *rid = ast.New<Ident>(ln, "result");
                    rid->vdef = rvd;
                    rid->exprtype = rvd->type;
                    ret->vals.push_back(rid);
                }
                body->stmts.push_back(ret);
                wrap_map[ext_sp] = wsp;
            }
            if (!wrap_map.empty()) {
                function<void(Node *)> rewrite_ext = [&](Node *n) {
                    if (!n) return;
                    if (auto *c = Is<Call>(n)) {
                        if (auto it = wrap_map.find(c->spec); it != wrap_map.end()) c->spec = it->second;
                        for (auto &d : c->dispatch)
                            if (auto it = wrap_map.find(d); it != wrap_map.end()) d = it->second;
                    }
                    RunChildren(n, rewrite_ext);
                };
                for (size_t si = 0; si < orig_specs; si++)
                    if (ast.fnspecs[si] && ast.fnspecs[si]->body) rewrite_ext(ast.fnspecs[si]->body);
                ast.ForEachRootTree(rewrite_ext);
            }
        }
        // Release `goose build`: optimize embedded SPIR-V (both `GSHD` & `GBDL` Vulkan bundles) with
        // `spirv-opt` when installed (skipped for --debug, --fast/-O0, --dry-run, JIT and checks).
        if (verb == "build" && !debug && !fastbuild && optlevel > 0 && !nocgen && !dryrun)
            OptimizeShaders(ast, verbose || stats, msgs);
        auto t_cg = chrono::steady_clock::now();
        // Sidecar headers share --include's position after generated types.
        // They belong to every loaded package, not just those with a native
        // part: a header-only adapter needs no separate compilation or loading.
        for (auto &pkg : ast.packages)
            includes.insert(includes.end(), pkg.cheaders.begin(), pkg.cheaders.end());
        // A quoted include resolves against the including file's own directory
        // first, so the --include headers are written relative to where the .c
        // goes: the generated file then compiles wherever the tree sits,
        // instead of carrying this machine's absolute paths. A name that is
        // not a file from here is one the C compiler is meant to find on its
        // own include path, and is left alone. A JIT run has no file to be
        // relative to and resolves them from the working directory, so keep
        // the unrewritten list for it even when -o is also given.
        // Headers may define private C state, which must not be replicated
        // across units.
        if (splitn > 1 && !includes.empty())
            throw CompileError { "--split does not support --include or c_headers" };
        auto file_includes = includes;
        if (!outfile.empty())
            for (auto &inc : file_includes)
                if (FileExists(inc)) inc = RelativeTo(inc, DirOf(outfile));
        // The extern-support runtime is written against the generated types,
        // so it goes in after them rather than up front.
        auto runtime_ext_text = RuntimeFileText("runtime_ext.h");
        auto stackcfg = StackConfigOf(cdefines);
        if (build_with_cert) buildopts.cert_json = std::move(build_cert_json);
        bool is_cppgm_req = false;
        if (verb == "build") {
            string req_cc = ccrequest;
            if (req_cc.empty()) {
                if (auto env_cc = getenv("GOOSE_CC"); env_cc && *env_cc) req_cc = env_cc;
            }
            if (!req_cc.empty() && LowerNoExe(BaseName(req_cc)) == "cppgm") is_cppgm_req = true;
            if (is_cppgm_req) {
                if (buildopts.target.os == "windows" || buildopts.target.arch == "wasm32" || buildopts.target.arch == "wasm64")
                    throw CompileError { "--cc cppgm supports System V ELF64 (Linux) and Mach-O (macOS) only, not Windows or WASM" };
                if (buildopts.simdmin > 0 || buildopts.standalone || buildopts.noshards ||
                    buildopts.shared || buildopts.staticlib || buildopts.debug || buildopts.dryrun ||
                    splitoption || !buildopts.cpu.empty() ||
                    (!buildopts.lto.empty() && buildopts.lto != "off") ||
                    !buildopts.pgo_gen.empty() || !buildopts.pgo_use.empty() || buildopts.opt_remarks ||
                    buildopts.jcc_align || !buildopts.cert_json.empty())
                    throw CompileError { "--cc cppgm is incompatible with --simd, --cpu, --debug, --dry-run, --split, --standalone, --no-shards, --shared, --static-lib, --lto, --pgo-*, --opt-remarks, --jcc-align, and --verdict=full" };
            }
        }
        bool useshards = (verb == "build" || build_script_cache) && !nocgen && !buildopts.standalone && !buildopts.shared
                         && !buildopts.staticlib && !buildopts.noshards && !buildopts.dryrun && !debuginfo
                         && buildopts.cert_json.empty()
                         && !splitoption
                         && (is_cppgm_req || buildopts.fast || ast.sources.size() >= 4 || ast.fnspecs.size() >= 200);
        bool slim_ext = jit && includes.empty() && outfile.empty() && !useshards;
        if (library && purity) purity->RefreshTrapEffects();
        unordered_set<FnSpec *> checkfree_exports;
        if (library && purity) {
            for (auto sf : ast.functions) {
                if (!sf->isexport || sf->specs.size() != 1) continue;
                auto sp = sf->specs[0];
                if ((purity->EffectsOf(sp) & EF_ABORT) == 0) checkfree_exports.insert(sp);
            }
        }
        bool spmd_enable = !((jit || buildopts.fast) && !simdreport);
        bool skip_merge_specs = (jit || buildopts.fast) && !splitoption;
        cgp = make_unique<CodeGen>(ast, runtime_ext_text, norfcheck, library, shared,
                                   stackcfg.maxstacks, noelide, debuginfo, useshards, slim_ext,
                                   splitn > 1, flat_c_abi, symbol_prefix,
                                   checkfree_exports.empty() ? nullptr : &checkfree_exports,
                                   simdreport, checkonly, spmd_enable, reports || bce.claims_no_abort,
                                   skip_merge_specs);
        auto &cg = *cgp;
        if (checkonly) { print_stages(); return 0; }
        if (bce_sess) {
            if (bce.claims_no_abort) BceRefuseAborts(bce_sess.get(), cg.abortsites, true);
            if (reports)
                BceEmitClaims(bce_sess.get(), cg.abortsites, optlevel, claims, claimsjson,
                              claimsout, claimssince, &earlier);
        }
        if (stacks) cg.StackReport(msgs, stackcfg);
        // The packages whose native parts the program needs, which a JIT
        // run takes functions from and a build links: its own, when it has
        // one, and every package an extern fn it calls was declared in,
        // each before the packages it requires, which is the order a
        // linker resolves their archives in.
        nativepkgs = NativePackagesUsed(ast, cg.usedexterns);
        // Assemble: compiler-set feature defines, the embedded runtime, then
        // the generated program. A program built with a separate runtime
        // holds what runtime.h has of it and the extern support's
        // declarations; a standalone one holds all of it.
        auto assemble = [&](bool separate, bool embedded = false, bool resetlines = true) {
            auto out = AssembleC(cg, filename, cdefines, embedded ? includes : file_includes,
                                 separate, embedded);
            // -g's #line directives hand the C back to the C file
            // after each function, by the name it is compiled under.
            if (debuginfo && resetlines) {
                std::error_code ec;
                auto cfile = outfile.empty() ? cat(PathStem(filename), ".c")
                    : filesystem::absolute(filesystem::path(outfile), ec).lexically_normal()
                          .generic_string();
                out = CodeGen::ResetLines(out, cfile);
            }
            return out;
        };
        st.cg_ms = ms_since(t_cg);
        if (useshards) {
            auto t_sh = chrono::steady_clock::now();
            bool use_tcc_obj = CanUseTccObjects(buildopts, !nativepkgs.empty());
            auto pre = AssembleShardedPreamble(cg, cdefines, use_tcc_obj);
            auto ext = (cg.usedexterns.empty() && file_includes.empty())
                           ? string() : RuntimeSections({ "runtime_ext.h" });
            sharded = cg.EmitSharded(filename, pre, ext, CodeGen::IncludeSection(file_includes),
                                     use_tcc_obj ? 1024 * 1024 : 256 * 1024);
            st.shard_ms = ms_since(t_sh);
        } else if (!outfile.empty() && !nocgen) {
            cfiles.push_back(outfile);
            constexpr auto headerfile = "goose_split_decls.h";
            string splitheader;
            if (splitn > 1) {
                // Derive siblings from the full owner name: a root named
                // goose_split_1.goose must not collide with unit 1.
                for (size_t u = 1; u < min(splitn, cg.spectexts.size()); u++) {
                    cfiles.push_back(cat(outfile, ".part.", u, ".c"));
                    outputs.emplace_back("split C output", cfiles.back());
                }
                if (cfiles.size() > 1) {
                    splitheader = cat(builddir, "/", headerfile);
                    outputs.emplace_back("split C header", splitheader);
                }
                prepareoutputs();
            }
            // -g's map, beside the C a debugger finds through its
            // debug information (codegen_debugmap.h).
            string mapfile;
            if (debuginfo) {
                mapfile = outfile.size() > 2 && outfile.compare(outfile.size() - 2, 2, ".c") == 0
                              ? outfile.substr(0, outfile.size() - 2) : outfile;
                mapfile += ".debug.json";
            }
            if (dryrun) return 0;
            auto out = assemble(!standalone, false, !cg.splitbuild);
            // A failed depfile must not leave the build target looking fresh.
            if (!depfile.empty()) {
                auto rule = DependencyRule(ast, outfile);
                if (!WriteFileMakingDirs(depfile, rule))
                    throw CompileError { cat("cannot write dependency file: ", depfile) };
            }
            auto write = [&](const string &path, const string &text) {
                if (!WriteFileMakingDirs(path, text))
                    throw CompileError { cat("cannot write output file: ", path) };
            };
            auto resetunit = [&](const string &path, string text) {
                if (!debuginfo) return text;
                std::error_code ec;
                auto abs = filesystem::absolute(filesystem::path(path), ec).lexically_normal()
                               .generic_string();
                return CodeGen::ResetLines(text, abs);
            };
            prehash = PrehashedC {};
            if (!cg.splitbuild) {
                prehash.mono_self_contained = (out.rfind("#include \"", 0) != 0 && out.find("\n#include \"") == string::npos);
                if (prehash.mono_self_contained) prehash.unit_hashes.push_back(Blake3::HashHex(out));
                write(outfile, out);
            } else {
                // MergeSpecs has recorded the final ranges of complete
                // specializations, including each SIMD group. All other
                // code (helper definitions and entry points) stays together
                // in the owner file. The common part declares shared data.
                auto n = cfiles.size();
                if (n == 1) {
                    auto mstr = resetunit(outfile, cat("#define GS_SPLIT_OWNER 1\n", out));
                    prehash.mono_self_contained = (mstr.rfind("#include \"", 0) != 0 && mstr.find("\n#include \"") == string::npos);
                    if (prehash.mono_self_contained) prehash.unit_hashes.push_back(Blake3::HashHex(mstr));
                    write(outfile, std::move(mstr));
                } else {
                    auto codeat = out.size() - cg.code.size();
                    using Range = pair<size_t, size_t>;
                    vector<vector<Range>> units(n);
                    size_t from = 0;
                    size_t done = 0;
                    for (auto &st : cg.spectexts) {
                        auto begin = st.thunk_begin, end = st.end;
                        assert(from <= begin && begin < end && end <= cg.code.size());
                        if (from < begin) {
                            units[0].emplace_back(from, begin);
                            done += begin - from;
                        }
                        from = end;
                    }
                    if (from < cg.code.size()) {
                        units[0].emplace_back(from, cg.code.size());
                        done += cg.code.size() - from;
                    }
                    size_t last = 0;
                    for (auto &st : cg.spectexts) {
                        auto begin = st.thunk_begin, end = st.end;
                        auto mid = done + (end - begin) / 2;
                        while (last + 1 < n &&
                               mid >= cg.code.size() * (last + 1) / n)
                            last++;
                        units[last].emplace_back(begin, end);
                        done += end - begin;
                    }
                    auto hdr = out.substr(0, codeat);
                    prehash.decls_hash = Blake3::HashHex(hdr);
                    write(splitheader, std::move(hdr));
                    prehash.unit_hashes.reserve(n);
                    for (size_t u = 0; u < n; u++) {
                        string unit = cat(u == 0 ? "#define GS_SPLIT_OWNER 1\n" : "",
                                          "#include \"", headerfile, "\"\n");
                        sort(units[u].begin(), units[u].end());
                        for (auto [begin, end] : units[u])
                            unit.append(cg.code, begin, end - begin);
                        auto ustr = resetunit(cfiles[u], std::move(unit));
                        prehash.unit_hashes.push_back(Blake3::HashHex(ustr));
                        write(cfiles[u], std::move(ustr));
                    }
                    if (stats) fprintf(msgs, "split generated C into %zu units\n", n);
                }
            }
            if (debuginfo) {
                if (!WriteFileMakingDirs(mapfile, cg.DebugMap()))
                    throw CompileError { cat("cannot write output file: ", mapfile) };
            }
            if (stats) fprintf(msgs, "wrote %s (%d bytes)\n", outfile.c_str(), (int)out.size());
        }
        if (!headername.empty() && !nocgen) {
            auto header = cg.ExportHeader();
            if (!WriteFileMakingDirs(headername, header))
                throw CompileError { cat("cannot write export header: ", headername) };
            if (stats) fprintf(msgs, "wrote %s (%d bytes)\n", headername.c_str(), (int)header.size());
        }
        if (jit && !nocgen) {
            // Threads use gs_tls_state() in the host runtime (runtime.h); only
            // long-distance `return ... from` still emits per-target GS_TLS slots.
            if (cg.usesthreads && !cg.fromids.empty())
                throw CompileError { "JIT mode does not support `return ... from` with threads yet; "
                                     "compile with -o and a C compiler instead" };
            program = assemble(true, true);
            size_t post_tc_emb_count = ast.embeddedinputs ? ast.embeddedinputs->size() : 0;
            if (verb == "test" && purity && !test_pass2_key.empty() && !test_had_warnings &&
                post_tc_emb_count == pre_tc_emb_count &&
                ast.deferred_effect_asserts.empty() && ast.check_requests.empty()) {
                FnSpec *main_sp = nullptr;
                bool has_dylib = false;
                for (auto sp : ast.fnspecs) {
                    if (!sp || !sp->live || !sp->sf) continue;
                    if (!sp->sf->dylib.empty()) has_dylib = true;
                    if (sp->sf->qname == "main") main_sp = sp;
                }
                constexpr uint32_t kNonHermeticStrict = EF_FS | EF_NET | EF_OS_TIME | EF_EXTERN |
                                                        EF_THREAD | EF_BLOCKING | EF_DEBUG;
                bool det_ok = !has_dylib && main_sp != nullptr &&
                              (purity->EffectsOf(main_sp) & kNonHermeticStrict) == 0;
                if (det_ok) {
                    set<const FnSpec *> seen_sp;
                    function<void(Node *)> audit_det = [&](Node *n) {
                        if (!n || !det_ok) return;
                        if (Is<InlineBlock>(n)) { det_ok = false; return; }
                        if (auto c = Is<Call>(n)) {
                            auto visit_cal = [&](FnSpec *csp) {
                                if (!csp || !det_ok) return;
                                bool pure_ext = !csp->body && csp->sf && csp->sf->isextern &&
                                                (csp->sf->ispure || Purity::IsSimSafePureIntrinsic(csp->sf->cname));
                                if ((!csp->body && !pure_ext) || (purity->EffectsOf(csp) & kNonHermeticStrict) != 0) {
                                    det_ok = false; return;
                                }
                                if (csp->body && seen_sp.insert(csp).second) audit_det(csp->body);
                            };
                            if (c->builtin >= 0) {
                                if (!Purity::BuiltinOk(c->builtin) && c->builtin != B_PRINT) {
                                    det_ok = false; return;
                                }
                            } else {
                                if (!c->spec && c->dispatch.empty() && !c->fvbody) { det_ok = false; return; }
                                visit_cal(c->spec);
                                for (auto d : c->dispatch) visit_cal(d);
                            }
                            for (auto &fsp : c->fmtspecs) visit_cal(fsp.second);
                            if (c->fvbody) audit_det(c->fvbody);
                            if (c->defaultinit) audit_det(c->defaultinit);
                        }
                        RunChildren(n, audit_det);
                    };
                    for (auto g : ast.globals)
                        if (g) for (auto init : g->inits) audit_det(init);
                    if (det_ok) {
                        seen_sp.insert(main_sp);
                        audit_det(main_sp->body);
                    }
                }
                main_hermetic = det_ok;
            }
        }
        if (!useshards) st.cg_ms = ms_since(t_cg);
        if (verb != "build" || nocgen) print_stages();
        return 0;
    };
    // The C toolchain everything this command builds is built with, found
    // when first needed: the native parts, the runtime object and the link
    // have to agree on it.
    Toolchain tc;
    string tcwhy;
    bool tclooked = false, havetc = false;
    auto findtc = [&]() -> bool {
        if (!tclooked) havetc = FindToolchain(ccrequest, tc, tcwhy, false, &targetspec);
        tclooked = true;
        if (!havetc) {
            fprintf(msgs, "%s\n", tcwhy.c_str());
            return false;
        }
        return true;
    };
    auto run = [&](const string &file) -> int {
        auto script_has_shebang = [](const string &p) -> bool {
            FILE *f = fopen(p.c_str(), "rb");
            if (!f) return false;
            int c0 = fgetc(f), c1 = fgetc(f);
            fclose(f);
            return c0 == '#' && c1 == '!';
        };
        auto strip_prefix = [](const string &base_dir, const string &ap, string &rel_out) -> bool {
            if (base_dir.empty() || ap.size() <= base_dir.size()) return false;
            for (size_t i = 0; i < base_dir.size(); i++) {
                #ifdef _WIN32
                    if (tolower((unsigned char)ap[i]) != tolower((unsigned char)base_dir[i])) return false;
                #else
                    if (ap[i] != base_dir[i]) return false;
                #endif
            }
            rel_out = ap.substr(base_dir.size());
            return true;
        };
        auto with_slash = [](string p) -> string {
            p = ForwardSlashes(std::move(p));
            if (!p.empty() && p.back() != '/') p.push_back('/');
            return p;
        };
        string script_base_dir = with_slash(AbsolutePath(DirOf(file).empty() ? "." : DirOf(file)));
        string script_cwd_dir = with_slash(AbsolutePath("."));
        vector<string> script_std_dirs;
        for (auto &sd : StdlibDirs(stdlibdir, exe)) script_std_dirs.push_back(with_slash(AbsolutePath(sd)));
        auto encode_script_dep = [&](const string &p) -> string {
            auto ap = ForwardSlashes(AbsolutePath(p));
            string rel;
            for (auto &sd : script_std_dirs)
                if (strip_prefix(sd, ap, rel)) return cat("std:", rel);
            if (strip_prefix(script_base_dir, ap, rel)) return cat("rel:", rel);
            if (strip_prefix(script_cwd_dir, ap, rel)) return cat("cwd:", rel);
            return cat("abs:", ap);
        };
        auto decode_script_dep = [&](const string &tok) -> string {
            if (tok.rfind("std:", 0) == 0) {
                auto rel = tok.substr(4);
                for (auto &sd : script_std_dirs) {
                    auto cand = cat(sd, rel);
                    if (FileExists(cand)) return cand;
                }
                return script_std_dirs.empty() ? rel : cat(script_std_dirs[0], rel);
            }
            if (tok.rfind("rel:", 0) == 0) return cat(script_base_dir, tok.substr(4));
            if (tok.rfind("cwd:", 0) == 0) return cat(script_cwd_dir, tok.substr(4));
            if (tok.rfind("abs:", 0) == 0) return tok.substr(4);
            return filesystem::path(tok).is_relative() ? cat(script_base_dir, tok) : tok;
        };
        auto script_content_hash = [](const string &path) -> string {
            string bytes;
            if (!LoadFile(path, bytes)) return "";
            return Blake3::HashHex(bytes).substr(0, 16);
        };
        auto script_cache_hit = [&](const string &deps, const string &bin) -> bool {
            if (!FileExists(bin)) return false;
            string text;
            if (!LoadFile(deps, text)) return false;
            size_t pos = 0, line_no = 0;
            bool ok = false;
            while (pos < text.size()) {
                auto nl = text.find('\n', pos);
                if (nl == string::npos) nl = text.size();
                auto line = text.substr(pos, nl - pos);
                pos = nl + 1;
                if (line.empty()) continue;
                if (line_no == 0) {
                    if (line != cat(CompilerSemHash(), "|", RuntimeVersion())) return false;
                    ok = true;
                } else {
                    auto sp1 = line.find(' ');
                    if (sp1 == string::npos) return false;
                    auto want = line.substr(0, sp1);
                    auto actual = decode_script_dep(line.substr(sp1 + 1));
                    if (script_content_hash(actual) != want) return false;
                }
                line_no++;
            }
            return ok;
        };
        auto run_cached_bin = [&](const string &bin) -> int {
            vector<string> av;
            av.push_back(bin);
            for (auto &a : progargs) av.push_back(a);
            fflush(msgs);
            return RunPassthrough(av);
        };
        bool want_script_cache = verb == "run" && !noscriptcache && !debuginfo && !nocgen && opt_limit < 0 &&
                                 !parseonly && !dump && !tokens && !multitest && !contractsprop &&
                                 auditpolicy.empty() && overlays_raw.empty() &&
                                 (scriptcache || script_has_shebang(file));
        string script_dir, script_bin, script_deps;
        build_script_cache = false;
        if (want_script_cache) {
            string root_hash = script_content_hash(file);
            string root_name = filesystem::path(file).filename().generic_string();
            string dkey;
            for (auto &d : cdefines) Append(dkey, d, "\n");
            auto key = cas::KeyHex("script", cat("script3\n", root_name, "\n", root_hash, "\n",
                                                 CompilerSemHash(), "\n", RuntimeVersion(), "\n",
                                                 optlevel, "\n", nobce, "\n", noz3, "\n",
                                                 contracts_off, "\n", contracts_require_proved, "\n",
                                                 extern_check_ensures ? 1 : 0,
                                                 "\n", ccrequest, "\n", dkey));
            #ifdef _WIN32
                script_bin = cas::ObjectPath(key, "exe");
            #else
                script_bin = cas::ObjectPath(key);
            #endif
            script_deps = cas::ObjectPath(key, "deps");
            script_dir = filesystem::path(script_bin).parent_path().generic_string();
            if (script_cache_hit(script_deps, script_bin))
                return run_cached_bin(script_bin);
            if (findtc()) {
                std::error_code ec;
                filesystem::create_directories(filesystem::path(script_dir), ec);
                if (!ec) build_script_cache = true;
            }
        }
        bool saved_jit = jit;
        bool saved_nobce = nobce, saved_noz3 = noz3;
        bool saved_skip_bce = fast_build_skip_bce, saved_skip_z3 = fast_build_skip_z3;
        struct JitAutoFlagsGuard {
            bool &nb, &nz, &sb, &sz;
            bool onb, onz, osb, osz;
            ~JitAutoFlagsGuard() { nb = onb; nz = onz; sb = osb; sz = osz; }
        } jit_flags_guard { nobce, noz3, fast_build_skip_bce, fast_build_skip_z3,
                            saved_nobce, saved_noz3, saved_skip_bce, saved_skip_z3 };
        // `53C-FAST-DEV-BUILD-CAS`: Sound auto-escalating JIT `goose run`/`test` (keeping `-O2`!).
        // Skips unescalated stdlib BCE/Z3 on pure-runtime runs while keeping 100% runtime checks and
        // auto-escalating for user contracts, loop invariants, extern contracts, checkfree, GPU, #secret,
        // sealed invariants, effects<F>(), and @monoid/@associative/@commutative.
        if (jit && (verb == "run" || verb == "test") && !want_script_cache &&
            !explicit_z3 && !contracts_off && !nobce && !noz3 && opt_limit < 0 &&
            !audit && !bcetest && !bcelines && !bcehot && !strict_no_extern_bce &&
            !specs && !stacks && !simdreport && !claims && claimssince.empty() && !reverseindep) {
            fast_build_skip_bce = true;
            fast_build_skip_z3 = true;
            nobce = true;
            noz3 = true;
        }
        filename = file;
        outfile = outname;
        string script_work;
        if (build_script_cache) {
            jit = false;
            script_work = cat(script_dir, "/tmp_", PathStem(script_bin), "_", RandomHex16());
            std::error_code ec;
            filesystem::create_directories(filesystem::path(script_work), ec);
            outfile = cat(script_work, "/", PathStem(script_bin), ".c");
        }
        if (multitest && !outfile.empty()) {
            auto base = file.substr(file.find_last_of("/\\") + 1);
            auto stem = base.substr(0, base.find_last_of('.'));
            for (auto pos = outfile.find('%'); pos != string::npos;
                 pos = outfile.find('%', pos + stem.size()))
                outfile.replace(pos, 1, stem);
        }
        includes = includenames;
        if (verb == "build") {
            builddir = ProgramBuildDir(file);
            outfile = cat(builddir, "/", PathStem(file), ".c");
            // The C is written far from where the command was given, so a
            // header named relative to here is named relative to nowhere
            // else: absolute, and the C names it relative to itself.
            for (auto &inc : includes)
                if (FileExists(inc)) inc = AbsolutePath(inc);
        }
        cfiles.clear();
        auto measure = splitoption && stats && !nocgen && !dryrun;
        program.clear();
        sharded.reset();
        cgp.reset();
        astp.reset();
        nativepkgs.clear();
        found.clear();
        auto attempt = [&]() -> int {
            if (verb == "build" && !dryrun) {
                std::error_code ec;
                filesystem::create_directories(filesystem::path(builddir), ec);
                if (ec) throw CompileError { cat("cannot create the build directory ", builddir) };
            }
            if ((measure || splitn > 1) && !findtc()) return 1;
            if (splitn > 1) splitn = min(splitn, (size_t)EffectiveCompilerJobs(splitn, 64u));
            // The compile has a thread of its own. The program a JIT run
            // starts runs back on this one, the main thread, which a window
            // on macOS has to be made on, and whose stack the link reserves
            // as large as the compile thread's where the platform lets it
            // (CMakeLists.txt).
            using BuildClock = chrono::steady_clock;
            auto start = measure ? BuildClock::now() : BuildClock::time_point {};
            auto code = RunOnCompilerStack(compile);
            if (code) {
                if (build_script_cache && !script_work.empty()) {
                    std::error_code ec;
                    filesystem::remove_all(filesystem::path(script_work), ec);
                }
                return code;
            }
            auto collect_native_rsps = [&](Builder &b, vector<string> &rsps) -> bool {
                for (auto pkg : nativepkgs) {
                    auto &p = astp->packages[pkg];
                    if (p.builtin >= 0) {
                        rsps.push_back(BuiltinPackageLinkFile(builtin_packages[p.builtin],
                                                              tc.style, DirOf(exe)));
                        continue;
                    }
                    NativeBuild nb;
                    if (!BuildNativePart(*astp, pkg, filename, b, false, nb)) return false;
                    rsps.push_back(nb.rsp);
                }
                return true;
            };
            if (build_script_cache) {
                #ifdef _WIN32
                    auto tmp_bin = cat(script_work, "/", PathStem(script_bin), ".exe");
                #else
                    auto tmp_bin = cat(script_work, "/", PathStem(script_bin));
                #endif
                BuildOptions sopts { false, verbose, false, false, false, false, false, tmp_bin };
                Builder b { tc, sopts, msgs };
                vector<string> rsps;
                auto clean_work = [&] {
                    std::error_code ec;
                    filesystem::remove_all(filesystem::path(script_work), ec);
                };
                int sb_rc = 1;
                if (collect_native_rsps(b, rsps)) {
                    if (sharded) {
                        sb_rc = BuildShardedExecutable(filename, *sharded, script_work, tc, findtc,
                                                       sopts, msgs, rsps, astp->packages[0].output,
                                                       JitLibPath(DirOf(exe)));
                    } else {
                        sb_rc = BuildExecutable(filename, outfile, { outfile }, script_work, tc, sopts,
                                                msgs, rsps, astp->packages[0].output);
                    }
                }
                if (sb_rc != 0) {
                    clean_work();
                    return 1;
                }
                auto rec = RenamePath(tmp_bin, script_bin);
                clean_work();
                if (rec && !PathExists(script_bin)) return 1;
                string deps = cat(CompilerSemHash(), "|", RuntimeVersion(), "\n");
                set<string> seen;
                for (auto &[src, _] : astp->sources) {
                    if (src.empty() || src[0] == '<' || !FileExists(src)) continue;
                    auto tok = encode_script_dep(src);
                    if (!seen.insert(tok).second) continue;
                    auto ch = script_content_hash(src);
                    if (!ch.empty()) Append(deps, ch, " ", tok, "\n");
                }
                if (astp->embeddedinputs) {
                    for (auto &emb : *astp->embeddedinputs) {
                        if (emb.empty() || !FileExists(emb)) continue;
                        auto tok = encode_script_dep(emb);
                        if (!seen.insert(tok).second) continue;
                        auto ch = script_content_hash(emb);
                        if (!ch.empty()) Append(deps, ch, " ", tok, "\n");
                    }
                }
                WriteFileAtomic(script_deps, deps);
                return run_cached_bin(script_bin);
            }
            if (verb == "build") {
                if (nocgen) return 0;
                auto nativebegin = measure ? BuildClock::now() : BuildClock::time_point {};
                vector<string> rsps;
                if (!nativepkgs.empty() || !sharded) {
                    if (!findtc()) return 1;
                    if (tc.name == "cppgm") {
                        Toolchain host_tc;
                        BuildOptions host_opts;
                        if (!ResolveCppgmHostToolchain(buildopts, host_tc, host_opts, msgs,
                                                       "host C compiler for native packages")) return 1;
                        Builder host_b { host_tc, host_opts, msgs };
                        if (!collect_native_rsps(host_b, rsps)) return 1;
                    } else {
                        Builder b { tc, buildopts, msgs };
                        if (!collect_native_rsps(b, rsps)) return 1;
                    }
                }
                BuildTimings bt;
                int brc = 0;
                if (sharded) {
                    auto *res_info = (g_resident_capture && g_resident_capture->active)
                                         ? &g_resident_capture->link_info : nullptr;
                    auto tcc_lp = JitLibPath(DirOf(exe));
                    brc = BuildShardedExecutable(filename, *sharded, builddir, tc, findtc,
                                                 buildopts, msgs, rsps, astp->packages[0].output,
                                                 tcc_lp, &bt, res_info);
                    st.rt_ms = bt.rt_ms;
                    st.hash_ms = bt.hash_ms;
                    st.cc_ms = bt.compile_ms;
                    st.link_ms = bt.link_ms;
                    if (brc == 0 && g_resident_capture && g_resident_capture->active && res_info && res_info->valid) {
                        g_resident_capture->ast = std::move(astp);
                        g_resident_capture->cg = std::move(cgp);
                        g_resident_capture->sharded = std::move(*sharded);
                        g_resident_capture->builddir = builddir;
                        g_resident_capture->tcc_libpath = std::move(tcc_lp);
                        g_resident_capture->has_native_pkgs = !nativepkgs.empty();
                        g_resident_capture->valid = true;
                    }
                } else {
                    auto t_b = chrono::steady_clock::now();
                    brc = BuildExecutable(filename, outfile, cfiles, builddir, tc, buildopts, msgs,
                                          rsps, astp->packages[0].output, &prehash);
                    st.cc_ms = ms_since(t_b);
                }
                if (measure && !brc) {
                    auto end = BuildClock::now();
                    fprintf(msgs, "build phases: goose=%.6f native=%.6f\n",
                            chrono::duration<double>(nativebegin - start).count(),
                            chrono::duration<double>(end - nativebegin).count());
                }
                if (brc == 0) print_stages();
                return brc;
            }
            if (program.empty()) return code;
            // The native parts the program reaches hand the run their
            // functions by name: a builtin package's from the table compiled
            // in with it, the others' from libraries built now and loaded.
            vector<pair<string, const void *>> symbols;
            BuildOptions jitopts;
            jitopts.verbose = verbose;
            for (auto pkg : nativepkgs) {
                auto &p = astp->packages[pkg];
                if (p.builtin >= 0) {
                    if (auto table = builtin_packages[p.builtin].symbols)
                        for (auto e = table(); e->name; e++) symbols.emplace_back(e->name, e->addr);
                    continue;
                }
                if (!findtc()) return 1;
                Builder b { tc, jitopts, msgs };
                NativeBuild nb;
                if (!BuildNativePart(*astp, pkg, filename, b, true, nb)) return 1;
                string err;
                if (!LoadSharedSymbols(nb.jitlib, symbols, err)) {
                    fprintf(stderr, "cannot load the package %s's library: %s\n", p.name.c_str(),
                            err.c_str());
                    return 1;
                }
            }
            // `53C-FAST-DEV-BUILD-CAS`: Pre-TC `B_PRINT`-hermetic `test_pass2` CAS capture/publish
            // (supersedes dead post-CodeGen `test_pass1`; replays exact stdout before TypeCheck!).
            bool use_tfn_cap = !test_fn1_cap.keys.empty();
            bool use_tp2_cap = (verb == "test" && main_hermetic && !test_pass2_key.empty() &&
                                nativepkgs.empty() && !noscriptcache && cas::Z3CacheEnabled());
            test_fn1_cap.capture_whole = use_tp2_cap;
            if (use_tfn_cap || use_tp2_cap) symbols.emplace_back("gs_out_bytes", (const void *)&TestFn1OutBytes);
            // TinyCC's parser recurses as deep as the C nests, so TinyCC
            // compiles on a compile thread's stack as well: a Linux main
            // thread has only `ulimit -s`.
            TCCState *jit = nullptr;
            RunOnCompilerStack([&]() -> int {
                jit = CompileJit(program, JitLibPath(DirOf(exe)), symbols, debuginfo);
                return 0;
            });
            // The program shares this process, so its exit code becomes ours
            // and whatever it wrote is already on the same streams.
            fflush(msgs);
            g_test_fn1_cap = (use_tfn_cap || use_tp2_cap) ? &test_fn1_cap : nullptr;
            auto rc = RunJit(jit, filename, progargs);
            g_test_fn1_cap = nullptr;
            if (rc == 0 && use_tp2_cap && !test_fn1_cap.whole_overflow &&
                test_fn1_cap.whole_buf.size() <= 65536 &&
                test_fn1_cap.whole_buf.find('\0') == string::npos) {
                cas::Put(test_pass2_key, cat("ok\n", test_fn1_cap.whole_buf), "ok");
            }
            if (rc == 0 && use_tfn_cap && nativepkgs.empty()) {
                for (size_t si = 0; si < test_fn1_cap.keys.size(); si++) {
                    if (!test_fn1_cap.ran[si]) continue;
                    auto &buf = test_fn1_cap.bufs[si];
                    if (buf.size() <= 65536 && buf.find('\0') == string::npos &&
                        (buf.empty() || buf.back() == '\n'))
                        cas::Put(test_fn1_cap.keys[si], cat("ok\n", buf), "ok");
                }
            }
            if (stats && (test_fn_cached > 0 || !test_fn1_cap.keys.empty()))
                fprintf(msgs, "test_fn1: %d cached, %zu ran\n", test_fn_cached, test_fn1_cap.keys.size());
            if (rc == 0 && verb == "sim" && !simtla.empty()) {
                rc = RunVerifyTlaTrace(exe, simtrace, simtla);
            }
            if (simtrace_auto) {
                std::error_code ec;
                filesystem::remove(filesystem::path(simtrace), ec);
            }
            return rc;
        };
        auto code = 0;
        try {
            code = attempt();
        } catch (CompileError &e) {
            // A driver's error has no place in the program: its text is all
            // there is to report.
            if (e.diags.empty()) {
                if (!jsondiag) PrintDiagnosticText(e.msg);
                Diagnostic d;
                d.message = d.text = e.msg;
                if (astp) astp->Classify(d);
                found.push_back(std::move(d));
            } else {
                for (auto d : e.diags) {
                    if (astp) {
                        astp->Classify(d);
                        d.text = astp->RunSiteFix(d, std::move(d.text));
                    }
                    if (!jsondiag) PrintDiagnosticText(d.text);
                    found.push_back(std::move(d));
                }
            }
            code = 1;
        }
        jit = saved_jit;
        if (jsondiag) fputs(DiagnosticsJson(found, astp.get()).c_str(), stdout);
        return code;
    };
    if (!multitest) {
        int rc = 0;
        if (verb == "query" && query_kind == "unslop" && files.size() > 1) {
            struct ScopedDiffBatch {
                ScopedDiffBatch() { BeginUnslopDiffBatch(); }
                ~ScopedDiffBatch() { EndUnslopDiffBatch(); }
            } diff_batch_guard;
            UnslopReport collected;
            unslop_collect = &collected;
            bool any_err = false;
            for (auto &f : files) {
                int frc = run(f);
                if (frc != 0) any_err = true;
            }
            unslop_collect = nullptr;
            // Deduplicate findings from shared imported modules across multi-file runs, then finalize once.
            vector<UnslopFinding> unique_f;
            set<tuple<string, int, int, string, string>> seen_f;
            for (auto &f : collected.findings) {
                if (seen_f.emplace(f.file, f.line, f.col, f.rule, f.fix_id).second)
                    unique_f.push_back(std::move(f));
            }
            UnslopReport merged;
            merged.root_file = ForwardSlashes(files[0]);
            UnslopConfig mcfg { unslop_fn, unslop_budget, -1, "", verdict_format,
                                unslop_fail_on_proven, true, unslop_level };
            FinalizeUnslopFindings(mcfg, unique_f, merged);
            int erc = EmitUnslopReport(merged, mcfg, stdout);
            rc = (any_err || erc != 0) ? 1 : 0;
        } else {
            rc = run(files[0]);
        }
        // CLI leak-on-exit: OS reclaims the arena & AST slabs instantly; skip per-node teardown.
        // Strictly gated off ASAN, resident capture (LSP/dev), nested Main(), and multitest!
        #if !defined(GOOSE_ASAN) && !defined(__SANITIZE_ADDRESS__) && !defined(GOOSE_NO_MAIN)
            if (g_main_depth == 1 && !g_resident_capture) {
                (void)astp.release();
                fflush(nullptr);
                std::_Exit(rc);
            }
        #endif
        return rc;
    }
    // Each file has an Ast and a compile thread of its own, which is all the
    // state a compile has. The mark goes after a line break of its own, so a
    // reader drops the one before it and gets what the file printed exactly.
    // Whatever is not a CompileError ends the process, as it would a run on
    // the file alone; a reader then has no mark for that file or any after.
    for (auto &file : files) {
        auto code = run(file);
        for (auto f : { stdout, stderr }) {
            fflush(f);
            fprintf(f, "\n%s %d %s\n", MULTIMARK, code, file.c_str());
            fflush(f);
        }
    }
    return 0;
}

}  // namespace goose

// The thread the compile runs on. The system headers come after the whole
// compiler, so that none of their macros reach it.
#ifdef _WIN32
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <windows.h>
    #include <process.h>
    #include <io.h>
    #include <fcntl.h>
#else
    #include <pthread.h>
    #include <unistd.h>
    #ifdef __APPLE__
        #include <mach-o/dyld.h>
    #endif
#endif

namespace goose {

// The language server's streams carry bytes with Content-Length counts,
// which the text mode Windows gives them, translating line breaks, would
// put off.
void SetBinaryStdio() {
    #ifdef _WIN32
        _setmode(_fileno(stdin), _O_BINARY);
        _setmode(_fileno(stdout), _O_BINARY);
    #endif
}

// The running executable's path with links resolved, so that what is found
// relative to the compiler (the standard library, the runtime sources) is found
// however it was started: by a path, through PATH or through a link to it.
// argv[0] where the system cannot say.
string ExePath(const char *argv0) {
    #ifdef _WIN32
        char path[4096];
        auto n = GetModuleFileNameA(nullptr, path, sizeof path);
        if (n && n < sizeof path) return string(path, n);
    #elif defined(__linux__)
        char path[4096];
        auto n = readlink("/proc/self/exe", path, sizeof path);
        if (n > 0 && (size_t)n < sizeof path) return string(path, (size_t)n);
    #elif defined(__APPLE__)
        char path[4096];
        uint32_t size = sizeof path;
        if (_NSGetExecutablePath(path, &size) == 0) {
            if (auto resolved = realpath(path, nullptr)) {
                string s = resolved;
                free(resolved);
                return s;
            }
        }
    #endif
    return argv0;
}

// The compile's native stack: address space reserved up front, of which only
// what a program's depth reaches is ever committed. A call on the compile-time
// call path takes about 30 KB of it in an MSVC Debug build, whose frames are
// the largest, and a third of that in a clang -O3 one. The typechecker stops at
// stackfloor, STACKHEADROOM short of the end, which leaves room for the frames
// a body nests below its last check and for reporting the error.
//
// A compiler built with AddressSanitizer gets half: when an exception leaves
// frames behind, ASan's runtime clears their shadow only if they span under
// 64 MB, and past that it reports errors in the memory later frames reuse.
#ifdef GOOSE_ASAN
    constexpr size_t COMPILERSTACK = (size_t)64 << 20;
#else
    constexpr size_t COMPILERSTACK = (size_t)128 << 20;
#endif
constexpr size_t STACKHEADROOM = (size_t)4 << 20;

struct CompilerThread {
    const function<int()> &fn;
    int code = 0;
    exception_ptr failure;

    void Run() {
        stackfloor = StackPointer() - (COMPILERSTACK - STACKHEADROOM);
        try {
            code = fn();
        } catch (...) {
            failure = current_exception();
        }
    }
};

#ifdef _WIN32
static unsigned __stdcall CompilerThreadMain(void *t) {
    ((CompilerThread *)t)->Run();
    return 0;
}
#else
static void *CompilerThreadMain(void *t) {
    ((CompilerThread *)t)->Run();
    return nullptr;
}
#endif

// Runs fn on a thread with a COMPILERSTACK stack, and returns or throws here
// what it returned or threw. Where no such thread can be had, fn runs on this
// one, and nothing checks its depth.
int RunOnCompilerStack(const function<int()> &fn) {
    CompilerThread t { fn };
    #ifdef _WIN32
        // Without the flag, the size would be committed rather than reserved.
        auto h = (HANDLE)_beginthreadex(nullptr, (unsigned)COMPILERSTACK, CompilerThreadMain,
                                        &t, STACK_SIZE_PARAM_IS_A_RESERVATION, nullptr);
        if (!h) return fn();
        WaitForSingleObject(h, INFINITE);
        CloseHandle(h);
    #else
        pthread_attr_t attr;
        pthread_t th;
        if (pthread_attr_init(&attr)) return fn();
        auto failed = pthread_attr_setstacksize(&attr, COMPILERSTACK) ||
                      pthread_create(&th, &attr, CompilerThreadMain, &t);
        pthread_attr_destroy(&attr);
        if (failed) return fn();
        pthread_join(th, nullptr);
    #endif
    if (t.failure) rethrow_exception(t.failure);
    return t.code;
}

}  // namespace goose

#ifndef GOOSE_NO_MAIN
// Defined by the runtime (runtime_impl.h). Linux raises the soft stack
// limit; everywhere else it does nothing.
extern "C" void gs_raise_main_stack(void);

#if defined(__GLIBC__) && !defined(GOOSE_ASAN)
// The compile thread makes many small allocations and frees few of them. A
// heap of its own would ask the kernel for every few pages it grows by, so
// it shares the main one, which grows in large steps, and in huge pages
// where the system gives them on request. Skipped for long-lived resident
// verbs (`lsp`, `dev`, `gpu-arena`, `--daemon`) to avoid arena contention/RSS bloat.
static bool ShouldTuneAllocator(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        std::string_view a = argv[i];
        if (a == "lsp" || a == "dev" || a == "gpu-arena" || a == "--daemon" || a == "--multitest")
            return false;
    }
    return true;
}

static void TuneAllocator() {
    constexpr uintptr_t STEP = (uintptr_t)64 << 20, HUGEPAGE = (uintptr_t)2 << 20;
    mallopt(M_ARENA_MAX, 1);
    mallopt(M_TOP_PAD, (int)STEP);
    mallopt(M_TRIM_THRESHOLD, INT_MAX);
    // The first block the heap has no room for makes it grow.
    auto before = (uintptr_t)sbrk(0);
    void *volatile block = malloc(128000);
    free(block);
    auto end = (uintptr_t)sbrk(0);
    if (end <= before) return;
    auto lo = end > STEP ? std::max(before, end - STEP) : before;
    auto begin = (lo + HUGEPAGE - 1) & ~(HUGEPAGE - 1);
    if (begin < end) madvise((void *)begin, end - begin, MADV_HUGEPAGE);
}
#endif

int main(int argc, char **argv) {
    #if defined(__GLIBC__) && !defined(GOOSE_ASAN)
        if (ShouldTuneAllocator(argc, argv)) TuneAllocator();
    #endif
    // Before anything that runs on this thread, including a JIT program,
    // whose runtime records the stack bounds from the limit in force then.
    gs_raise_main_stack();
    #ifdef _MSC_VER
        // Asserts and aborts go to stderr and exit, never a dialog, so failing
        // debug runs terminate cleanly under test automation.
        _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
        _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
        _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
        _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
        _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
    #endif
    return goose::Main(argc, argv);
}
#endif
