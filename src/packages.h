// Goose compiler — packages (docs/packages.md; spec §11.1): what a sourced
// import, `import name from "source";`, names, and where that package's
// files are. A path source is a directory used in place, relative to the
// file that wrote it; a git source is fetched into GOOSE_HOME.
#pragma once

namespace goose {

// In main.cpp.
string RelativeTo(const string &path, const string &dir);

struct PackageSource {
    string text;        // As written.
    bool ispath = false;
    string dir;         // A path source: the package's root, absolute, forward slashes, trailing /.
    string url, ref;    // A git source: what git clones, and the tag, branch or commit.
    string sha256;      // Optional `#sha256:<64hex>` content-hash pin.
};

inline string HashPackageDirSha256(const string &dir) {
    vector<string> files;
    std::error_code ec;
    auto root = filesystem::path(dir);
    for (auto it = filesystem::recursive_directory_iterator(root, ec);
         !ec && it != filesystem::recursive_directory_iterator(); it.increment(ec)) {
        std::error_code lec;
        if (it->is_symlink(lec))
            throw CompileError { cat("refusing to hash symlink in pinned package: ", it->path().string()) };
        if (lec) throw CompileError { cat("cannot inspect ", it->path().string(), ": ", lec.message()) };
        if (it->is_directory(lec)) {
            if (it->path().filename() == ".git") it.disable_recursion_pending();
            continue;
        }
        if (!it->is_regular_file(lec)) continue;
        auto rel = filesystem::relative(it->path(), root, lec).generic_string();
        if (lec) throw CompileError { cat("cannot compute relative path in ", dir, ": ", lec.message()) };
        files.push_back(std::move(rel));
    }
    if (ec) throw CompileError { cat("cannot traverse pinned package directory ", dir, ": ", ec.message()) };
    sort(files.begin(), files.end());
    string manifest;
    for (auto &rel : files) {
        string body;
        if (!LoadFile(cat(dir, rel), body))
            throw CompileError { cat("cannot read file while hashing pinned package: ", dir, rel) };
        Append(manifest, rel, '\0', body.size(), '\0',
               Sha256BytesHex((const uint8_t *)body.data(), body.size()), "\n");
    }
    return Sha256BytesHex((const uint8_t *)manifest.data(), manifest.size());
}

inline string ForwardSlashes(string path) {
    for (auto &c : path) if (c == '\\') c = '/';
    return path;
}

// `dir` canonicalized & absolute (`CP-162` GI-14 `weakly_canonical`), with forward slashes and one trailing slash.
// A path as the compiler names a file, absolute with forward slashes and
// no `.` or `..` components, and the key two spellings of one file share:
// the same, in lower case on Windows, whose file names are not case
// sensitive.
inline string CanonicalPath(const string &path) {
    return ForwardSlashes(AbsolutePath(path));
}
inline string PathKey(const string &path) {
    auto key = CanonicalPath(path);
    #ifdef _WIN32
        for (auto &c : key) c = (char)tolower((uint8_t)c);
    #endif
    return key;
}
inline string PackageDir(const string &dir) {
    const string d = dir.empty() ? string(".") : dir;
    std::error_code ec;
    auto p = filesystem::absolute(filesystem::path(d), ec);
    auto wc = ec ? filesystem::path(AbsolutePath(d)) : filesystem::weakly_canonical(p, ec);
    auto abs = ForwardSlashes(ec ? AbsolutePath(d) : wc.generic_string());
    while (abs.size() > 1 && abs.back() == '/') abs.pop_back();
    return abs + "/";
}

inline bool IsAbsoluteSource(const string &text) {
    return (!text.empty() && (text[0] == '/' || text[0] == '\\')) ||
           (text.size() > 1 && text[1] == ':');
}

inline bool IsPathSource(const string &text) {
    return text == "." || text == ".." || text.rfind("./", 0) == 0 || text.rfind("../", 0) == 0 ||
           text.rfind(".\\", 0) == 0 || text.rfind("..\\", 0) == 0 || IsAbsoluteSource(text);
}

// Reads a source as written in a file in `fromdir`. A path is resolved from
// there; a git source is `host/owner/repo@ref`, `owner/repo@ref` for
// GitHub, or any URL git takes with `@ref` behind it. Throws for a shape
// that is neither.
inline PackageSource ParsePackageSource(const string &rawtext, const string &fromdir) {
    PackageSource s;
    s.text = rawtext;
    string text = rawtext;
    if (auto hp = text.find("#sha256:"); hp != string::npos) {
        s.sha256 = text.substr(hp + 8);
        for (auto &c : s.sha256) c = (char)tolower((unsigned char)c);
        if (s.sha256.size() != 64 ||
            s.sha256.find_first_not_of("0123456789abcdef") != string::npos)
            throw CompileError { cat("invalid #sha256: pin in package source ", rawtext,
                                     " (expected 64 hex digits)") };
        text.resize(hp);
    }
    if (text.empty()) throw CompileError { "a package source is a path or a git repository" };
    if (IsPathSource(text)) {
        s.ispath = true;
        s.dir = PackageDir(IsAbsoluteSource(text) ? text : cat(fromdir, text));
        return s;
    }
    auto at = text.rfind('@');
    // A `user@host:` prefix is part of the URL, not the ref.
    if (at == string::npos || at == 0 || text.find(':', at) != string::npos)
        throw CompileError { cat("the git source ", text, " needs a ref: host/owner/repo@tag, "
                                 "@branch or @commit") };
    s.ref = text.substr(at + 1);
    auto repo = text.substr(0, at);
    if (repo.find("://") != string::npos || repo.find('@') != string::npos) {
        s.url = repo;
    } else {
        auto slashes = (int)std::count(repo.begin(), repo.end(), '/');
        if (slashes == 1) s.url = cat("https://github.com/", repo);
        else if (slashes >= 2) s.url = cat("https://", repo);
        else throw CompileError { cat("the git source ", text, " is not owner/repo@ref, "
                                      "host/owner/repo@ref or a URL") };
    }
    if (s.ref.empty() || s.url.empty())
        throw CompileError { cat("the git source ", text, " needs a repository and a ref") };
    if (s.url[0] == '-' || s.ref[0] == '-')
        throw CompileError { cat("the git source ", text, " has a repository or ref starting "
                                 "with '-', which git would take for an option") };
    // No git ref starts with '.', and the ref names a directory in the cache.
    if (s.ref[0] == '.')
        throw CompileError { cat("the git source ", text, " has a ref starting with '.', "
                                 "which no tag, branch or commit does") };
    return s;
}

// Whether two sources name the same place: the same directory, or the same
// repository (refs aside), with matching `#sha256:` content-hash pin (no silent pin stripping).
inline bool SameSource(const PackageSource &a, const PackageSource &b) {
    if (a.ispath != b.ispath) return false;
    if (a.sha256 != b.sha256) return false;
    return a.ispath ? PathKey(a.dir) == PathKey(b.dir) : a.url == b.url;
}

// --- fetching ------------------------------------------------------------

// `goose fetch --update`: refs that are not commits are fetched again.
inline bool package_update = false;
// `--offline`: nothing is fetched; a package whose checkout is not in the
// cache is an error at its import, which `goose fetch` resolves.
inline bool package_nofetch = false;

inline bool IsCommitHash(const string &ref) {
    if (ref.size() < 7 || ref.size() > 40) return false;
    for (auto c : ref) if (!isxdigit((unsigned char)c)) return false;
    return true;
}

// Where a git source is checked out: GOOSE_HOME/pkg/<host>/<owner>/<repo>/
// <ref> for the usual repository URL, and for any other URL (a file:// one,
// a deeper path) GOOSE_HOME/pkg/<repo>-<hash of the URL>/<ref>, which keeps
// the path short where Windows limits it. A commit is named by its first
// twelve digits.
inline string GitCacheKey(const PackageSource &s) {
    auto key = s.url;
    if (auto p = key.find("://"); p != string::npos) key = key.substr(p + 3);
    while (!key.empty() && key.back() == '/') key.pop_back();
    if (key.size() > 4 && key.compare(key.size() - 4, 4, ".git") == 0) key.resize(key.size() - 4);
    auto safe = true;
    for (auto c : key)
        if (!(isalnum((unsigned char)c) || c == '.' || c == '_' || c == '-' || c == '/')) safe = false;
    // A . or .. component would place the checkout outside pkg/.
    auto components = cat("/", key, "/");
    if (components.find("/./") != string::npos || components.find("/../") != string::npos)
        safe = false;
    if (!safe || std::count(key.begin(), key.end(), '/') != 2 || key[0] == '/') {
        auto repo = key.substr(key.find_last_of('/') + 1);
        for (auto &c : repo) if (!(isalnum((unsigned char)c) || c == '.' || c == '_' || c == '-')) c = '_';
        key = cat(repo.empty() ? "repo" : repo, "-", Hex8(s.url));
    }
    string pin_suf = s.sha256.empty() ? string() : cat("~sha256~", s.sha256.substr(0, 16));
    if (IsCommitHash(s.ref)) return cat(key, "/", s.ref.substr(0, 12), pin_suf);
    // Keep ordinary version tags readable. Escape separators, underscores
    // (ambiguous in older caches), case distinctions and reserved suffixes
    // so refs and the fetcher's own files never share a name.
    string ref;
    const char *hex = "0123456789abcdef";
    for (size_t i = 0; i < s.ref.size(); i++) {
        auto c = (unsigned char)s.ref[i];
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
            (c == '.' && i + 1 < s.ref.size() && s.ref.compare(i, string::npos, ".tmp") &&
             s.ref.compare(i, string::npos, ".lock"))) {
            ref += (char)c;
        } else {
            ref += '~';
            ref += hex[c >> 4];
            ref += hex[c & 15];
        }
    }
    return cat(key, "/", ref, pin_suf);
}

inline string GitCacheDir(const PackageSource &s) {
    return cat(GooseHome(), "/pkg/", GitCacheKey(s));
}

// Reads the package's sidecar, `<name>.build` beside its entry, if there is
// one: the C it compiles, where to find headers, what to define and
// link, or the CMake target to build; the directories that are none of its
// own; and for the program its executable's name. Lists take a _windows,
// _linux or _macos suffix for a platform's own part. Paths are relative to
// the package root.
inline void LoadSidecar(Package &pkg, bool isprogram, const string &target_os = "") {
    pkg.sidecar = cat(pkg.root, pkg.name, ".build");
    auto bf = LoadBuildFile(pkg.sidecar, pkg.hassidecar);
    if (!pkg.hassidecar) return;
    const char *lists[] = { "c_sources", "c_include", "c_headers", "c_defines", "c_flags_cc",
                            "c_flags_msvc", "c_libs", "dylibs" };
    vector<string> known = { "cmake_target", "cmake_options", "main_thread_only", "exclude" };
    for (auto key : lists)
        for (auto suffix : { "", "_windows", "_linux", "_macos" }) known.push_back(cat(key, suffix));
    if (isprogram) known.push_back("output");
    bf.CheckKeys(known);
    string plat;
    if (!target_os.empty()) {
        plat = cat("_", target_os);
    } else {
        #ifdef _WIN32
            plat = "_windows";
        #elif defined(__APPLE__)
            plat = "_macos";
        #else
            plat = "_linux";
        #endif
    }
    const char *platform = plat.c_str();
    auto list = [&](const char *key, bool paths) {
        auto v = bf.Strings(key);
        for (auto &e : bf.Strings(cat(key, platform))) v.push_back(e);
        if (paths)
            for (auto &e : v)
                if (!IsAbsoluteSource(e)) e = ForwardSlashes(AbsolutePath(cat(pkg.root, e)));
        return v;
    };
    pkg.csources = list("c_sources", true);
    pkg.cincludes = list("c_include", true);
    pkg.cheaders = list("c_headers", true);
    pkg.cdefines = list("c_defines", false);
    pkg.cflags_cc = list("c_flags_cc", false);
    pkg.cflags_msvc = list("c_flags_msvc", false);
    pkg.clibs = list("c_libs", false);
    pkg.cmake_target = bf.Str("cmake_target");
    pkg.cmake_options = bf.Strings("cmake_options");
    pkg.main_thread_only = bf.Bool("main_thread_only");
    for (auto &e : bf.Strings("exclude")) pkg.exclude.push_back(PackageDir(cat(pkg.root, e)));
    if (isprogram) pkg.output = bf.Str("output");
    // dylibs maps a name the source's extern blocks use to the spelling
    // to open on every platform, and the suffixed lists on one; the
    // generated C carries all of them, the runtime picking its own. A name
    // no block declares is refused once every block is known (ParseProgram).
    for (auto suffix : { "", "_windows", "_linux", "_macos" }) {
        auto key = cat("dylibs", suffix);
        for (auto &e : bf.Strings(key)) {
            auto eq = e.find('=');
            if (eq == string::npos || eq == 0 || eq + 1 == e.size())
                throw CompileError { cat(pkg.sidecar, ": ", key, " entry \"", e,
                                         "\" is written name=spelling") };
            auto name = e.substr(0, eq), spelling = e.substr(eq + 1);
            auto it = std::find_if(pkg.dylibs.begin(), pkg.dylibs.end(),
                                   [&](auto &d) { return d.name == name; });
            if (it == pkg.dylibs.end()) it = pkg.dylibs.insert(it, DylibSpelling { name });
            auto &slot = *suffix ? it->On(suffix) : it->any;
            if (!slot.empty())
                throw CompileError { cat(pkg.sidecar, ": ", key, " maps ", name, " twice") };
            slot = spelling;
        }
    }
    if (!pkg.csources.empty() && !pkg.cmake_target.empty())
        throw CompileError { cat(pkg.sidecar, ": a package has either c_sources or a cmake_target") };
}

// Removes a directory tree. A git checkout holds read-only files, which
// Windows will not delete until they are writable.
inline void RemoveTree(const string &path) {
    std::error_code ec;
    filesystem::path p(path);
    if (!filesystem::exists(p, ec)) return;
    #ifdef _WIN32
        for (filesystem::recursive_directory_iterator it(p, ec), end; !ec && it != end;
             it.increment(ec)) {
            std::error_code pec;
            filesystem::permissions(it->path(), filesystem::perms::owner_write,
                                    filesystem::perm_options::add, pec);
        }
    #endif
    filesystem::remove_all(p, ec);
}

// What a terminal shows of `output`, where a carriage return alone starts
// the line over: the last of each line's redraws, as git prints progress.
inline string AsShown(const string &output) {
    string shown;
    for (size_t i = 0; i < output.size();) {
        auto end = output.find('\n', i);
        if (end == string::npos) end = output.size();
        auto line = output.substr(i, end - i);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        Append(shown, line.substr(line.find_last_of('\r') + 1), end < output.size() ? "\n" : "");
        i = end + 1;
    }
    return shown;
}

// Runs git with `args`, hardened against pre-pin repository RCE vectors (`53B-SEC-SUPPLY-HARDEN`:
// disables fsmonitor, hooks, symlinks, ext:: protocol, and autocrlf).
inline void RunGit(const string &git, const vector<string> &args) {
    vector<string> argv = {
        git,
        "-c", "core.longpaths=true",
        "-c", "advice.detachedHead=false",
        "-c", "core.fsmonitor=false",
        "-c", "core.hooksPath=/dev/null",
        "-c", "core.symlinks=false",
        "-c", "protocol.ext.allow=never",
        "-c", "core.autocrlf=false",
    };
    for (auto &a : args) argv.push_back(a);
    auto r = RunProcess(argv);
    if (r.started && r.code == 0) return;
    throw CompileError { cat(CommandLineText(argv), "\n", AsShown(r.output)) };
}

// Inspects `.gitmodules` (if present) before initializing submodules: parses `url` and `path`
// keys strictly, allowlisting only `https://` URLs (rejects `ext::`, `file://`, `ssh://`, `fd::`,
// relative `../`, option injection `-...`, and unsafe `path` entries) (`53B-SEC-SUPPLY-HARDEN`).
inline void ValidateGitmodulesSafe(const string &repo_dir) {
    string gm;
    auto gm_path = cat(repo_dir, "/.gitmodules");
    if (!PathExists(gm_path)) return;
    if (!LoadFile(gm_path, gm))
        throw CompileError { cat("cannot read .gitmodules in ", repo_dir) };
    auto trim_ws = [](string s) {
        size_t a = 0, b = s.size();
        while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) a++;
        while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) b--;
        return s.substr(a, b - a);
    };
    for (size_t pos = 0; pos < gm.size();) {
        auto nl = gm.find('\n', pos);
        if (nl == string::npos) nl = gm.size();
        auto line = trim_ws(gm.substr(pos, nl - pos));
        pos = nl + 1;
        if (line.empty() || line[0] == '#' || line[0] == ';') continue;
        if (line[0] == '[') {
            auto rb = line.find(']');
            if (rb == string::npos) continue;
            line = trim_ws(line.substr(rb + 1));
            if (line.empty() || line[0] == '#' || line[0] == ';') continue;
        }
        auto eq = line.find('=');
        if (eq == string::npos) continue;
        auto key = trim_ws(line.substr(0, eq));
        for (auto &c : key) c = (char)tolower((unsigned char)c);
        auto val = trim_ws(line.substr(eq + 1));
        if (val.size() >= 2 && ((val.front() == '"' && val.back() == '"') ||
                                (val.front() == '\'' && val.back() == '\''))) {
            val = val.substr(1, val.size() - 2);
        }
        if (key == "url") {
            string low = val;
            for (auto &c : low) c = (char)tolower((unsigned char)c);
            if (low.rfind("https://", 0) != 0 || low.size() <= 8 || val[0] == '-') {
                throw CompileError { cat("unsafe submodule URL in ", gm_path, ": ", val,
                                         " (only https:// submodule URLs are permitted)") };
            }
        } else if (key == "path") {
            string norm = val;
            for (auto &c : norm) if (c == '\\') c = '/';
            bool bad = norm.empty() || norm[0] == '/' || norm[0] == '-' ||
                       norm.find(':') != string::npos;
            if (!bad) {
                for (size_t sp = 0; sp < norm.size();) {
                    auto sl = norm.find('/', sp);
                    if (sl == string::npos) sl = norm.size();
                    auto seg = norm.substr(sp, sl - sp);
                    if (seg == "..") { bad = true; break; }
                    sp = sl + 1;
                }
            }
            if (bad) {
                throw CompileError { cat("unsafe submodule path in ", gm_path, ": ", val) };
            }
        }
    }
}

// BFS shortest import-path witness from root package `0` to `target_pkg` over `Package::required`.
inline string FormatPackageConflictWitness(const vector<Package> &pkgs, int target_pkg) {
    if (pkgs.empty() || target_pkg < 0 || target_pkg >= (int)pkgs.size()) return "";
    vector<int> parent(pkgs.size(), -2);
    vector<int> q;
    q.push_back(0);
    parent[0] = -1;
    for (size_t qi = 0; qi < q.size(); qi++) {
        int u = q[qi];
        if (u == target_pkg) break;
        for (int v : pkgs[u].required) {
            if (v >= 0 && v < (int)pkgs.size() && parent[v] == -2) {
                parent[v] = u;
                q.push_back(v);
            }
        }
    }
    if (parent[target_pkg] == -2) return "";
    vector<int> chain;
    for (int cur = target_pkg; cur >= 0; cur = parent[cur]) chain.push_back(cur);
    std::reverse(chain.begin(), chain.end());
    string out = " [import path: ";
    for (size_t i = 0; i < chain.size(); i++) {
        if (i > 0) out += " -> ";
        out += pkgs[chain[i]].name;
    }
    out += "]";
    return out;
}

// The checkout of the git source `s` for the package `name`, fetched into
// the cache if it is not there (or, for a tag or branch, when --update asks
// for it again): a shallow clone at the ref, with its submodules, or a
// fetch of the one commit. An interrupted fetch leaves a .tmp directory,
// never a half checkout under the name, and an update clones anew and swaps
// the new checkout in, so that a build running meanwhile, which takes no
// lock, uses the old checkout whole. A lock beside it keeps concurrent
// fetches from removing or writing each other's temporary checkout.
inline string FetchPackage(const PackageSource &s, const string &name) {
    auto dir = GitCacheDir(s);
    std::error_code ec;
    auto have = filesystem::is_directory(filesystem::path(dir), ec);
    if (!have && package_nofetch)
        throw CompileError { cat("the package ", name, " from ", s.text, " is not fetched, and "
                                 "--offline fetches nothing: `goose fetch` fetches it") };
    auto update = have && package_update && !IsCommitHash(s.ref) && !package_nofetch;
    if (!have || update) {
        auto parent = filesystem::path(dir).parent_path();
        filesystem::create_directories(parent, ec);
        if (ec) throw CompileError { cat("cannot create ", parent.string(), ": ", ec.message()) };
        // The lock stays outside both the temporary and final checkout, so
        // cleanup and publication never remove a lock another process holds.
        FileLock lock(dir + ".lock", cat("waiting for another goose fetching the package ", name));
        have = filesystem::is_directory(filesystem::path(dir), ec);
        update = have && package_update && !IsCommitHash(s.ref);
        if (have && !update) return dir + "/";
        auto git = FindOnPath("git");
        if (git.empty())
            throw CompileError { cat("cannot find `git` on PATH, needed to fetch the package ", name,
                                     " from ", s.text, ". Install git, or clone that repository "
                                     "yourself and declare it as\n    import ", name,
                                     " from \"<the directory>\";") };
        ProgressStep step(cat(update ? "updating" : "fetching", " the package ", name, " from ", s.text),
                          true);
        // Quiet, but for the progress a live line can show.
        auto progress = ProgressLive() ? "--progress" : "--no-progress";
        try {
            // 53B-SEC-SUPPLY-HARDEN: Always clone into isolated `dir.tmp` (even on `--update`!)
            // with `submodule.recurse=false`, validate `.gitmodules` (https-only), sync & init
            // submodules safely, and atomically swap into place.
            auto tmp = dir + ".tmp";
            RemoveTree(tmp);
            try {
                if (IsCommitHash(s.ref)) {
                    RunGit(git, { "init", "-q", tmp });
                    RunGit(git, { "-C", tmp, "fetch", "-q", progress, "--depth", "1", "--",
                                  s.url, s.ref });
                    RunGit(git, { "-C", tmp, "checkout", "-q", "--detach", "FETCH_HEAD" });
                } else {
                    RunGit(git, { "-c", "submodule.recurse=false", "clone", "-q", progress,
                                  "--depth", "1", "--branch", s.ref, "--", s.url, tmp });
                }
                if (PathExists(cat(tmp, "/.gitmodules"))) {
                    ValidateGitmodulesSafe(tmp);
                    RunGit(git, { "-C", tmp, "-c", "protocol.allow=never",
                                  "-c", "protocol.https.allow=always", "submodule",
                                  "update", "-q", "--init", "--recursive", "--depth", "1" });
                }
                if (!s.sha256.empty()) {
                    auto actual = HashPackageDirSha256(cat(tmp, "/"));
                    if (actual != s.sha256)
                        throw CompileError { cat("package ", name, " content hash mismatch before cache publish:\n"
                                                 "  expected sha256:", s.sha256, "\n  actual   sha256:", actual) };
                }
            } catch (CompileError &) {
                RemoveTree(tmp);
                throw;
            }
            // shortcut: between the two renames of a swap a build that already saw the
            // old checkout finds none; renameat2(RENAME_EXCHANGE) would close it where it exists.
            auto old = dir + ".old";
            if (update) {
                RemoveTree(old);
                ec = RenamePath(dir, old);
                if (ec)
                    throw CompileError { cat("cannot move ", dir, " to ", old, ": ", ec.message()) };
            }
            ec = RenamePath(tmp, dir);
            if (ec)
                throw CompileError { cat("cannot move ", tmp, " to ", dir, ": ", ec.message()) };
            if (update) RemoveTree(old);
        } catch (CompileError &e) {
            throw CompileError { cat("cannot fetch the package ", name, " from ", s.text, ":\n",
                                     e.msg) };
        }
    }
    return dir + "/";
}

// The root directory of the package `name` from `source`: the directory
// itself for a path, the checkout in the cache for a git source; either
// must hold `<name>.goose`.
inline string PackageRoot(const PackageSource &source, const string &name) {
    string dir;
    if (source.ispath) {
        std::error_code ec;
        if (!filesystem::is_directory(filesystem::path(source.dir), ec))
            throw CompileError { cat("the package ", name, "'s source ", source.text,
                                     " is not a directory (", source.dir, ")") };
        dir = source.dir;
    } else {
        dir = FetchPackage(source, name);
    }
    if (!PathExists(cat(dir, name, ".goose")))
        throw CompileError { cat("the package ", name, " at ", dir, " has no ", name, ".goose") };
    if (!source.sha256.empty()) {
        auto actual = HashPackageDirSha256(dir);
        if (actual != source.sha256)
            throw CompileError { cat("package ", name, " content hash mismatch:\n  expected sha256:",
                                     source.sha256, "\n  actual   sha256:", actual) };
    }
    return dir;
}

// The source as the root file in `rootdir` would write it, for the error
// that tells the root what to add: a path relative to there where that can
// be said, else as it is.
inline string SourceForRoot(const PackageSource &source, const string &rootdir) {
    if (!source.ispath) return source.text;
    auto rel = ForwardSlashes(RelativeTo(source.dir.substr(0, source.dir.size() - 1),
                                         PackageDir(rootdir.empty() ? string(".") : rootdir)));
    if (rel == source.dir.substr(0, source.dir.size() - 1)) return rel;   // No relative form.
    if (rel.rfind("../", 0) != 0 && rel.rfind("./", 0) != 0) rel = cat("./", rel);
    return rel;
}

}  // namespace goose
