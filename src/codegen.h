// Goose compiler — C code generation. Consumes the optimized specialization
// bodies (FnSpec::body) plus globals and emits one self-contained C file (the
// runtime files from src/runtime/ are prepended by the driver).
//
// Representation (Appendix C; §10.3's hidden-stack-argument strategy):
// * Fixed-size types become packed C types (#pragma pack(1)): scalars, packed
//   structs, fixed/limited arrays wrapped in structs, fixed-mode ADTs as
//   tag + union, references as pointers, slices as { data, len }. Large
//   fixed locals/temporaries keep that layout on scoped data stacks, and
//   internal calls pass private copies by pointer and return via out-pointers.
// * Variable values ("bytes" values) are self-describing byte images on a
//   data stack, held as a uint8_t* to the value start. A resizable value is
//   a header in the owning frame (gs_rhdr: element base + count, C.2) -- or a
//   frame object, the C struct of a resizable-tailed struct's fixed fields
//   with the tail's header last -- plus the elements on a data stack: growth
//   bumps the stack top and the header's count; the base pointer never moves.
// * References to resizable-class values are fat (gs_rref: header + stack);
//   references with reusable-pool provenance additionally carry the hidden
//   freelist (gs_pref). Which form a parameter uses comes from the
//   specialization's RootArg info, not the type.
// * Stack assignment (§10.3) is fully dynamic: every stack-using function
//   takes a hidden `int64_t gs_sp` argument, its nonfixed locals/temps use
//   gs_stks[gs_sp + k] with per-function constant k, and callees get
//   gs_sp + <locals in use>. §10.3 explicitly permits this strategy. Globals
//   own dedicated stacks outside the sp-indexed block, so thread programs
//   (which get a fresh block) share all generated functions.
// * Nonfixed return values are constructed directly at a destination stack
//   passed as a hidden gs_stack* argument (guaranteed in-place, §4.3/§7.3);
//   the C function returns nothing for them. `v.append(f())` calls f at v's
//   top and then slides the result's 8-byte length header out (see EmitCall).
// * `return ... from` (§7.9) signals through one thread-local discriminant,
//   gs_rf, plus per-target thread-local channels for the in-flight fixed
//   values (nonfixed ones are built on the target's destination stack,
//   recorded thread-locally at target entry, and moved to where that
//   destination started if the unwound calls had built there first). gs_rf
//   is zero except between a `return ... from` and the catch in its target
//   frame, so only those two points write it: every other exit of a
//   propagating function leaves it alone, and a call on a propagation path
//   costs one load and a never-taken branch.
//
// Scope exits restore data-stack watermarks: every nonfixed local's own base
// pointer doubles as the watermark to restore, so exits (fallthrough, break,
// continue, return, propagate) emit `stack->top = base;` runs in reverse
// declaration order.
//
// This file holds the CodeGen class -- its state, the small utilities, and
// the driver -- with its members declared in the order they are defined
// across codegen_types.h, codegen_frames.h, codegen_values.h,
// codegen_construct.h, codegen_stmts.h, codegen_calls.h, codegen_builtins.h,
// codegen_render.h, codegen_emit.h and codegen_merge.h; the per-node CgX /
// CgAny / CgStmt overrides are codegen_nodes.h.
#pragma once
#include "codegen_deadloops.h"
#include "runtime_filter.h"
#include "type_queries.h"

namespace goose {

// Where a value goes: nowhere (evaluated for effect), into the C lvalue `s`,
// or constructed at the top of the data stack `s`. `t` is the wanted type
// where the receiver knows it; `lenlv` is set for stack destinations of
// resizable class: elements go to the stack, and the construction assigns
// the element count (or the whole frame object) to it. A `pool` lvalue is a
// gs_pref, which a construct's value choosing among pools reaches as each
// branch's pool reference (GenPrefVal).
// DK_BRANCH is where an inlined bool call in a condition delivers its value
// (CodeGen::GenBranch): a branch to label s where the value is `when`,
// leaving the scopes down to `exitscope` on the way, and on through the
// call where it is not.
// A `fresh` lvalue is storage nothing else can read or write until the value
// is complete there: a temporary, a variable being declared, or the result
// out-pointer of a PtrAbi result, which callers only ever point at such
// storage. A PtrAbi result is written straight into a fresh destination,
// piece by piece (EmitSpecCall, GenNormalReturn); any other goes through a
// temporary and is copied over once the call is done, as §7.3 has it.
enum DstKind { DK_DISCARD, DK_LVALUE, DK_STACK, DK_BRANCH };
struct Dst {
    DstKind k = DK_DISCARD;
    string s;
    TypeExpr *t = nullptr;
    string lenlv;
    bool pool = false;
    bool when = false;
    int exitscope = -1;
    bool fresh = false;
};

// What a relative store knows of the reference it encodes beyond its type:
// that it is a plain `T&`, never null (CodeGen::RelValue), and that no target
// can lie at the slot's own address, where a self-relative optional slot's
// offset would read as null (CodeGen::RelSlotApart). It is declared outside
// CodeGen because CodeGen's member functions take it as a defaulted argument,
// and clang and gcc reject a default argument of a nested class with member
// initializers before the enclosing class is complete.
struct RelFacts {
    bool nonnull = false;
    bool apart = false;
};

struct CodeGen {
    Ast &ast;
    struct WorkerBail {};
    struct WorkerTag {};
    bool is_worker = false;
    vector<string> *used_log = nullptr;
    void BailIfWorker() const { if (is_worker) throw WorkerBail {}; }

    int PtrBytes() const { return ast.target.ptr_bits == 32 ? 4 : 8; }
    bool IsWasmTarget() const { return ast.target.arch == "wasm32" || ast.target.arch == "wasm64"; }

    // Output sections, concatenated by Run() in this order (after the
    // driver-prepended runtime): predefs go before the runtime paste.
    string predefs;
    string tdecls;      // Packed typedefs.
    string pdata;       // Packed static data (string literals).
    string data;        // Queues, long-distance return channels, globals.
    // The members of gs_globals_t, the program instance's globals (§11.1):
    // every global that is not read-only static data, with the dedicated
    // stacks of the resizable ones. Accessed through GS_GL, main's static
    // instance directly or a worker's through the thread-local gs_gl.
    string gblock;
    // The globals a thread program uses, in declaration order: what a spawn
    // copies into the worker's instance (EmitThreadSpawn, EnsureThreadThunk).
    unordered_map<FnSpec *, vector<VarDef *>> threadglobals;
    vector<VarDef *> &ThreadGlobals(FnSpec *entry);
    string protos;
    // Extern fns called by live code, in the order their first call is
    // emitted: the prototypes follow it, and a set of pointers would put
    // them in heap-address order, which differs from run to run.
    vector<FnSpec *> usedexterns;
    bool slim_ext = false;
    string emitted_runtime_ext;
    // A used extern bound from a shared library (§7.10, the block form) is
    // called through a pointer the runtime fills at start: named by the
    // spec's place among the used externs and its symbol, which is stable
    // across runs and distinct per declaration.
    string DlSlot(FnSpec *sp) {
        auto it = std::find(usedexterns.begin(), usedexterns.end(), sp);
        assert(it != usedexterns.end() && !sp->sf->dylib.empty());
        return cat("gs_dl", it - usedexterns.begin(), "_", sp->sf->cname);
    }
    // The function a call goes through to reach the pointer (ExternProto).
    string DlCall(FnSpec *sp) { return cat(DlSlot(sp), "_call"); }
    // The library a dynamic extern binds from, with the spelling each
    // platform opens: the sidecars' (§7.10), the program's over the
    // package's for a platform either says anything about, and empty where
    // neither does, which leaves the runtime its derived spelling.
    DylibSpelling DlSpelling(FnSpec *sp) {
        DylibSpelling r { sp->sf->dylib };
        auto pkg = ast.filepkg[sp->sf->line.fileidx];
        for (auto p : { pkg, 0 }) {
            for (auto &d : ast.packages[p].dylibs) {
                if (d.name != r.name) continue;
                for (auto plat : { "_windows", "_macos", "_linux" }) {
                    auto &s = d.On(plat).empty() ? d.any : d.On(plat);
                    if (!s.empty()) r.On(plat) = s;
                }
            }
        }
        return r;
    }
    static bool SameDylib(const DylibSpelling &a, const DylibSpelling &b) {
        return a.name == b.name && a.onwindows == b.onwindows &&
               a.onmacos == b.onmacos && a.onlinux == b.onlinux;
    }
    // The libraries the used externs bind from, each spelling once, in the
    // order their first declaration comes in the program (file order, then
    // source order).
    vector<DylibSpelling> DlLibs() {
        vector<pair<Line, DylibSpelling>> firsts;
        for (auto sp : usedexterns) {
            if (sp->sf->dylib.empty()) continue;
            auto l = sp->sf->line;
            auto d = DlSpelling(sp);
            auto it = std::find_if(firsts.begin(), firsts.end(),
                                   [&](auto &f) { return SameDylib(f.second, d); });
            if (it == firsts.end()) firsts.emplace_back(l, d);
            else if (pair(l.fileidx, l.line) < pair(it->first.fileidx, it->first.line))
                it->first = l;
        }
        std::stable_sort(firsts.begin(), firsts.end(), [](auto &a, auto &b) {
            return pair(a.first.fileidx, a.first.line) < pair(b.first.fileidx, b.first.line);
        });
        vector<DylibSpelling> libs;
        for (auto &f : firsts) libs.push_back(f.second);
        return libs;
    }
    // What gs_program_init's bind call counted, which the tables that
    // Finish writes must agree with: every function is emitted by then.
    size_t dlbinds = 0;
    string code;        // Function bodies, size/eq helpers, thunks, main.
    string exportprotos;
    bool usesthreads = false;
    bool usespar = false;       // A par for forks: the runtime's pool (GS_NEED_PAR).
    bool library = false;
    bool sharedlibrary = false;
    bool flat_c_abi = false;
    string symbol_prefix;
    const unordered_set<FnSpec *> *checkfree_exports = nullptr;
    int64_t mainstacks_count = 0;
    bool multitu = false;
    // Measurement only, and unsound: emit the whole `return ... from`
    // machinery but none of the post-call discriminant checks, so a program
    // that never takes a long-distance return still prints the right answer
    // and the checks' cost can be priced (--unsafe-no-rf-check).
    bool norfcheck = false;
    // Testing only: leave out none of the copies a PtrAbi value takes
    // (--no-copy-elision). No destination is fresh (FreshLv), and no
    // argument is handed over (MovableArg, DiesAtCall) or lent (StableArg),
    // so every call works on copies of its own, as the language describes
    // it. The same program built both ways must print the same thing, which
    // test/copy_elision.py checks on programs it generates.
    bool noelide = false;
    // Only opt-in split or sharded multi-TU native builds use external C linkage.
    bool splitbuild = false;
    const char *FnLinkage() const { return (multitu || splitbuild) ? "" : "static "; }
    const char *DataLinkage() const { return splitbuild ? "GS_PROGRAM_SHARED " : "static "; }
    void StaticData(string &section, const string &decl, const string &init) {
        if (splitbuild)
            Append(section, "#ifdef GS_SPLIT_OWNER\n", decl, " = ", init,
                   ";\n#else\nextern ", decl, ";\n#endif\n");
        else
            Append(section, "static ", decl, " = ", init, ";\n");
    }

    // -g: every line of a function's C is preceded by a #line naming
    // the Goose statement it came from, so a debugger shows and steps the
    // Goose source. One directive per C line, not per statement: after
    // `#line N` the next C lines would count on as N+1, N+2. A function
    // ends with LINE_RESET, which ResetLines turns into a #line back to
    // the C file itself, so what follows is not charged to Goose; and
    // ResetLines repeats a #line before any line put in after L wrote it.
    bool linedirs = false;
    Line srcline;                        // The statement being emitted; line 0 = none.
    map<string, string> linefiles;       // file name -> its #line file literal.
    static constexpr const char *LINE_RESET = "#line @@gs_reset";
    // And a debug map beside the C (codegen_debugmap.h): what a debugger
    // cannot learn from the C's own debug information, the Goose names and
    // types of functions, locals and fields, and where each local is in
    // scope. A local's scope ends with the innermost block around its
    // declaration, which blockends keeps the last lines of.
    vector<int> blockends;
    unordered_map<const VarDef *, int> scopeends;
    // Each function's C name and JSON object; MergeSpecs drops the copies
    // it merges away, so every entry names a function in the C.
    vector<pair<string, string>> mapfns;
    map<string, string> maptypes;        // A struct's or enum's Goose name -> its JSON members.
    unordered_map<string, string> mapcnames;   // Goose name -> C name, as NameCT makes them.
    void MapFunction(FnSpec *sp, const string &cname);
    void MapType(TypeExpr *t);
    string DebugMap();

    string AbsPath(const string &f) const {   // Absolute and normalized, with forward slashes.
        std::error_code ec;
        auto abs = filesystem::absolute(filesystem::path(f), ec);
        return ec ? f : abs.lexically_normal().generic_string();
    }
    // 53C-ABI-REPRO-DETERMINISM: Workspace- and build-dir-independent path for `#line`, `FileRef` `.rodata`,
    // and `common.h` headers (keeps `.goose` suffix & exact basename for `line_directives.py` & panic UX).
    string ReproPath(const string &raw, int fileidx = -1) const {
        if (raw.empty() || raw == "?" || raw[0] == '<') return raw;
        auto norm_s = [](const string &p) {
            string s = p;
            for (char &ch : s) if (ch == '\\') ch = '/';
            return s;
        };
        auto strip_prefix = [](const string &full, const string &pref, string &rel_out) -> bool {
            if (pref.empty()) return false;
            string p = pref;
            if (p.back() != '/') p.push_back('/');
            if (full.size() <= p.size()) return false;
            for (size_t i = 0; i < p.size(); i++) {
                char a = full[i], b = p[i];
                #ifdef _WIN32
                    a = (char)tolower((unsigned char)a);
                    b = (char)tolower((unsigned char)b);
                #endif
                if (a != b) return false;
            }
            rel_out = full.substr(p.size());
            return true;
        };
        auto canon_path = [](const string &p) -> string {
            std::error_code ec;
            auto cp = filesystem::weakly_canonical(filesystem::path(p), ec);
            if (!ec) return cp.generic_string();
            return {};
        };
        string raw_norm = norm_s(raw);
        bool is_abs = (!raw_norm.empty() && raw_norm[0] == '/') ||
                      (raw_norm.size() >= 2 && isalpha((unsigned char)raw_norm[0]) && raw_norm[1] == ':');
        string full = AbsPath(raw);
        string full_canon = canon_path(full);
        auto match_root = [&](const string &root_dir, string &rel_out) -> bool {
            if (root_dir.empty()) return false;
            if (strip_prefix(full, AbsPath(root_dir), rel_out)) return true;
            if (!full_canon.empty()) {
                auto rc = canon_path(root_dir);
                if (!rc.empty() && strip_prefix(full_canon, rc, rel_out)) return true;
            }
            return false;
        };
        auto try_pkg = [&](int pkg, string &out, size_t &root_len) -> bool {
            if (pkg < 0 || pkg >= (int)ast.packages.size()) return false;
            auto &pk = ast.packages[pkg];
            if (pk.root.empty()) return false;
            string rel;
            if (!match_root(pk.root, rel)) return false;
            root_len = pk.root.size();
            if (pk.stdlib) out = cat("stdlib/", rel);
            else if (pkg > 0 && !pk.name.empty()) out = cat(pk.name, "/", rel);
            else out = rel;
            return true;
        };
        string out;
        size_t best_len = 0;
        if (fileidx >= 0 && fileidx < (int)ast.filepkg.size() && try_pkg(ast.filepkg[fileidx], out, best_len))
            return out;
        string best_out;
        best_len = 0;
        for (int pkg = 0; pkg < (int)ast.packages.size(); pkg++) {
            string cand;
            size_t clen = 0;
            if (try_pkg(pkg, cand, clen) && clen >= best_len) {
                best_len = clen;
                best_out = std::move(cand);
            }
        }
        if (best_len > 0) return best_out;
        if (!ast.sources.empty() && !ast.sources[0].first.empty()) {
            auto rdir = filesystem::path(AbsPath(ast.sources[0].first)).parent_path().generic_string();
            string rel;
            if (match_root(rdir, rel)) return rel;
        }
        if (is_abs) {
            std::error_code ec;
            auto cwd = filesystem::current_path(ec).lexically_normal().generic_string();
            string rel;
            if (!ec && match_root(cwd, rel)) return rel;
            auto slash = full.find_last_of('/');
            return slash == string::npos ? full : full.substr(slash + 1);
        }
        return raw_norm;
    }
    string SourcePath(int fileidx) {
        return AbsPath(fileidx >= 0 && fileidx < (int)ast.sources.size() ? ast.sources[fileidx].first
                                                                          : string("?"));
    }
    // The file of a line's #line: a spliced text's `//#line` names another (PlaceOf).
    string LineFile(const string &file, int fileidx = -1) {
        auto it = linefiles.find(file);
        if (it != linefiles.end()) return it->second;
        return linefiles.emplace(file, CStr(ReproPath(file, fileidx))).first->second;
    }
    void LineDir(string &s, Line l) {
        if (!linedirs || l.line <= 0) return;
        auto [file, line] = PlaceOf(l);
        int fidx = (ast.linemaps.empty() || !ast.linemaps.count(l.fileidx)) ? l.fileidx : -1;
        Append(s, "#line ", line, " ", LineFile(file, fidx), "\n");
    }
    // The assembled C made exact. Inside a function every line of code
    // gets a #line of its own, the one before it repeated where the line
    // was put in after L wrote it (a hoisted declaration, a cached top,
    // a function's prologue): the C after a #line counts on from it and
    // would charge its next line to the next Goose line. Each LINE_RESET
    // becomes a #line that gives the following lines their own numbers in
    // `cfile` again.
    static string ResetLines(const string &c, const string &cfile) {
        string out, name = CStr(cfile), cur;
        string_view mark = LINE_RESET;
        out.reserve(c.size() + c.size() / 2);
        size_t ln = 1;   // The line of out being written.
        bool after = false;   // Right after a #line.
        for (size_t pos = 0, nl; pos < c.size(); pos = nl + 1) {
            nl = c.find('\n', pos);
            if (nl == string::npos) nl = c.size() - 1;
            string_view line(c.data() + pos, nl - pos);
            if (line == mark) {
                Append(out, "#line ", ln + 1, " ", name, "\n");
                cur.clear();
            } else if (line.substr(0, 6) == "#line ") {
                out.append(line);
                out += '\n';
                cur = line;
                after = true;
                ln++;
                continue;
            } else {
                if (!cur.empty() && !after && !line.empty()) {
                    Append(out, cur, "\n");
                    ln++;
                }
                out.append(line);
                out += '\n';
            }
            after = false;
            ln++;
        }
        return out;
    }

    [[noreturn]] void Fail(Line l, const string &msg) {
        auto s = cat("codegen: ", msg);
        if (l.fileidx >= 0 && l.fileidx < (int)ast.sources.size())
            s = cat(ast.sources[l.fileidx].first, ":", l.line, ": ", s);
        throw CompileError { s };
    }

    // A C string literal (quotes included) for arbitrary bytes; non-printables
    // as 3-digit octal so following characters can never extend an escape.
    // MSVC takes at most 16380 bytes in one literal, so a long string becomes
    // adjacent literals, a line of its text or at most 4000 bytes each.
    static string CStr(string_view v) {
        string s = "\"";
        auto split = v.size() > 4000;
        size_t piece = 0;
        for (size_t i = 0; i < v.size(); i++) {
            auto c = v[i];
            auto u = (uint8_t)c;
            // Two question marks can start a trigraph even inside a C string literal.
            if (c == '"' || c == '\\' || (c == '?' && i && v[i - 1] == '?')) {
                s += '\\';
                s += c;
            } else if (u >= 32 && u < 127) s += c;
            else {
                char buf[8];
                snprintf(buf, sizeof(buf), "\\%03o", u);
                s += buf;
            }
            if (split && (c == '\n' || ++piece == 4000) && i + 1 < v.size()) {
                s += "\"\n    \"";
                piece = 0;
            }
        }
        s += '"';
        return s;
    }

    // Abort locations: the file path becomes one static string per source
    // file in the generated code; call sites pass it plus the line number.
    // A check in a standard library function fails where the program called
    // the library: such a function takes that call's location, a static
    // gs_loc, as its last parameter, gs_at, reports its own lines there, and
    // passes it on to the library functions it calls (SpecInfo::located).
    // Library code inlined into the program's is anchored at the call
    // already (Inliner::AtCallSite).
    map<string, string> filerefs;
    vector<string> fileidx_refs; // O(1) fast cache indexed by fileidx when no #insert linemap exists
    map<pair<int, int>, string> locrefs;
    map<tuple<string, int, int>, string> traprefs;

    // Where line l is for a person: the file and line a `//#line` in the text a #run
    // emitted gives it (Ast::PlaceOf), else its own.
    pair<string, int> PlaceOf(Line l) {
        if (l.fileidx < 0 || l.fileidx >= (int)ast.sources.size()) return { "?", l.line };
        auto [f, ln] = ast.PlaceOf(l.fileidx, l.line);
        return { string(f), ln };
    }
    const string &FileRef(Line l) {
        bool fast = l.fileidx >= 0 && l.fileidx < (int)ast.sources.size() &&
                    (ast.linemaps.empty() || !ast.linemaps.count(l.fileidx));
        if (fast) {
            if (fileidx_refs.size() <= (size_t)l.fileidx) fileidx_refs.resize(ast.sources.size());
            if (!fileidx_refs[l.fileidx].empty()) return fileidx_refs[l.fileidx];
        }
        auto f = fast ? ast.sources[l.fileidx].first : PlaceOf(l).first;
        auto it = filerefs.find(f);
        if (it == filerefs.end()) {
            auto key = f;
            auto rf = ReproPath(f, fast ? l.fileidx : -1);
            auto name = Unique(cat("gs_file", filerefs.size()));
            StaticData(data, cat("const char ", name, "[]"), CStr(rf));
            it = filerefs.emplace(key, name).first;
        }
        if (fast) fileidx_refs[l.fileidx] = it->second;
        return it->second;
    }
    bool AtCaller(Line l) { return curinfo && curinfo->located && ast.StdlibFile(l.fileidx); }
    string LocFile(Line l) { return AtCaller(l) ? string("gs_at->file") : FileRef(l); }
    int PlaceLine(Line l) {
        if (l.fileidx < 0 || l.fileidx >= (int)ast.sources.size()) return l.line;
        if (ast.linemaps.empty() || !ast.linemaps.count(l.fileidx)) return l.line;
        return ast.PlaceOf(l.fileidx, l.line).second;
    }
    string LocLine(Line l) { return AtCaller(l) ? string("gs_at->line") : cat(PlaceLine(l)); }
    string LocArgs(Line l, const char *kind = AB_OTHER) {
        MayAbort(l, kind);
        return DebugLocArgs(l);
    }
    // The same where a release build has no check to fail.
    string DebugLocArgs(Line l) { return cat(LocFile(l), ", ", LocLine(l)); }
    // Where a release build may abort, for the report on each function
    // (Claims) and what abortfree functions run (BCE::RefuseAborts).
    bool reportaborts = false;
    vector<AbortSite> abortsites;
    void MayAbort(Line l, const char *kind = AB_OTHER) {
        if (!reportaborts || !kind) return;
        auto in = Bodies();
        // The result helper's abort is at the coroutine's declaration.
        // The check belongs to each call of result, including inlined ones.
        if (kind == AB_ABORT && in.back() && in.back()->sf->iscororesult) return;
        abortsites.push_back({ l, kind, std::move(in) });
    }
    // The body that the C at hand is of, and those inlined around it
    // (AbortSite::in). The function of a `par for`'s body runs at its fork.
    vector<FnSpec *> Bodies() {
        vector<FnSpec *> in { curspec };
        for (auto &pl : parloops) if (curspec && pl.spec == curspec) in = pl.within;
        for (auto &sc : cscopes) if (sc.ib && !sc.left) in.push_back(sc.ib->spec);
        return in;
    }
    // What a call at l hands a callee that takes its caller's location.
    string CallerLoc(Line l) {
        if (AtCaller(l)) return "gs_at";
        auto key = make_pair(l.fileidx, l.line);
        auto it = locrefs.find(key);
        if (it == locrefs.end()) {
            auto file = FileRef(l);
            auto name = Unique(cat("gs_loc", locrefs.size()));
            StaticData(data, cat("const gs_loc ", name), cat("{ ", file, ", ", PlaceLine(l), " }"));
            it = locrefs.emplace(key, name).first;
        }
        return cat("&", it->second);
    }

    // Compact 1-arg cold trap (`gs_abort_loc(&gs_tN)`): deduplicates `(err, file, line)` into
    // `.rodata` `static const gs_trap` so every cold trap call loads 1 RIP-relative pointer instead
    // of 3 register arguments (smaller I-cache footprint, better Clang/GCC inlining, exact file:line).
    string AbortCall(const char *err, Line l, const char *kind = AB_OTHER) {
        MayAbort(l, kind);
        if (AtCaller(l)) return cat("gs_abort(", err, ", gs_at->file, gs_at->line)");
        auto key = make_tuple(string(err), l.fileidx, l.line);
        auto it = traprefs.find(key);
        if (it == traprefs.end()) {
            auto file = FileRef(l);
            auto name = Unique(cat("gs_t", traprefs.size()));
            StaticData(data, cat("const gs_trap ", name), cat("{ ", file, ", ", PlaceLine(l), ", ", err, " }"));
            it = traprefs.emplace(std::move(key), std::move(name)).first;
        }
        return cat("gs_abort_loc(&", it->second, ")");
    }

    // The trailing arguments of a gs_add/sub/mul/neg helper call: a signed
    // type's operation takes its location, for the debug build's overflow
    // message (§6.2); unsigned arithmetic wraps and takes none.
    string OvfLocArgs(IntStorage s, Line l) {
        return IsUnsigned(s) ? string() : cat(", ", DebugLocArgs(l));
    }

    // ------------------------------------------------------------------
    // Type utilities on concrete (post-typecheck) types. Sizes of fixed and
    // limited arrays were evaluated during checking; assert rather than
    // re-evaluate.
    //
    // These read what the checker left behind and create nothing: TypeCheck's
    // ClassOf and GetStructInst instantiate a type and validate it, which is
    // the checking half of the same questions and must not happen here.
    // TEq is not TypeEq either: it is equality of C representation, so it
    // ignores `const`, which no C type carries (§9.5).

    int64_t ArrSize(TypeArray *a) {
        assert(a->size >= 0 || !a->sizeexpr);
        return a->size;
    }

    bool TEq(TypeExpr *a, TypeExpr *b);
    StructInst *SI(TypeExpr *t);
    EnumInst *EIOf(TypeExpr *t);
    EnumInst *EIVar(TypeExpr *t);
    // The field runs of a nominal type (ast.h FieldRun); empty for every
    // other kind.
    span<const FieldRun> FieldRuns(TypeExpr *t);
    // As the checker's, over the runs this pass reads rather than builds.
    template<typename F> bool AnyField(TypeExpr *t, F f) { return AnyFieldOf(FieldRuns(t), f); }
    template<typename F> void EachField(TypeExpr *t, F f) { EachFieldOf(FieldRuns(t), f); }
    SizeClass Cls(TypeExpr *t);

    bool IsFix(TypeExpr *t)  { return Cls(t) == SC_FIXED; }
    bool IsResz(TypeExpr *t) { return Cls(t) == SC_RESIZABLE; }
    bool IsRoot(TypeExpr *t) { return Cls(t) == SC_ROOT; }
    bool IsBytesT(TypeExpr *t) { auto c = Cls(t); return c == SC_VARIABLE || c == SC_RESIZABLE; }
    // This is a C backend storage/ABI choice, not a language size class:
    // packed layout, copying, indexing and lifetime rules stay unchanged.
    static constexpr int64_t NATIVE_VALUE_LIMIT = 4096;
    int64_t NativeValueLimit() const { return IsWasmTarget() ? 1024 : NATIVE_VALUE_LIMIT; }
    bool IsLargeFixed(TypeExpr *t) { return IsFix(t) && FixedSize(t) > NativeValueLimit(); }
    // Above this size a fixed parameter is passed by pointer to the caller's
    // copy, and a fixed result is written through an out-pointer, instead of
    // by C value: the C compiler copies a struct passed or returned by value
    // through memory, with a memcpy call above 256 bytes (gcc), at every call
    // it does not inline. Like NATIVE_VALUE_LIMIT, a C backend choice only; IsLargeFixed implies it.
    // Such a parameter is declared `__restrict`, and so is the out-pointer of
    // such a result unless it is built at its location (NeedsResultLocation).
    // C's restrict constrains only an object changed while the function runs:
    // every access to it must then go through that pointer or one based on
    // it (the same pointer passed on to a call, say). The callers' rules give
    // that. A snapshot, a temporary that dies at the call (DiesAtCall) or a
    // variable at its only use (MovableArg) is reached through the parameter
    // alone: the single-use rule leaves no other name for it, nor a reference
    // into it. A lent variable (ParamUnwritten, StableArg) is changed by
    // nothing during the call, so several pointers to it, as in f(x, x), are
    // allowed too. A result's out-pointer only ever points at fresh storage.
    // The qualifier lets clang forward copies out of a parameter into what
    // the callee writes, which it can't when the parameter might alias them.
    static constexpr int64_t FIXED_PTR_ABI_LIMIT = 256;
    bool PtrAbi(TypeExpr *t) { return IsFix(t) && FixedSize(t) > FIXED_PTR_ABI_LIMIT; }
    bool NeedsStack(TypeExpr *t) {
        return IsBytesT(t) || IsLargeFixed(t) ||
               (IsRoot(t) && AnyField(t, [&](TypeExpr *ft) { return NeedsStack(ft); }));
    }
    // Declare a value, replacing name with its C lvalue when stored on a
    // data stack. A binding survives its block; a temporary its statement.
    void FixedLocal(TypeExpr *t, string &name, const string &init = "", bool forlocal = false);
    // A limited array of static capacity, `T[..k]`: a C value of a length
    // and k slots, which any other array or slice of T constructs by copy
    // (§4.2, AdaptToFixed).
    bool IsStaticLimited(TypeExpr *t) {
        return t->kind == TY_ARRAY && t->arr->akind == A_LIMITED && IsFix(t);
    }
    // A resizable-tailed struct with an all-fixed prefix is a frame object
    // (C.2): a C struct of its fixed fields plus its tail's own gs_rhdr (or
    // nested frame object), held in the owning frame like a fixed value;
    // only the innermost tail's elements occupy a data stack. A gs_rref to
    // one carries the object's address in `hdr`.
    bool IsFrameObj(TypeExpr *t) { return t->kind == TY_STRUCT && SI(t)->frameobj; }
    // The C type of a resizable value's header: a frame object's own struct,
    // a gs_rhdr for anything else.
    string RzCT(TypeExpr *t) { return IsFrameObj(t) ? CT(t) : "gs_rhdr"; }
    string FoTailHdr(TypeExpr *t, const string &obj);
    TypeExpr *FoTailArr(TypeExpr *t);
    string FoPrefixSize(TypeExpr *t);
    // The same type as the tail of a value that is not a frame object keeps
    // its fixed fields as bytes in that value, like the enclosing fields.
    int64_t FoBytesPrefix(TypeExpr *t);
    bool IsFatRef(TypeExpr *t);
    bool HoldsFatRef(TypeExpr *t);
    bool HoldsFatRefIn(TypeExpr *t, set<const void *> &open);
    bool IsVoidT(TypeExpr *t) { return !t || t->kind == TY_VOID; }

    IntStorage LenStore(TypeArray *a);
    IntStorage BytesStore(TypeArray *a);
    int64_t BytesWord(TypeArray *a);
    bool IsRecursive(TypeExpr *t);

    static int64_t IntSize(IntStorage s) { return IntBits(s) / 8; }

    static const char *IntCT(IntStorage s, bool unaligned = true);
    static const char *IntSfx(IntStorage s);
    static const char *RelCT(IntStorage s, bool uns = false);
    static const char *RelCT(TypeExpr *rt);

    IntStorage TagStore(SEnum *en) { return en->variants.size() <= 256 ? IS_U8 : IS_U16; }
    int64_t TagSize(SEnum *en) { return IntSize(TagStore(en)); }
    int64_t SizeWord(EnumInst *ei, size_t vi);
    int64_t PayloadAt(EnumInst *ei, size_t vi) { return TagSize(ei->en) + SizeWord(ei, vi); }

    // Packed layout of a run of fields: byte offsets aligned with the fields
    // vector (pads get their own offset), plus the total size. Fixed types
    // only; the same code computes the static prefix of variable structs.
    struct Layout {
        vector<int64_t> offs;
        int64_t size = 0;
        int64_t FieldSize(size_t i) const {
            return (i + 1 < offs.size() ? offs[i + 1] : size) - offs[i];
        }
    };
    map<pair<const void *, int>, Layout> layouts;   // StructInst / (EnumInst, variant).

    int64_t PadAlign(TypeExpr *t);
    Layout LayoutFields(const vector<Field> &fields, const vector<TypeExpr *> &ftypes);
    const Layout &StructLayout(StructInst *si);
    const Layout &VariantLayout(EnumInst *ei, int vi);
    int64_t FixedSize(TypeExpr *t);
    [[noreturn]] void LayoutTooLarge(Line l) {
        Fail(l, "fixed layout exceeds the 2^48 byte limit (§10.4)");
    }

    // Soa structs (codegen_soa.h).
    struct ColInfo {
        vector<int> idx;      // Per field: its column, or -1 (a pad, or no bytes).
        vector<int> fld;      // Per column: its field.
        vector<int64_t> sz;   // Per column: the element size.
        string szname;        // The table of those sizes the runtime places by.
    };
    map<const StructInst *, ColInfo> colinfos;
    bool colsnext = false;    // The construction GenColsConstruct began is at hand.
    const ColInfo &Cols(TypeExpr *row);
    string ColPtr(const string &base, int k);
    string ColLv(TypeExpr *row, const string &base, const string &ix, int f);
    string ColGather(TypeExpr *row, const string &base, const string &ix);
    void ColScatter(TypeExpr *row, const string &base, const string &ix, const string &val);
    void EmitColsPlace(TypeExpr *arr, const string &hdr, const string &at, bool write);
    string GenColumn(Dot *d);
    void SaveColsNote(bool forlocal, TypeExpr *t, const string &name);
    string EmitColsNotes();
    void ColsFillLit(ArrayLit *al, TypeExpr *row, const string &base, const string &from);
    string RowValue(Node *n, TypeExpr *row);
    string ColsWatermark(TypeExpr *t, const string &base, const string &stk);
    void EmitColsCopy(TypeExpr *arr, const string &hdr, const string &stk, const string &srcbase,
                      const string &srclen);
    void EmitColsPack(TypeExpr *arr, const string &srcbase, const string &srclen, const string &stk);
    void EmitColsUnpack(string &out, const string &pad, TypeExpr *arr, const string &hdr,
                        const string &cnt, const string &at, const string &srcptr,
                        const string &cntexpr);
    vector<string> EmitColsOp(Call *c, vector<Node *> &an, Line ln);
    bool GenColsConstruct(Node *n, const string &stk, TypeExpr *t, const string &lenlv);
    // A struct with no bytes of its own (spec §3.4): C gives the value one
    // byte (FixedSize), but as a field it takes none and has no C member.
    bool ZeroField(TypeExpr *t);
    // A variant with no bytes of its own: no fields, or only zero-size ones.
    bool VariantEmpty(EnumInst *ei, int vi);
    int64_t FieldSize(TypeExpr *t) { return ZeroField(t) ? 0 : FixedSize(t); }
    // Field i of the C struct at `obj`; a zero-size field has no member, so
    // reads and stores through it go to its type's shared dummy, which no
    // value of that type can tell from its own.
    string FieldC(const string &obj, const vector<Field> &fields,
                     const vector<TypeExpr *> &ftypes, size_t i);

    // ------------------------------------------------------------------
    // Naming: one global identifier space for types, functions, globals, and
    // static data; per-function spaces for locals seeded from it.

    unordered_set<string> used;
    const unordered_set<string> *ro_used = nullptr;

    string Sanitize(string_view name);
    string Sanitize(string_view ns, string_view name);
    string Unique(string base);

    // ------------------------------------------------------------------
    // Mangled type identities and on-demand C type emission. The mangle keys
    // every per-type artifact (typedef, size fn, eq fn); the C name is the
    // uniquified mangle.

    string Mangle(TypeExpr *t);
    string RawMangle(TypeExpr *t);
    bool SameMangle(TypeExpr *a, TypeExpr *b);
    map<VarDef *, int> ixmangles;   // Index types' arrays, numbered for Mangle.
    // Per raw spelling, the types it was handed out for (one of each set of
    // parts, SameMangle) with the mangle each got; and every mangle handed out.
    unordered_map<TypeExpr *, string> manglecache;
    unordered_map<string, vector<pair<TypeExpr *, string>>> mangleowners;
    unordered_set<string> mangles;

    unordered_map<string, string> ctypes;   // mangle -> emitted C type name.
    bool corebuiltins = false;

    void EmitCoreTypes();
    string CT(TypeExpr *t, bool unaligned = true);
    static bool StructLike(TypeExpr *t);
    string NameCT(TypeExpr *t);
    set<string> cdefined;    // Mangled names whose C body has been emitted.
    set<string> slicects;    // The C typedef names of slice types.

    void EmitCFields(string &d, const vector<Field> &fields, const vector<TypeExpr *> &ftypes);

    // One C enum per EnumInst, shared by both storage modes.
    unordered_map<EnumInst *, vector<string>> tagconstants;
    unordered_set<string> zerovars;   // The zero-size field dummies declared (FieldPath).

    void EnsureTagEnum(EnumInst *ei);
    string TagConst(EnumInst *ei, int vi);

    // The TY_VARIANT type for (enum type, variant index); cached per pair.
    map<pair<EnumInst *, int>, TypeExpr *> varianttypes;

    TypeExpr *VariantType(TypeExpr *enumtype, int vi);

    // ------------------------------------------------------------------
    // Runtime size of a bytes-class value: a generated per-type walker,
    // gs_size_<mangle>(p). Static-size subruns collapse into constants.

    unordered_map<string, string> sizefns, eqfns;

    string SizeX(TypeExpr *t, const string &ptr);
    string SizeFn(TypeExpr *t);
    void EmitSizeWalk(string &b, TypeExpr *t, const string &q);
    void EmitSizeElems(string &b, TypeExpr *elem, const string &q);
    int64_t MinBytes(TypeExpr *t, bool zero = false, bool part = false);

    // ------------------------------------------------------------------
    // The verifier from_bytes runs over an untrusted image
    // (docs/implementation.md §6.9): a generated per-element-type
    // gs_verify_<mangle>(p, n, bm), the same walker shape as the size and
    // equality functions, returning the element count or -1.

    unordered_map<string, string> verifyfns;
    int vtmpn = 0;

    string VTmp() { return cat("v", vtmpn++); }
    bool HasRelRefAny(TypeExpr *t);
    bool NeedsVerifyWalk(TypeExpr *t);
    string VerifyFn(TypeExpr *elem);
    void VNeed(string &b, const string &q, const string &bytes);
    void EmitVerifyWalk(string &b, TypeExpr *t, TypeExpr *elem, const string &q, bool links,
                        bool open = false);
    static constexpr int MAX_IMAGE_DEPTH = 1000;
    string VerifyPartFn(TypeExpr *t, TypeExpr *elem, bool links);
    void EmitVerifyFields(string &b, const vector<Field> &fields,
                          const vector<TypeExpr *> &ftypes, const Layout *lo, int64_t total,
                          TypeExpr *elem, const string &q, bool links);
    void EmitVerifyLink(string &b, TypeExpr *rt, TypeExpr *elem, const string &q,
                        const string &off);

    // ------------------------------------------------------------------
    // default<T>() (§4.2): all-zero bytes are the default of every fixed type
    // -- numbers, false, null, empty slices and limited arrays, variant 0 --
    // except where a field declares its own default, which the checker
    // builds as a literal of the call's own (Call::defaultinit).

    bool HasFieldDefaults(TypeExpr *t);
    bool ZeroDefaultValue(Node *n, TypeExpr *t);
    void EmitDefaultInto(const string &lv, TypeExpr *t);

    // ------------------------------------------------------------------
    // Structural equality (§4.5): gs_eq_<mangle>. Fixed values pass by value,
    // bytes values as pointers. Gap-free fixed types without floats of more
    // than a few scalars shortcut to memcmp.

    bool BitwiseEq(TypeExpr *t);
    bool ScalarEq(TypeExpr *t);
    int64_t EqScalars(TypeExpr *t, int64_t cap);
    string EqX(TypeExpr *t, const string &a, const string &b);
    string EqFn(TypeExpr *t);
    void EmitEqFixed(string &bo, TypeExpr *t);
    void EmitEqBytes(string &bo, TypeExpr *t);
    void EmitEqWalk(string &bo, TypeExpr *t, const string &pa, const string &pb, int depth);

    // ------------------------------------------------------------------
    // Per-specialization call interface. Signature shape (C.3 order):
    //   [declared params (resizable by-value ones add a gs_stack*)]
    //   [free-variable references, §7.5]
    //   [out-pointers for fixed returns after the first]
    //   [destination stacks for nonfixed returns]
    //   [int64_t gs_sp]
    //   [const gs_loc *gs_at, for a standard library function].
    // The C return value is the first fixed return, else void; a `return ...
    // from` discriminant travels in the thread-local gs_rf, not the signature.

    struct SpecInfo {
        string cname;
        vector<VarDef *> freevars;
        set<const VarDef *> globals; // Transitively touched stack/fat-reference globals.
        bool needssp = false;
        bool hasrf = false;
        bool readsalltops = false;   // Transitively reads every data-stack top.
        bool located = false;        // Takes its caller's location (CallerLoc).
        bool may_abort = false;      // Transitively may abort in release mode.
        bool has_while = false;      // Transitively contains a `while`/`loop`.
        bool has_par = false;        // Transitively contains a `par for` fork.
        bool has_precond = false;    // Has `requires` / `index(a)` precondition (forbids hoisting).
        bool has_site_dep = false;   // May rely on interprocedural BCE::SeedEntryFacts.
        bool touches_rf = false;     // Transitively reads/writes TLS `gs_rf` / `gs_lret_*`.
        bool no_pure_attr = false;   // Disqualified from GS_PURE/GS_CONST (CT/volatile/simd).
        bool reads_mem = false;      // Transitively reads global/extern memory (PURE, not CONST).
        uint8_t pure_attr = 0;       // 0 = none, 1 = GS_PURE, 2 = GS_CONST (`54A-CG-SURGICAL-PERF`).
        int cret = -1;               // Ret index returned as the C value.
    };
    unordered_map<FnSpec *, SpecInfo> sinfo;
    const unordered_map<FnSpec *, SpecInfo> *ro_sinfo = nullptr;
    const SpecInfo &SInfo(FnSpec *sp) const {
        return (ro_sinfo ? *ro_sinfo : sinfo).at(sp);
    }
    vector<FnSpec *> livespecs;

    // Data stack accounting (codegen_stacks.h). What each emitted function
    // asks for: the calls it hands a stack index, with that index relative
    // to its own (SpTop), and the most stacks its own body opens. The
    // nullptr function is what runs with gs_sp fixed at 0: gs_init_globals
    // and the render functions.
    struct StackCall {
        FnSpec *callee;
        int offset;
        Line line;
    };
    unordered_map<FnSpec *, vector<StackCall>> stackcalls;
    unordered_map<FnSpec *, int> stackown;
    // The most stacks a function can have in use at once, its callees
    // included (BoundStacks): a constant, since no call into a recursive
    // cycle is made with a stack in use (§7.8).
    unordered_map<FnSpec *, int64_t> stackneed;
    // Regions outside the indexed block: the globals' dedicated stacks
    // gs_init_globals reserves for the main program, and what each worker's
    // thunk reserves for its arguments and its copy of the globals.
    int globalregions = 0;
    unordered_map<FnSpec *, int> thunkregions;
    // GS_MAX_STACKS as the program is configured (main.cpp): the most data
    // stacks one thread program may use at once, zero for no limit.
    int64_t maxstacks = 0;
    void NoteStackCall(FnSpec *callee, Line ln) {
        stackcalls[curspec].push_back({ callee, stknext, ln });
    }
    void BoundStacks();
    int64_t ProgramStacks(const vector<FnSpec *> &roots, bool include_init = false);
    vector<FnSpec *> MainRoots();
    vector<pair<string, FnSpec *>> WorkerEntries();
    void CheckStackLimit(const string &what, int64_t stacks, Line ln);
    // The runtime configuration a report assumes (main.cpp).
    struct StackConfig {
        uint64_t reserve, gap, budget;
        int64_t maxstacks;
    };
    void StackReport(FILE *out, const StackConfig &cfg);

    // Long-distance return targets (§7.9): id, per-ret TLS channels. The C
    // spells an id only as what gs_rf is compared with or set to and in its
    // channels' names, which is where MergeSpecs reads it.
    unordered_map<FnSpec *, int> fromids;
    set<FnSpec *> fromemitted;

    bool IsPoolParam(FnSpec *sp, size_t i);
    // The bytes of one unit of a pool's freelist, which its count counts: a
    // slot index, or a node of a slice pool's tree of spans (runtime.h).
    static const char *FlEntrySize(const VarDef *d) {
        return d->reusable == RU_SLICES ? "GS_SPAN_NODE" : "8";
    }

    // Which globals with dedicated data stacks a specialization may touch, its
    // callees included, plus the globals holding a fat reference, whose stack
    // is whichever one that reference is bound to. A call can only move a
    // stack it can name: one handed to it as an argument, or a global it
    // (transitively) mentions. Everything else the caller has cached stays
    // cached across the call.
    string HandedStacks(Node *n);
    string SyncReach(FnSpec *callee, const vector<string> &args, const vector<Node *> &an);
    void CollectSpecs();
    // The par for loops of the program (§11.3), each with the specialization
    // its body is outlined as (FindParLoops): a function of a chunk of the
    // range, the captured variables reaching it as a nested function's free
    // variables do. The fork site packs the same arguments into an
    // environment struct that the loop's thunk unpacks (GenParFork,
    // EmitParBody); the runtime's pool runs the thunk per chunk.
    struct ParLoop {
        ForLoop *loop = nullptr;
        FnSpec *spec = nullptr;     // The body's.
        FnSpec *owner = nullptr;    // The specialization the loop is written in.
        string thunk, env;          // C names: the thunk and the environment struct.
        bool declared = false;      // The struct, thunk and prototype are out.
        vector<FnSpec *> within = {};   // Where the fork is (Bodies).
    };
    vector<ParLoop> parloops;
    unordered_map<const ForLoop *, size_t> parloopof;
    vector<unique_ptr<SFunction>> parsfs;
    vector<unique_ptr<FnSpec>> parspecs;
    deque<string> parnames;
    bool IsParBody(FnSpec *sp) {
        for (auto &ps : parspecs) if (ps.get() == sp) return true;
        return false;
    }
    // The float reductions of a marked loop (§11.3), accumulated in a fixed
    // shape of blocks and lanes: such a loop is outlined whether `par` or
    // not, and its thunk runs over the blocks (GenParFork, EmitParBody).
    static bool FloatReduction(const ForLoop *x, const VarDef *v) {
        for (auto &[r, op] : x->reductions)
            if (r == v) return r->type->kind == TY_FLT;
        return false;
    }
    // A reduction's identity, and its fold of an accumulated value a with a
    // value b (§11.3). `-=` and `--` accumulate a negated sum, which `+`
    // folds. min and max compare as std's two-argument min and max do, the
    // accumulated value first: a tie keeps it, and a NaN b is skipped, as the
    // sequential loop's compares have it.
    string ReduceIdentity(ReduceOp op, TypeExpr *t) {
        auto ct = CT(t);
        switch (op) {
            case RO_MUL: return "1";
            case RO_AND: return cat("(", ct, ")-1");
            case RO_MIN:
                return t->kind == TY_FLT          ? string("INFINITY")
                       : IsUnsigned(t->intstorage) ? cat("(", ct, ")-1")
                                                   : cat("INT", IntBits(t->intstorage), "_MAX");
            case RO_MAX:
                return t->kind == TY_FLT          ? string("-INFINITY")
                       : IsUnsigned(t->intstorage) ? string("0")
                                                   : cat("INT", IntBits(t->intstorage), "_MIN");
            default: return "0";
        }
    }
    string ReduceFold(ReduceOp op, TypeExpr *t, const string &a, const string &b, Line line) {
        switch (op) {
            case RO_MUL: return ArithX(T_MUL, t, a, b, line);
            case RO_AND: return cat(a, " & ", b);
            case RO_OR:  return cat(a, " | ", b);
            case RO_XOR: return cat(a, " ^ ", b);
            case RO_MIN: return cat(b, " < ", a, " ? ", b, " : ", a);
            case RO_MAX: return cat(a, " < ", b, " ? ", b, " : ", a);
            default:     return ArithX(T_PLUS, t, a, b, line);
        }
    }
    void FindParLoops(FnSpec *owner, Node *n);
    // A check is good for this copy of the loop body only: a nested
    // simd for can have a different range in the vector and scalar copies.
    // An outlined body has a single entry check at its fork and is emitted
    // separately, so its calls stay marked.
    unordered_set<const Call *> checkedchunks;
    struct ChunkScope {
        CodeGen &cg;
        vector<const Call *> local;
        ChunkScope(CodeGen &cg, ForLoop *x, const string &lo, const string &hi,
                   const function<bool(Node *)> &uniform = {});
        ~ChunkScope() { for (auto c : local) cg.checkedchunks.erase(c); }
    };
    void GenParFork(ForLoop *x);
    void EmitParBody(ParLoop &pl);
    static int FreeVarIndex(const SpecInfo &si, const VarDef *v);
    string SigParams(FnSpec *sp, bool decls, bool er = false);
    string SigRet(FnSpec *sp);
    // The members a by-value parameter of type t (a pool reference where
    // pool is set) is passed as, each a (C type, member name); none where it
    // is passed whole.
    vector<pair<string, string>> ParamFields(TypeExpr *t, bool pool);
    bool SliceRestrict(FnSpec *sp, size_t i);
    void PushArg(vector<string> &args, TypeExpr *t, bool pool, const string &v);
    // The entry code reassembling the parameters ParamFields passes as
    // members, which SigParams' declaring form collects for the function's
    // opening lines.
    string paramcopies;

    // ------------------------------------------------------------------
    // Per-function generation state.

    FnSpec *curspec = nullptr;
    const SpecInfo *curinfo = nullptr;
    bool emiter = false;                 // Emitting a spec's element-run twin.
    unordered_map<FnSpec *, string> ernames;   // "" = ineligible.
    vector<FnSpec *> erqueue;
    string body;
    int ind = 1;
    int tmpn = 0;
    int stknext = 0, stkmax = 0;
    string spexpr;                       // "gs_sp" inside functions, "0" at global init.
    unordered_set<string> fnused;        // Local C identifiers in current function.
    unordered_set<string> allfnused;     // All local C identifiers ever bound (guards lazy typedefs).
    unordered_map<string, int> fnnextsuffix;
    unordered_map<const VarDef *, string> vnames;
    unordered_map<const VarDef *, string> vstk;    // Stack expr per nonfixed local.
    unordered_map<const VarDef *, pair<string, string>> vpool;  // fl base name, fl stack expr.
    // The cursor of a `for` over a sequential array or slice, by its index
    // binder: the current element's address, which a slice from that index
    // starts at (GenSlice).
    unordered_map<const VarDef *, string> cursors;
    set<const VarDef *> fvptr;           // Captured fixed vars arriving as pointers.
    set<const VarDef *> erasedvars;      // ZeroField (`CP-023`) locals/params/fvs erased to 0 C storage.

    // A named result built at its destination (§7.3): the local's elements are
    // written where the value ends up, so only its metadata travels at the
    // return. A destination that wants a length prefix in front of the
    // elements gets those bytes reserved at the declaration and patched at the
    // return, rather than the elements moved out of the way.
    struct NrvoDest {
        string stk;               // Destination stack expression.
        string lenlv;             // Receiving count; empty for a packed value.
        TypeArray *at = nullptr;  // The variable array whose prefix goes in front.
        bool prefix = false;      // Reserve prefix bytes and patch the count.
        bool inlined = false;     // Bound by an InlineBlock, not by DetectNrvo.
        bool fo = false;          // A frame object: lenlv receives the whole object.
        string pref, hdr;         // Reserved prefix address, header name (BindLocal).
    };
    unordered_map<const VarDef *, NrvoDest> nrvo;
    vector<string> fdstsaves;            // Epilogue restores for gs_fdst_* saves.

    // Constructions under way per stack, while their parts are emitted
    // (GenConstruct, an inlined body's named result bound there): what they
    // placed sits in front of the top an exit finds on that stack.
    unordered_map<string, int> openat;
    struct OpenAt {
        CodeGen &cg;
        string stk;
        OpenAt(CodeGen &cg, const string &stk) : cg(cg), stk(stk) { cg.openat[stk]++; }
        ~OpenAt() { cg.openat[stk]--; }
    };
    vector<string> dsttop0;              // gs_dst<i>'s top on entry, once needed.

    // A whole assignment of a resizable under way (§4.4): the array's stack,
    // the top that empties it, and its count. Or an element or a run of them
    // being built past the end of one (§4.3), which the count, left empty
    // here, does not take in yet: the top it started at.
    struct Abandon {
        string stk, base, lenlv;
    };
    enum { SC_PLAIN, SC_FN, SC_LOOP, SC_BLOCK, SC_IB, SC_STMT };
    struct CScope {
        int kind;
        int stkbase;
        vector<pair<string, string>> saves;   // (stack expr, base var) to restore.
        vector<string> colhdrs;               // Headers of the soa arrays declared here.
        // The `defer` bodies registered in this scope (§6.6), each with how
        // many saves came before it: an exit runs them among the restores,
        // latest first, each before the release of the storage declared
        // before it (EmitRestores).
        vector<pair<size_t, Defer *>> defers;
        // The whole assignments whose right-hand sides are being emitted
        // in this scope: an exit leaving it abandons their new contents and
        // empties those arrays (EmitAbandons) before any defer runs.
        vector<Abandon> abandons;
        const InlineBlock *ib = nullptr;      // SC_IB: whose returns exit here.
        bool left = false;                    // By the exit being written (EmitExitRestores).
        string brklbl, cntlbl;
        bool usedbrk = false, usedcnt = false;
        bool pm_block = false;                // Stage 32D: internal pattern-match lowering block.
        Dst dst;                              // Break/IB value destination.
        // A stack dst: the constructions open there on entry, and where its
        // top on entry is declared once an exit needs it (ScopeTop0).
        int open0 = 0;
        size_t topat = 0;
        int topind = 0;
        string top0;
        // SC_LOOP, once its condition is out: the loop can be straight-line
        // code (StraightCode), whose body's && and || may evaluate a right
        // operand unconditionally.
        bool straight = false;
    };
    vector<CScope> cscopes;

    // The emitting calls (CT and the other type namers, Gen*, LoadLoc, Top,
    // LocArgs, StrRaw, ...) append to the output or take names and numbers
    // as they go, so the order of two of them is the order of what they
    // emit. C++ leaves the order of a call's arguments to the compiler, and
    // compilers differ (clang left to right, gcc and MSVC right to left);
    // the generated C must not depend on which one built goose. Two such
    // calls therefore never share an argument list (or any one expression):
    // the earlier goes to a local of its own first.
    template<typename... Ts> void L(const Ts &...args) {
        LineDir(body, srcline);
        body.append((size_t)ind * 4, ' ');
        Append(body, args...);
        body += '\n';
    }

    string T() { return cat("t", tmpn++); }
    string Lbl() { return cat("L", tmpn++); }

    string SpIdx(int k) { return cat("GS(", spexpr, " + ", k, ")"); }
    string SpTop() { return cat(spexpr, " + ", stknext); }   // First free index.
    // A call into the recursive cycle the function being emitted is in
    // (§7.8) is made with none of its stacks in use: the checker rejects
    // every shape that would hold one across it (TypeCheck::JoinCycle), so
    // every activation of the cycle starts its stacks at the same index and
    // a program's stack count is static. One in use here is a checker gap,
    // never a program's to work around.
    void NoStackAcrossCycleCall(FnSpec *callee, Line ln) {
        if (!curspec || !curspec->incycle || !callee->incycle || !stknext) return;
        auto cycle = [](FnSpec *s) { while (s->cyclelink) s = s->cyclelink; return s; };
        if (cycle(callee) != cycle(curspec)) return;
        Fail(ln, cat("internal: ", curspec->sf->name, " holds ", stknext, " data stack(s) "
                     "across its call into the recursive cycle through ", callee->sf->name,
                     " (§7.8)"));
    }
    // Whether a fixed value above NATIVE_VALUE_LIMIT is held on a data
    // stack here (FixedLocal). Inside a function of a recursive cycle it is
    // a native local instead: the recursion's depth is bounded by the
    // native stack already, and a data stack held across a call into the
    // cycle would cost a stack per activation (NoStackAcrossCycleCall).
    // Nor in a coroutine's resume function, where a yield keeps no stack.
    bool LargeFixedOnStack(TypeExpr *t) {
        return IsLargeFixed(t) &&
               !(curspec && (curspec->incycle || curspec->sf->coro || IsParBody(curspec)));
    }

    // ------------------------------------------------------------------
    // Coroutines (codegen_coro.h): the resume function being emitted has a
    // label after each of its yields, in the order emitted, which is also
    // the order of their tag values, and one line standing for the switch
    // on the frame's tag, replaced once they are all known.
    // CStr escapes control bytes, so a #line path cannot contain an emission marker.
    static constexpr const char *COROMARK = "\037coroentry\037";
    string corotag;
    vector<string> corolabels;
    string CoroTagLv();
    void NoStackAcrossYield(Line ln);
    void MarkCoroEntry();
    string CoroEntry(FnSpec *sp);
    string GenYield(Yield *y);
    void GenCoroFinish(Return *r);
    void GenCoroFor(ForLoop *fl);

    // ------------------------------------------------------------------
    // Data-stack top caching. A bump pointer read and written through
    // gs_stks[i].top is memory the C backend must reload after every byte
    // store, because a `uint8_t *` store may alias it; a run of pushes then
    // costs a load, an add and a store each instead of register arithmetic.
    // So a stack the function owns keeps its top in a local, and memory is
    // synchronized only where something else can observe it: across calls
    // (which may be handed the stack), where rendering follows a reference
    // held in a value (RenderLoc), and at every function exit.
    //
    // The local pays for itself only where the stack actually grows, and
    // elsewhere it is a live pointer holding a register for nothing, so it is
    // confined to the loops that grow the stack: a kernel loop that only reads
    // and writes elements of an array keeps the memory form for it. Growth
    // outside every loop caches the stack over the innermost block around it,
    // which is the whole body for growth at its top level: a stack grown once
    // in one branch of a long function is no local live, and synced at every
    // call, through all of it.
    //
    // Soundness rests on one spelling per cached stack. Own stacks qualify:
    // a callee's indices start above the caller's in-use watermark (§10.3), so
    // `GS(gs_sp + k)` names a stack no caller expression can also name, and
    // global stacks live outside the indexed block entirely. A reference to a
    // resizable carries its stack inside the reference value (`p.stk`), which
    // is a second spelling for a stack the body may also name directly, so
    // which stacks a function caches depends on the references it holds,
    // class by class (PlanTopClasses): its own, the globals', its captured
    // resizables', its return destinations'.
    //
    // It caches its reference parameters' stacks instead, where RefTopsOk
    // clears it: `p.stk` is then the body's only spelling of that stack, and
    // the checker's root classes say which parameters are distinct stacks
    // (§10.2). That is the form a push through a reference wants -- `*(T *)top
    // = e; top += n` with top in a register -- and the same marks carry it
    // across calls.
    vector<string> toporder;                  // Cacheable stacks, discovery order.
    // A stack and the region (loop, block or construction) it is cached over,
    // -1 meaning the whole body.
    struct TopRegion { int stk, loop; };
    vector<TopRegion> growth;                // Every growth or shrink.
    vector<int> loopparent;                   // Loop -> enclosing loop, or -1.
    vector<int> loopstack;                    // Loops open at this point of the emission.
    // Planning produces a value consumed only while finishing this body;
    // emission does not retain a second mutable set of region state.
    struct TopCachePlan {
        vector<TopRegion> regions;
        vector<string> fnlocals;             // Stack -> whole-body local, or "".
        string fnlens;                       // Whole-body length locals' declarations.
        bool IsRegion(int k, int id) const {
            for (auto r : regions) if (r.stk == k && r.loop == id) return true;
            return false;
        }
    };
    // The count of a resizable whose header is reached through memory -- a
    // reference parameter's `p.hdr->len`, a global's, a captured one's -- is
    // as much a store-to-load chain as the top when every push bumps it: a
    // byte store may alias it. Where the stack under it is cached, so is the
    // count, over the same extent and synchronized at the same points
    // (LenSlot, ExpandTopMarkers). Only a header with a single plain spelling
    // qualifies, and only where every other mention of that header in the
    // extent is one the expansion can see is harmless: its base, or one
    // between a call's flush and reload of the stack.
    struct LenSlot {
        int stk;          // The cached stack the count's array grows on.
        string lenlv;     // The count's one spelling.
        string root;      // The header's spelling, which other mentions would share.
    };
    vector<LenSlot> lenslots;
    void NoteLen(const string &stk, const string &lenlv, const string &component = {});
    static bool LenRoot(const string &lenlv, string &root);
    bool cachetops = false;             // Any class below is cached.
    bool topown = false;                // Own indexed stacks, `GS(gs_sp + k)`.
    bool topglob = false;               // Globals' dedicated stacks.
    bool topcap = false;                // Captured resizables' stacks.
    bool topdst = false;                // Return destinations, `gs_dst<i>`.
    bool reftops = false;               // Reference parameters' stacks.
    set<string> refstkexprs;            // Their `<param>.stk` / `.flstk` spellings.
    set<string> capstkexprs;            // The captured resizables' `<fv>_stk` spellings.

    static constexpr const char *FLUSHMARK = "\037gsflush\037";
    static constexpr const char *STOREMARK = "\037gsstore\037";
    static constexpr const char *RELOADMARK = "\037gsreload\037";
    static constexpr const char *LOOPMARK = "\037gsloop\037";
    static constexpr const char *TOPMARK = "\037gstop";

    set<string> gstkexprs;   // Every global's dedicated stack expression.

    bool CacheableStk(const string &stk);
    int TopIdx(const string &stk);
    string Top(const string &stk);
    string TopW(const string &stk);
    int64_t ReszElemAlign(TypeExpr *t) {
        if (!t) return 1;
        auto arr = IsFrameObj(t) ? FoTailArr(t) : t;
        return (arr && arr->kind == TY_ARRAY && !IsColsArr(arr)) ? ExplicitTypeAlign(arr->arr->sub) : 1;
    }
    void AlignStk(const string &stk, int64_t ea) {
        if (ea > 1) {
            L("GS_RESERVE(", stk, ", ", Top(stk), ", ((-(uintptr_t)", Top(stk), ") & ", ea - 1, "u));");
            L(TopW(stk), " = (uint8_t *)(((uintptr_t)", Top(stk), " + ", ea - 1,
              "u) & ~(uintptr_t)", ea - 1, "u);");
        }
    }
    static void AppendAlignTop(string &b, const string &stk_expr, const string &top_expr, int64_t ea) {
        if (ea > 1) {
            Append(b, "        GS_RESERVE(", stk_expr, ", ", top_expr, ", ((-(uintptr_t)", top_expr,
                   ") & ", ea - 1, "u));\n");
            Append(b, "        ", top_expr, " = (uint8_t *)(((uintptr_t)", top_expr,
                   " + ", ea - 1, "u) & ~(uintptr_t)", ea - 1, "u);\n");
        }
    }
    unordered_set<string> hoisted_grow_stks;
    void Reserve(const string &stk, const string &n) {
        if (hoisted_grow_stks.count(stk)) return;
        L("GS_RESERVE(", stk, ", ", Top(stk), ", ", n, ");");
    }
    void ReserveMul(const string &stk, const string &cnt, int64_t esz) {
        if (esz > 0) L("GS_RESERVE_MUL(", stk, ", ", Top(stk), ", ", cnt, ", ", esz, ");");
    }
    void ReserveMul(const string &stk, const string &cnt, const string &esz) {
        L("GS_RESERVE_MUL(", stk, ", ", Top(stk), ", ", cnt, ", ", esz, ");");
    }
    void ReserveCols(const string &base, size_t ncols, const string &new_len) {
        L("GS_COLS_CHECK(", base, ", ", ncols, ", ", new_len, ");");
    }

    // Sync points are marked rather than written, because a stack first used
    // after a call still needs that call's reload: the expansion happens once
    // the whole body is emitted and every cached stack is known. The mark
    // carries what the call can reach, so expansion can sync just those --
    // "*" means everything, which is what a function exit needs.
    //
    // A flush opens an extent, up to its reload, in which memory is the truth
    // and the locals are stale: every flush needs its reload. MarkStore is for
    // what only reads memory, or never comes back (an exit): it writes the
    // locals out and leaves them in force, with nothing to reload.
    void MarkFlush(const string &reach = "*")  { if (markers) L(FLUSHMARK, reach); }
    void MarkReload(const string &reach = "*") { if (markers) L(RELOADMARK, reach); }
    void MarkStore(const string &reach = "*")  { if (markers) L(STOREMARK, reach); }

    bool markers = false;                // A specialization's body: markers are expanded.
    // Region -> "" for a loop, BLOCKREGION for a block, the stack for a
    // construction.
    vector<string> loopcons;
    // Constructions whose stack an exit or an inlined builder may name
    // another way: the top stays in memory.
    set<int> uncachedcons;
    static constexpr const char *BLOCKREGION = "{";
    bool InConsOf(const string &stk);
    void ShareConsTop(const string &stk);
    int OpenRegion(const string &cons);
    int MarkLoopBegin();
    int MarkBlockBegin();
    void MarkLoopEnd(int id);
    int MarkConsBegin(const string &stk);
    struct ConsRegion {
        CodeGen &cg;
        int id;
        ConsRegion(CodeGen &cg, const string &stk) : cg(cg), id(cg.MarkConsBegin(stk)) {}
        ~ConsRegion() { cg.MarkLoopEnd(id); }
    };
    TopCachePlan PlanTopCaches();
    static bool LineIs(string_view s, const char *pfx);
    static string_view GotoTarget(string_view line);
    static string_view LabelHere(string_view line);
    static string_view NextLine(const string &b, size_t &i, size_t &ind0);
    string ExpandTopMarkers(const string &b, TopCachePlan &plan);
    string ExpandTopMarkers1(const string &b, TopCachePlan &plan, vector<bool> &lenok, bool &clean);
    string HoistAggregateDecls(string &b);
    vector<string> BraceFields(const string &ct);
    static vector<string> SplitBraceInit(string_view init);
    void PushSc(int kind);
    void EmitRestores(const CScope &s);
    void PopSc();
    void EmitExitRestores(int to, const string &valstk = "");
    void EmitAbandons(const CScope &s, int to, const string &valstk, bool prop);
    void AbandonElems(const string &stk, int to);
    // An exit passing on a long-distance return in flight (PropagateReturn).
    bool propagating = false;
    struct Abandoning {
        CodeGen &cg;
        size_t si;
        Abandoning(CodeGen &cg, Abandon a) : cg(cg), si(cg.cscopes.size() - 1) {
            cg.cscopes[si].abandons.push_back(std::move(a));
        }
        ~Abandoning() {
            assert(si < cg.cscopes.size());
            cg.cscopes[si].abandons.pop_back();
        }
    };
    void RegisterDefer(Defer *d);
    void EmitDeferBody(Defer *d);
    string AllocStk(bool forlocal);
    void SaveBase(bool forlocal, const string &stk, const string &basevar);

    // Globals keep their names for the whole run; locals are named per
    // function (a captured variable gets an independent name as the hidden
    // parameter of each capturer — arguments are positional).
    unordered_map<const VarDef *, string> gnames;
    unordered_map<const VarDef *, string> gstks;
    unordered_map<const VarDef *, pair<string, string>> gpools;

    // The base an `in pool` offset is measured from (§3.9), per function: the
    // pool's element region, which its stack's reservation fixes once and
    // growth never moves. A byte store through a `uint8_t *` may alias the
    // header in C, so reading `pool.base` per access would reload it after
    // every relative store; each function that needs it loads it once into a
    // local instead, emitted at entry by EmitSpec.
    vector<pair<const VarDef *, string>> poolbases;
    set<const VarDef *> poolglobals;   // Globals some `in pool` type names.

    string PoolBase(const VarDef *pool);
    string PoolBaseOr(const VarDef *vd, const string &hdrbase);
    string LocalName(VarDef *vd);
    string VName(const VarDef *vd);

    // ------------------------------------------------------------------
    // Locations: an assignable/addressable path resolved to either a typed C
    // lvalue (val) or a byte pointer (bytes values, packed dynamic layouts).
    // The root's data stack (and pool freelist) ride along for growth ops.

    // For resizable-class locations, `s` is the data pointer (elements for
    // arrays, struct start for resizable-tailed structs) and `lenlv` the
    // int64 length lvalue of the owning header; `fl` is a gs_rhdr lvalue for
    // a reusable pool's freelist.
    struct Loc {
        string s;
        TypeExpr *t = nullptr;
        bool val = false;
        bool ispref = false;   // s is a gs_pref-typed lvalue (pool reference).
        // A reference on the way here can be rebound -- one held in a `var`
        // variable, a field or an element (for a reference location, the
        // reference itself) -- so evaluating s later may reach other storage.
        bool viaref = false;
        string stk, lenlv, fl, flstk;
        string lenroot;         // Stable root-component header for length caching.
        string hdr;            // The resizable's own header/frame-object lvalue, when it has one.
        // A loop-hoisted view of the array behind this reference (see `views`):
        // set on the reference by VarLoc, and, for the length, carried across
        // the deref to the pointee, where ArrayView reads it instead of memory.
        string hbase, hlen;
        // A reference variable standing for a resizable/root variable or a
        // frame object's tail (refalias): its pointee is that location.
        const VarDef *aliasof = nullptr;
        Node *aliaspath = nullptr;
        VarDef *rootowner = nullptr; // Direct owner: project to its component's normal Loc.
        // A row of an array of an soa struct (IsColsArr): column 0's address
        // and the checked index it is at, both in C variables. s is then the
        // row gathered from the columns, a value, which only ColScatter stores to.
        string colbase, colix;
    };

    bool PrefVar(const VarDef *vd);

    // A fat or root reference variable that cannot be rebound, bound to a
    // resizable/root variable or another such reference -- an inlined callee's `A&`
    // parameter, a base-case inlining's copy of a reference argument, a
    // function value's reference parameter -- names exactly what its
    // initializer names for its whole life. It is emitted as no C variable
    // of its own: every use reads the variable it stands for, so the stack
    // and the header keep the one spelling top caching needs (§6.10), and a
    // local's header is not made to escape by a pointer nothing needs.
    unordered_map<const VarDef *, const VarDef *> refalias;
    // An alias of a frame object's tail: the field path it was bound to,
    // from refalias's variable.
    unordered_map<const VarDef *, Node *> aliaspath;
    set<const VarDef *> aliasbound;          // The aliases whose binding has been emitted.
    set<const VarDef *> capturedvars;        // Every live specialization's free variables.
    // Root parameters whose incoming calls all name one global owner. Locals,
    // mutable/captured references and merged owners retain their descriptors.
    unordered_map<const VarDef *, VarDef *> knownrootparams;
    void FindKnownRootParams();
    // Root parameters passed as their descriptor's members (SigParams), whose
    // body rebuilds the descriptor in a local of its own.
    set<const VarDef *> splitroots;
    // The most members a root is passed as (docs/implementation.md §6.4 has
    // the measurements).
    static constexpr size_t maxsplitmembers = 8;
    void FindSplitRootParams();
    static string NamedRootDesc(const string &v);
    void PushRootMembers(vector<string> &args, TypeExpr *t, string v);
    void FindRefAliases(FnSpec *sp);
    const VarDef *AliasTarget(VarDef *d, Node *init, Node *&path);
    static bool HandedRef(Node *n);
    static Node *FieldChainRoot(Node *n, bool typed);

    // Optimizer splices can leave a reference-typed tree in a slot whose
    // checked type already decayed; Dst::t says what the receiver wants, and
    // the pointee load then happens at the leaf against it.

    bool NeedsDeref(TypeExpr *have, TypeExpr *want);
    Loc FatRefLoc(const string &x, TypeExpr *sub);
    Loc BytesLoc(const string &ptr, TypeExpr *t, const Loc &from);
    void RelParts(const Loc &lv, string &faddr, string &off);
    string RelOrigin(TypeExpr *rt, const string &faddr);
    string RelTarget(TypeExpr *rt, const string &faddr, const string &off);
    string PointeeLv(const string &p, TypeExpr *t);
    void DerefLoc(Loc &lv);
    void PinLoc(Loc &lv);
    Loc VarLoc(VarDef *vd);
    string HdrLv(VarDef *vd);
    string VarCT(const VarDef *vd);
    string VStkOf(const VarDef *vd);
    string FieldPtr(const string &base, const vector<Field> &fields,
                    const vector<TypeExpr *> &ftypes, int fieldidx);

    // Elements pointer + length expression of an array-typed loc, all kinds.
    struct ArrView {
        string elems;      // Pointer expression (typed for val fixed/limited).
        string len;        // int64 length expression.
        string bytes;      // int64 size of the elements, where the array stores it.
        string lenlv;      // Length lvalue for ops that change it (may be typed).
        TypeExpr *elem = nullptr;
        bool typedelems = false;   // elems is CT* (else uint8_t*).
    };

    // The C copy for a run of elements: gs_memcpy takes a slice's null
    // pointer for zero bytes, which memcpy may not be handed.
    static const char *CopyFn() { return "gs_memcpy"; }

    ArrView ArrayView(const Loc &lv);
    ArrView RawArrayView(const Loc &lv);
    // The address of element `i` of a view: typed pointer arithmetic where
    // the elements are typed, byte arithmetic at the element size otherwise.
    string ElemAddr(const ArrView &v, const string &i) {
        return v.typedelems ? cat(v.elems, " + ", i)
                            : cat("(", v.elems, ") + ", i, " * ", FixedSize(v.elem));
    }
    // A limited array's capacity: static for the C-typed form, read from
    // the header of the runtime-capacity byte form.
    string LimitedCap(const Loc &lv) {
        return lv.val ? cat(ArrSize(lv.t->arr)) : cat("(int64_t)*(gs_u32 *)(", lv.s, ")");
    }

    // ------------------------------------------------------------------
    // Loop-invariant array views. An array reached through a reference keeps
    // both halves of its view behind that reference, and the C backend reloads
    // them at every access, since a byte store through any reference may alias
    // the header they live in. BCE marks per loop which reference variables it
    // can neither resize nor re-bind (`hoistrefs`); for those the view is read
    // into locals once before the loop and every access inside uses them.
    unordered_map<const VarDef *, pair<string, string>> views;   // base, length.
    // The same for arrays in fields (`hoistfields`), by the root variable an
    // alias stands for (FieldRoot) and the field indices.
    map<pair<const VarDef *, vector<int>>, pair<string, string>> fieldviews;

    bool AddView(VarDef *vd);
    const VarDef *FieldRoot(const VarDef *vd);
    bool AddFieldView(const FieldPath &fp);
    void UseFieldView(Dot *d, Loc &lv);

    // Installs the views a loop body may read, for the extent of that body.
    struct ViewScope {
        CodeGen &cg;
        vector<VarDef *> added;
        vector<pair<const VarDef *, vector<int>>> addedfields;
        ViewScope(CodeGen &_cg, const vector<VarDef *> &refs, const vector<FieldPath> &fields)
            : cg(_cg) {
            for (auto vd : refs) if (cg.AddView(vd)) added.push_back(vd);
            for (auto &fp : fields)
                if (cg.AddFieldView(fp)) addedfields.push_back({ cg.FieldRoot(fp.first), fp.second });
        }
        ~ViewScope() {
            for (auto vd : added) cg.views.erase(vd);
            for (auto &k : addedfields) cg.fieldviews.erase(k);
        }
    };

    string Snapshot(TypeExpr *t, const string &x);
    // Fill operands are evaluated once; literal shells containing relative
    // links are replayed at each slot using these captured leaf values.
    unordered_map<Node *, Loc> fillvalues;
    void FreezeFill(Node *n, TypeExpr *t, vector<Node *> &added);
    struct FillScope {
        CodeGen &cg;
        vector<Node *> added;
        FillScope(CodeGen &cg, Node *n, TypeExpr *t) : cg(cg) { cg.FreezeFill(n, t, added); }
        ~FillScope() { for (auto n : added) cg.fillvalues.erase(n); }
    };
    string GenPure(Node *n);
    // Every check a release build needs is a C statement of its own, printed
    // where the program's order makes it due (implementation.md §3.15): one
    // kept in the text of an expression would run only where that text ends
    // up, after statements that rely on it. In scalar code these two print
    // those of an index, a conversion to an index type and a division, whose
    // checked value is part of an expression; the others are `if (...)
    // gs_abort(...)` where they are made. The first is for a check that is
    // all there is to do, the second gives the name of the C variable its
    // value is in.
    void Check(const string &x) { L("(void)", x, ";"); }
    string Checked(const string &ct, const string &x);
    static string IndexCheck(const string &i, const string &len, const string &loc);
    string DivX(bool div, IntStorage s, const string &l, const string &r, Line line, bool safediv,
                bool arm = false);
    static bool IntLiteralX(const string &x);
    static string DivQ(const string &ct, const string &q, const string &divisor);
    static string ShlX(const string &ct, IntStorage s, const string &l, const string &n);
    string ArithX(TType op, TypeExpr *t, const string &l, const string &r, Line line,
                  bool nonneg = false, bool safediv = false, string lx = "", string rx = "",
                  bool nochk = false, bool arm = false);
    string IndexNullX(TypeExpr *t);
    void EmitIndexOptLimits(string &out);
    string IndexTypeCheck(const string &x, TypeExpr *t, Line ln);
    static string IntStr(int64_t v);
    static string FltStr(double v, bool f32);
    Loc IndexLoc(Loc lv, Node *idxnode, Line ln, bool nobc, bool again);
    Loc ColRowLoc(const Loc &lv, TypeExpr *row, const string &base, const string &ix);
    Index *LeadingCheck(Node *arm);
    bool SamePath(Node *a, Node *b);
    bool SameCheck(Index *a, Index *b);
    void EmitHoistedCheck(Index *ta, Index *ea, const string &c);
    // `again`: the location's text is spelled into a loop, which loads the
    // references on the path again on each iteration, so the checks of its
    // indices, themselves evaluated once, are repeated in the text.
    Loc GenLoc(Node *n, bool again = false);
    // Set while GenLoc builds a location its caller uses before emitting
    // any other statement, over a path that writes nothing (HasStmts): an
    // index held in a variable then stays the variable, where it is otherwise
    // read into a temporary that later statements cannot change (IndexLoc).
    bool locnow = false;
    Loc GenLocNow(Node *n);
    Loc RelSlotNow(Node *n);
    bool QuietValue(Node *n);
    bool StableDest(Node *n);
    string BytesTemp(string &stk);
    string RzTemp(TypeExpr *t, string &stk);
    string RzLenLv(TypeExpr *t, const string &h);
    Loc RzTempLoc(TypeExpr *t, const string &h, const string &stk);
    Loc GenRzTmp(Node *n);
    Loc MemberLoc(Loc lv, Dot *d);
    Loc FieldLocAt(Loc lv, int fieldidx);

    // ------------------------------------------------------------------
    // Expression values. GenX produces a C expression for fixed-class values
    // (possibly after emitting statements); GenPtr produces a byte pointer to
    // a bytes-class value. Both follow the node's checked exprtype, which
    // already encodes operand unification and reference decay.

    static bool IsCtl(Node *n);
    static bool IsDivergeStmt(Node *n);
    string DivergeX(Node *n);
    string LoadLoc(Loc lv, TypeExpr *et, Line ln);
    string AdaptToFixed(Loc lv, TypeExpr *et, Line ln);
    void CopyIntoLimited(Loc lv, TypeExpr *et, Line ln, const string &dst, bool overlap);
    bool AdaptsToLimited(Node *n, TypeExpr *want);
    bool GenIntoLimited(Node *n, TypeExpr *want, const string &dst, bool overlap);
    string BytesAddrOf(const Loc &lv);
    string GenRefVal(Node *child, Line ln);
    string GenXD(Node *n, TypeExpr *want);
    string GenTruth(Node *n);
    bool SpeculativeForm(Binary *b);
    Binary *ChainOp(Node *n);
    bool RangeTest(Binary *b, Node *&x, Node *&y);
    InlineBlock *BranchCall(Node *n);
    bool BranchChain(Node *n);
    void GenBranch(Node *n, bool when, string lbl, int exitscope = -1);
    bool Speculatable(Node *n, bool idxok, bool truth, int &budget);
    bool SpeculatablePlace(Node *n, bool idxok, int &budget);

    // The three per-node passes dispatch virtually (ast.h); the bodies live
    // together in codegen_nodes.h, delegating into the machinery here.
    string GenX(Node *n) {
        if (!substs.empty())
            if (auto s = substs.find(n); s != substs.end()) return s->second;
        if (auto it = fillvalues.find(n); it != fillvalues.end())
            return LoadLoc(it->second, it->second.t, n->line);
        auto x = n->CgX(*this);
        return Spills(n) && !IsCName(x) ? Snapshot(n->exprtype, x) : x;
    }
    // C compilers bound how deep an expression nests: clang to 256 brackets
    // (-fbracket-depth), the blocks around it included, and MSVC and TinyCC
    // by their parsers' stacks. So a scalar value whose expression nests
    // SPILLDEPTH levels deep or more is read into a temp, which leaves each
    // C expression a few brackets per level of SPILLDEPTH. HasStmts counts
    // such a node as having statements, which keeps operands before it in
    // order.
    static constexpr int SPILLDEPTH = 32;
    static bool NestsDeep(Node *n, int levels = SPILLDEPTH);
    bool Spills(Node *n);
    void GenAny(Node *n, Dst d) {
        if (fillvalues.count(n)) LeafAny(n, d);
        else n->CgAny(*this, d);
    }
    void GenStmt2(Node *n) { n->CgStmt(*this); }
    // GenAny for a value that stands in a statement's place -- a block's
    // tail, a function's, a match arm's -- under the value's own line, as
    // GenStmt puts a statement under its line (-g): a function whose body
    // is a match would charge every arm to the `fn` line.
    void GenAt(Node *n, Dst d) {
        auto outer = srcline;
        if (linedirs && n->line.line > 0) srcline = n->line;
        GenAny(n, d);
        srcline = outer;
    }

    string CtlValX(Node *n);
    void LeafAny(Node *n, const Dst &d);
    string GenFixedArrayLit(ArrayLit *al);
    string GenPtr(Node *n, string *stkout = nullptr);

    // ------------------------------------------------------------------
    // String literals: static byte data, C const since nothing can write it
    // (§9.5). As a slice: { data, len }. As a u8[...] value: a static
    // [lenfield][bytes] image.

    unordered_map<string, string> strdata;   // text -> raw byte array name.
    unordered_map<string, string> strval;                 // mangle+text -> value name.

    string StrRaw(const string &v);
    string GenStrBytes(StrLit *s);
    map<string, string> blobdata;
    string BlobRaw(const string &v);

    // ------------------------------------------------------------------
    // Binary operators. Operand exprtypes are already decayed and unified.

    TypeExpr *OperandT(TypeExpr *t);
    string GenVal(Node *n);
    string GenPureVal(Node *n);
    string GenOperandVal(Node *n, bool later);
    static bool IsCName(const string &x);
    bool HasStmts(Node *n);
    static bool EmitsStmts(Node *n);
    string GenEquality(TypeExpr *lt, const string &l, const string &r);
    string GenSliceEq(TypeExpr *st, const string &l, const string &r);
    string GenRangeEq(TypeExpr *elem, const string &ae, const string &an, const string &be,
                      const string &bn);
    enum VecElem { VE_F32, VE_F64, VE_U8, VE_I16, VE_U16, VE_U32, VE_U64 };
    void GenElemwiseInto(TypeExpr *t, TType op, Line line, const string &l,
                         const string &r, const string &dst,
                         bool lscalar = false, bool rscalar = false);
    void GenElemwiseNegInto(TypeExpr *t, Line line, const string &x, const string &dst,
                            bool bitnot = false);
    bool VecShape(TypeExpr *t, VecElem &ve, int64_t &n);
    string VecType(VecElem ve, int64_t n);
    string VecOperand(TypeExpr *t, VecElem ve, const string &x, bool scalar);
    string VecLoad(const string &vt, int64_t n, const string &v, bool scalar);
    void GenElemwiseLeaves(TypeExpr *t, const string &dst,
                           const function<string(TypeExpr *, const string &)> &leaf);
    void ElemwiseOperands(Binary *b, string &l, string &r);
    string GenElemwise(Binary *b, const string &l, const string &r);
    string GenSlice(SliceExpr *se, const string &into = "");

    // ------------------------------------------------------------------
    // Construction (§4.2/§4.3): writes a value front-to-back at a stack's
    // top, bumping it. All branches of value-producing control constructs
    // construct to the same destination; calls pass the stack down.

    void Bump(const string &stk, const string &n) { L("GS_BUMP(", TopW(stk), ", ", n, ");"); }

    void EmitValStore(const string &stk, TypeExpr *t, const string &x);
    void StoreWhole(const string &p, TypeExpr *t, const string &x);
    bool WholeStore(TypeExpr *t);
    void EmitLenCheck(IntStorage ls, const string &n, const char *what = "array length");
    void EmitLenStore(const string &stk, IntStorage ls, const string &n);
    void EmitBytesStore(IntStorage bs, const string &at, const string &bytes);
    string ReserveBytesWord(const string &stk, TypeExpr *at, const string &lenlv);
    void PatchBytesWord(const string &word, TypeExpr *at, const string &stk);
    void EmitArrayCount(const string &stk, TypeExpr *at, const string &lenlv, const string &n,
                        bool check);
    void EmitVarintStore(const string &stk, const string &x);
    void EmitRelRangeCheck(TypeExpr *rt, const string &off, Line ln, bool inroot);
    RelFacts RelValue(Node *v);
    bool RelSlotApart(TypeExpr *rt, TypeExpr *holder, int64_t off);
    string RelOffset(TypeExpr *rt, const string &org, const string &rv, Line ln, RelFacts f);
    void EmitRelStoreAt(const string &fa, TypeExpr *rt, const string &rv, Line ln, bool inroot,
                        RelFacts f = {});
    void EmitRelStore(const string &stk, TypeExpr *rt, const string &rv, Line ln,
                      RelFacts f = {});
    void EmitRelSelfAt(const string &fa, TypeExpr *rt, int64_t fieldoff, Line ln,
                       bool inroot = true);
    void EmitRelSelfStore(const string &stk, TypeExpr *rt, int64_t fieldoff, Line ln);
    bool HasRelRef(TypeExpr *t);
    bool IsFlatFixed(TypeExpr *t);
    bool NeedsResultLocation(TypeExpr *t) { return IsFix(t) && t->kind != TY_REF && HasRelRef(t); }
    bool HasSelfRelRef(TypeExpr *t);
    void NoSelfRelCopy(Node *val);
    void EmitLinearEmpty(const string &lv, TypeExpr *t);
    string LinearPlace(Node *n, TypeExpr *t);
    bool HasUninitSlots(TypeExpr *t);

    // A frame object's tail can hold a link to its separately allocated
    // header (§C.2). Such programs need integer address arithmetic and
    // have no size bound for self-relative stores (relrootmax = INT64_MAX).
    bool splitrelroot = false;
    // Otherwise the largest fixed root and GS_STACK_RESERVE bound the span.
    int64_t relrootmax = 0;

    void ComputeRelRootMax();
    void EmitCopyElems(const string &stk, TypeExpr *elem, const string &src, const string &n,
                       const string &bytes = "");

    // Element count + elements pointer of an array/slice-valued source node,
    // for construction and append. Understands string literals, slices, and
    // all array kinds (through references too).
    struct SrcElems {
        string elems, n;
        string bytes;   // As ArrView::bytes.
    };

    SrcElems GenSrcElems(Node *n);
    void GenConstruct(Node *n, const string &stk, TypeExpr *want = nullptr,
                      const string &lenlv = "");
    void ConstructFromLoc(Loc lv, TypeExpr *et, const string &stk, const string &lenlv, Line ln);
    bool CallBuildsAt(Call *c, TypeExpr *rt, TypeExpr *et, const string &lenlv);
    void ConstructCall(Call *c, TypeExpr *et, const string &stk, TypeExpr *want,
                       const string &lenlv);
    TypeExpr *AdtFrom(Node *n);
    void GenAdtAdapted(TypeExpr *from, TypeExpr *to, const Dst &d, Line ln,
                       const function<void(const Dst &)> &gen);
    Dst VariantBehindTag(TypeExpr *from, TypeExpr *to, const Dst &d, string &word);
    void GenCallAs(Call *c, TypeExpr *t, const Dst &d);
    void GenArrayFromLoc(Loc lv, TypeExpr *et, const string &stk, Line ln,
                         const string &lenlv = "");
    void EmitRzCopy(Loc lv, TypeExpr *et, const string &stk, const string &lenlv, Line ln);
    void FoBytes(TypeExpr *t, const string &obj, const string &p, bool tobytes);
    Loc FoView(const Loc &lv);
    void GenFoAsBytes(Node *n, const string &stk, TypeExpr *t, const string &lenlv);
    bool RzShape(TypeExpr *t, int64_t &prefix, TypeExpr *&elem);
    void GenVarEnumFromLoc(Loc lv, TypeExpr *et, const string &stk);
    void FixedLitAtStk(Node *n, const string &stk);
    void FixedLitAt(Node *n, const string &dst);
    void FixedLitAtLv(Node *n, const string &base, bool inroot);
    void FixedArrayLitAt(ArrayLit *al, const string &base, bool inroot);
    void StructLitAt(StructLit *sl, const string &base, bool inroot);
    void EmitValStoreTag(const string &stk, IntStorage ts, const string &x);
    string OpenVariant(const string &stk, EnumInst *ei, int vi);
    void CloseVariant(const string &word, const string &stk);
    // How many elements an array literal writes: its fill count, which the
    // checker evaluated into an IntLit (§4.2), or its element list's length.
    static int64_t LitCount(ArrayLit *al) {
        if (!al->fillval) return (int64_t)al->elems.size();
        assert(Is<IntLit>(al->fillcount));
        return ((IntLit *)al->fillcount)->val;
    }
    void GenArrayLit(ArrayLit *al, const string &stk, const string &lenlv = "",
                     TypeExpr *as = nullptr);
    static bool HasSelfInit(StructLit *sl);
    void GenStructLit(StructLit *sl, const string &stk, const string &lenlv = "");
    void GenFrameObjLit(StructLit *sl, StructInst *si, const string &stk, const string &obj);
    void GenFieldInits(StructLit *sl, const vector<Field> &fields, const vector<TypeExpr *> &ftypes,
                       const string &stk, const string &lenlv = "", const string &selfbase = "",
                       const Layout *layout = nullptr);

    // ------------------------------------------------------------------
    // Statements and control flow. GenAny routes a node's value to a Dst;
    // control constructs recurse so every branch reaches the same
    // destination (§4.3). Scopes mirror C braces -- all but a flat if's
    // then-block (IfExpr::flat), which shares the C block the if is in -- so
    // watermark base variables are in C scope wherever exits may restore them.

    bool termjump = false;   // The last emitted statement left via goto/return.

    void GenBlockInner(Block *b, Dst d, size_t first = 0, int exitscope = -1);
    size_t GenInlineArgs(Block *b);
    void GenStmt(Node *n);

    // ------------------------------------------------------------------
    // Loops. Shape: for (<init>; ; <incr>) { [cond exit] body restores cnt:; }
    // Goose break/continue always leave via gotos with explicit watermark
    // restores; C break/continue are never emitted for them, so nesting
    // inside generated switches stays safe. Every exit path restores only
    // the watermarks of declarations it ran past, so the continue label
    // sits after the fallthrough restores rather than sharing them.

    // A Goose loop's scope, open around the C loop or loops that run its body
    // (OpenLoop to CloseLoop): its body, its index and top-caching region, and
    // the divisors fixed for it.
    struct OpenedLoop {
        Block *body = nullptr;
        int si = -1, loopid = -1;
        vector<string> divisors;
    };
    OpenedLoop OpenLoop(Block *bodyb, Node *cond, const vector<const VarDef *> &binders,
                        const Dst &d);
    void CloseLoop(const OpenedLoop &lp);
    void GenLoopBody(const function<void()> &condexit, Block *bodyb, Dst d,
                     const string &forhead = "", Node *cond = nullptr, size_t first = 0,
                     vector<const VarDef *> binders = {});
    // C compiler bug workaround [msvc-dead-loop-guard] (test/cc_bugs/README.md):
    // the loops and statements GS_MSVC_BUG_LOOP_END goes behind. DO NOT drop it
    // or thin its places out: it does nothing for the program, but without it cl
    // 19.51 stops with an internal error on correct C.
    DeadLoops deadloops;
    void MsvcBugLoopEnd(const Node *n) {
        if (deadloops.apart.count(n)) L("GS_MSVC_BUG_LOOP_END");
    }
    static bool StraightCode(Node *n);
    // A line for the next GenLoopBody to put before its `for` (GS_IVDEP).
    string loophint;
    bool IterationsIndependent(ForLoop *f);
    bool InStraightLoop();
    static bool CallsRecursive(Node *n);

    // Divisors fixed for a loop being emitted, by DivisionKey: the C locals
    // holding the divisor's value as a u64, its gs_divu_gen magic and its
    // shift, or as a u32 and gs_divu32_gen's where `narrow` (HoistDivisors).
    // `zeronone`: only a zero divisor leaves it without a magic; `u128none`:
    // only a zero divisor or a C compiler without 128-bit products.
    struct DivMagic { string val, magic, more; bool narrow, zeronone, u128none; };
    unordered_map<string, DivMagic> divmagic;
    // The variables of the specialization being emitted that a reference is
    // made to somewhere in it (RefdLocals), for refdspec.
    set<const VarDef *> refdlocals;
    FnSpec *refdspec = nullptr;
    // A `/` or `%`, or a `/=` or `%=` dividing its target (AsDivision): the
    // plain operator, the dividend's type, the divisor, and whether BCE found
    // a signed one to be of nonnegative operands (Binary::nonneg, which BCE
    // judges for no compound assignment).
    struct Division { TType op; TypeExpr *t; Node *divisor; bool nonneg, safediv; };
    static bool AsDivision(Node *n, Division &dv);
    bool LoopDivisible(const Division &dv);
    static bool NarrowDivision(const Division &dv);
    string DivisionKey(const Division &dv, const VarDef **root = nullptr, bool *path = nullptr);
    string FixedDivX(const Division &dv, const string &l, const function<string(bool)> &plain,
                     Line line);
    string DivisorKey(Node *n, const VarDef **root = nullptr, bool *path = nullptr);
    string DivisorValue(Node *n, string &ok);
    const set<const VarDef *> &RefdLocals();
    vector<string> HoistDivisors(Block *loopbody, Node *cond, const vector<const VarDef *> &binders);
    void GenBreakPath(Node *val, bool pm_exit = false);

    // Loops run in blocks of iterations (ForLoop::stripk, ForLoop::sumred):
    // a loop over whole blocks, then the rest one iteration at a time, each
    // running a copy of the body. A copy names the locals it declares afresh
    // (NameScope), so a body qualifies only where nothing is bound to its
    // locals once per function (Dupable).
    struct NameScope {
        CodeGen &cg;
        unordered_map<const VarDef *, string> vnames, vstk;
        unordered_map<const VarDef *, pair<string, string>> vpool;
        explicit NameScope(CodeGen &_cg)
            : cg(_cg), vnames(_cg.vnames), vstk(_cg.vstk), vpool(_cg.vpool) {}
        ~NameScope() {
            cg.vnames = std::move(vnames);
            cg.vstk = std::move(vstk);
            cg.vpool = std::move(vpool);
        }
    };
    // The terms of an in-order float sum computed ahead per block.
    static constexpr int SUMBLOCK = 8;
    // A loop over an array whose length BCE bounds by a constant is bounded
    // by that constant instead where the C compiler will unroll it whole
    // into few enough exits: a small bound and a small body (ForLoop::CgStmt).
    static constexpr int64_t MAXTRIPBOUND = 8;
    static constexpr int MAXTRIPBODY = 48;
    // Nodes whose value codegen spells as given text instead: a strip-mined
    // loop's `i % K`, which is its inner counter in a block.
    unordered_map<const Node *, string> substs;
    bool DupLocal(VarDef *v);
    bool Dupable(Node *n);
    int BlockSize(ForLoop *f);
    // A loop's C header, under the independence pragma where the loop is a
    // `simd for` emitted in place (§11.3), and under the assertion alone
    // where nobody asked for lanes (ForLoop::indep).
    string SimdHead(const ForLoop *f, const string &header) {
        auto marked = (f->par & PF_SIMD) && !(f->par & PF_PAR);
        if (!marked && !f->indep) return header;
        if (marked) {
            loophint.clear();
            fnsimd = std::max(fnsimd, SL_CC);
        }
        return cat(marked ? "GS_SIMD_LOOP\n" : "GS_INDEP_LOOP\n",
                   string((size_t)ind * 4, ' '), header);
    }
    // The integer reductions of a marked loop (§11.3) whose variables this
    // function reaches through a pointer, a captured variable of a nested
    // function or a chunk's accumulator (GenParFork): each is accumulated in
    // a local over the loop, loaded ahead of it and stored once behind it.
    // Through the pointer every iteration would read and write one address,
    // which is a dependence between iterations in memory, the one thing the
    // loop's pragma tells the C compiler there is none of (GS_SIMD_LOOP):
    // clang then vectorizes an accumulation under a condition into sums that
    // lose most of it.
    struct ReduceLocals {
        CodeGen &cg;
        vector<pair<VarDef *, string>> held;    // The variable, and its pointer's name.
        ReduceLocals(CodeGen &_cg, const ForLoop *f) : cg(_cg) {
            for (auto &[vd, op] : f->reductions) {
                if (vd->type->kind == TY_FLT || !cg.fvptr.count(vd)) continue;
                auto ptr = cg.VName(vd);
                auto acc = cg.Unique2(cat(ptr, "_acc"));
                cg.L(cg.CT(vd->type), " ", acc, " = *", ptr, ";");
                cg.vnames[vd] = acc;
                cg.fvptr.erase(vd);
                held.push_back({ vd, ptr });
            }
        }
        ~ReduceLocals() {
            for (auto &[vd, ptr] : held) {
                cg.L("*", ptr, " = ", cg.vnames[vd], ";");
                cg.vnames[vd] = ptr;
                cg.fvptr.insert(vd);
            }
        }
    };
    string AtLeastLeft(TypeExpr *ct, const string &hi, const string &ctr, int k, bool fromzero);
    // A `simd for` lowered to lanes and masks (codegen_spmd.h). GOOSE_SPMD=0
    // in the environment leaves every marked loop to the C compiler,
    // --simd-report (or GOOSE_SPMD_REPORT=1) says of each one whether it was
    // lowered, and GOOSE_SPMD_GUARD=1 tests every arm of a varying `if` for a
    // lane before running it, the short ones included, to measure what that
    // costs.
    bool spmdon = true, spmdreport = false, spmdguard = false, spmdgather = false, spmdlut16 = false;
    // GOOSE_SPMD_RANGES=0 computes every 64-bit integer of a lowered loop in
    // 64-bit lanes, whatever range bounds-check elimination recorded for it
    // (Ast::lanefacts). GOOSE_SPMD_RANGECHECK=1 tests those ranges while the
    // lowered loop runs, and keeps the bounds checks BCE elided in it: a
    // range or an elision that is wrong shows as an abort of the lowered
    // loop alone (test/spmd_fuzz.py). GOOSE_SPMD_ENTRY=0 fails every loop's
    // entry test, so that the loop behind it runs.
    bool spmdranges = true, spmdcheck = false, spmdentry = true;
    // GOOSE_SPMD_SUMS=1 runs a lowered loop with a reduction in lanes under
    // every C compiler and at every width, those where they do not pay
    // (Spmd::When) included.
    bool spmdsums = false;
    // Emitting the vector loop of a lowered `simd for`: the scalar emitter's
    // own struct arithmetic there stays member by member (GenElemwiseInto).
    bool spmdbody = false;
    // A loop was lowered, so the program's C needs the lane layer's
    // intrinsics implementation (runtime_lanes.h) after the runtime.
    bool spmdlowered = false;
    set<string> spmdnoted;
    // In the body of a loop with a float reduction: writes what hands the
    // first `n` of each gs_lane<k> over to the blocks they are of, a lane an
    // iteration (EmitParBody).
    function<void(const string &)> spmdtake;
    void SpmdNote(const ForLoop *f, const string &msg);
    string SpmdLoop(ForLoop *f, TypeExpr *ct, const string &ctr, const string &lov, const string &hiv,
                    bool fromzero, const function<void(const string &, const string &)> &scalar,
                    const ArrView *seq = nullptr);
    void GenBodyCopy(Block *bodyb, int si, size_t first = 0);
    void GenBlocked(ForLoop *f, int k, const string &more, const string &step,
                    const function<void()> &bind, const string &cond, bool tail);

    // ------------------------------------------------------------------
    // Exits delivering a value: where the receiver expects it (§7.3, §7.9).

    void EnterDst(int si, const Dst &d);
    void DeclareTop0(size_t at, int indent, const string &name, const string &stk);
    string ScopeTop0(int si);
    string DstTop0(size_t i);
    const NrvoDest *NrvoBoundAt(Node *val, const string &stk, const string &lenlv);
    string ExitStart(Node *val, const string &stk, const string &lenlv, int open0,
                     TypeExpr *t = nullptr);
    void LandValue(const string &stk, const string &top0, const string &start, TypeExpr *t,
                   const string &lenlv);
    string GenExitValue(Node *val, int si);

    // ------------------------------------------------------------------
    // Declarations and assignment.

    void BindLocal(VarDef *d, Node *init, bool forlocal = true);
    Dst DeclStackLocal(VarDef *d, bool forlocal);
    string GenPrefVal(Node *n);
    string Unique2(const string &base);
    void GenRelAssign(Loc lv, Node *lval, Node *rhs, Line ln);
    void GenRebind(Assign *a, Loc lv);

    // ------------------------------------------------------------------
    // Returns: normal, forwarding a multi-value call, exiting an inlined
    // body, and long-distance (§7.9).

    vector<string> GenForward(Call *c, const vector<TypeExpr *> &rets, const vector<Dst> &chans);
    void GenNormalReturn(const vector<Node *> &vals);

    // The bytes the prefix of a variable array of this type reserves ahead of
    // the elements. A varint count takes the one byte that covers counts
    // under 128.
    int64_t PrefixBytes(TypeArray *a) {
        auto ls = LenStore(a);
        return (ls == IS_VARINT ? 1 : IntSize(ls)) + BytesWord(a);
    }

    void EmitPrefixPatch(const string &pref, TypeArray *a, const string &stk, const string &count,
                         const string &elems);
    void EmitNrvoFinish(const NrvoDest &nd);
    void Epilogue(const string &retv);
    void PropagateReturn(const string &rfval);
    void GenFromReturn(Return *r);

    void EnsureFromChannels(FnSpec *t);
    string FromChannels(FnSpec *t, const string &tid);

    // ------------------------------------------------------------------
    // Calls. Returns one entry per return value: a C expression for fixed
    // values, the value's base pointer for bytes-class ones. d0 is the
    // preferred destination for the first return (in-place construction);
    // alldst supplies destinations for every return (multi-value receives).

    string CallVal0(Call *c, const string &r0, TypeExpr *want = nullptr);
    Loc CallResLoc(Call *c, const string &r0);
    string BytesResultBase(const Dst &dd, string &stk);
    void EmitSlidePrefix(const string &base, TypeArray *a, const string &stk, const string &lenlv);
    vector<string> EmitCall(Call *c, Dst d0, vector<Dst> *alldst = nullptr);
    void EmitCallInto(Call *c, vector<Dst> &dsts);
    vector<string> EmitExternCall(Call *c, FnSpec *sp);
    string ExternProto(FnSpec *sp);
    vector<Node *> CallArgNodes(Call *c, size_t nparams);
    // Returns whether it lent the callee a variable of the caller's
    // (StableArg), which the call's results must not be written into while
    // the callee may still read it.
    bool EmitArg(FnSpec *sp, const vector<Node *> &an, size_t i, vector<string> &args,
                 bool later);
    // The Idents that are the only one naming their variable in a spec,
    // outside any loop the variable is not declared in and outside deferred
    // bodies and nested functions (SingleUses): nothing reads the variable
    // after them. Made on first asking.
    map<FnSpec *, set<const Ident *>> singleuses;
    const set<const Ident *> &SingleUses(FnSpec *sp);
    // A callee building a result at its location (NeedsResultLocation).
    bool BuildsAtLocation(FnSpec *sp);
    bool MovableArg(FnSpec *sp, Node *n, TypeExpr *pt);
    // A PtrAbi argument whose value is a call result in a temporary of its
    // own, which dies at the call: the callee can have it without a copy.
    bool DiesAtCall(Node *n, TypeExpr *pt);
    // A PtrAbi parameter its function never writes (ParamUnwritten), and a
    // variable of the caller's whose storage nothing but the caller can
    // write (StableArg): such an argument is passed as a pointer to the
    // variable itself, with no copy.
    map<FnSpec *, vector<bool>> unwrittenparams;
    map<FnSpec *, set<const VarDef *>> writablealiased;
    const set<const VarDef *> &WritableAliased(FnSpec *sp);
    bool ParamUnwritten(FnSpec *sp, size_t i);
    bool StableArg(Node *n, TypeExpr *pt);
    // A spec's read-only by-pointer parameters that it hands, at their only
    // use, to a parameter that changes them (ConsumedParam); made once per
    // spec, as its callers and its own body must agree on them.
    map<FnSpec *, set<const VarDef *>> consumedparams;
    bool ConsumedParam(FnSpec *sp, const VarDef *v);
    // An inlined body's named result of PtrAbi type, bound at the block's
    // fresh destination for the block's extent (OpenIbFixed): its
    // declaration and every return that hands it back share that storage.
    map<const VarDef *, string> ibfixed;
    const VarDef *OpenIbFixed(InlineBlock *ib, const Dst &d);
    Dst FreshLv(const string &s, TypeExpr *t) const {
        Dst d { DK_LVALUE, s, t };
        d.fresh = !noelide;
        return d;
    }
    // Read-only scalar `let` free variables travel by value instead of T *,
    // avoiding address-taken stack spills in callers and pointer reloads in
    // nested functions and `par for` thunks.
    static bool FvByValue(const VarDef *fv) {
        if (!fv || fv->isvar || fv->assigned_after || fv->addrtaken || fv->reusable || fv->refwrite || fv->isglobal || !fv->type)
            return false;
        auto k = fv->type->kind;
        if (k == TY_INT) return fv->type->intstorage != IS_VARINT;
        return k == TY_FLT || k == TY_BOOL;
    }
    // Whether `fv` is a `par for` chunk freevar proven non-aliasing by `ParCheck::Apart` (`CP-136`).
    static bool EraseZeroSpec(FnSpec *sp) {
        return sp && sp->sf && !sp->sf->isextern && !sp->sf->isexport;
    }
    static bool CanEraseZeroVar(const VarDef *d) {
        return d && !d->isglobal && !d->captured && !d->addrtaken && !d->refwrite;
    }
    bool EraseZeroParam(FnSpec *sp, size_t i) {
        return EraseZeroSpec(sp) && i < sp->argtypes.size() && i < sp->params.size() &&
               ZeroField(sp->argtypes[i]) && CanEraseZeroVar(sp->params[i]);
    }
    bool ParRestrictFv(FnSpec *, const VarDef *) const { return false; }
    bool ParRestrictSliceFv(FnSpec *, const VarDef *) const { return false; }
    void EmitFvArg(FnSpec *callee, const VarDef *orig_fv, const VarDef *fv, vector<string> &args);
    static string JoinArgs(const vector<string> &args);
    void EmitSpecInvoke(Call *c, FnSpec *sp, const string &callee, vector<string> &args,
                        const vector<Node *> &an, Line ln, string &retout, bool declret);
    vector<string> EmitSpecCall(Call *c, FnSpec *sp, Dst d0, vector<Dst> *alldst);
    bool NeedsReprefix(const Dst &d, TypeExpr *rt);
    void EmitReprefix(FnSpec *sp, const Dst &dd, const string &base, const string &cnt);
    void EmitRfCheck(FnSpec *callee);
    vector<string> EmitFvCall(Call *c, Dst d0);
    vector<string> EmitDispatch(Call *c, Dst d0, vector<Dst> *alldst);

    // ------------------------------------------------------------------
    // Builtins (§3.3, §3.7, §5.4, §9.3, §11.2). Emitted inline; only I/O, division,
    // varints, and thread/queue machinery call into the runtime.

    unordered_map<string, string> queues;   // Element type mangle -> queue global.

    string QueueFor(TypeExpr *t);
    Loc RecvLoc(Node *n);
    string LenCast(const Loc &lv);
    vector<string> EmitBuiltin(Call *c, Dst d0);

    // ------------------------------------------------------------------
    // Text forms (§3.7): print, str and format share them. A scalar's text
    // comes from a gs_fmt_* runtime helper writing at most GS_FMT_MAX bytes;
    // a u8 array or slice contributes its bytes as they are, and any other
    // value renders structurally into a u8[>..] builder, or through a user
    // `format` overload recorded on the call for its type.

    TypeExpr *growu8 = nullptr;
    TypeExpr *GrowU8();
    Loc TempBuilder();
    Call *FmtContext(Call *c, Node *arg);
    FnSpec *FmtSpecFor(Call *c, TypeExpr *t);
    bool SimpleText(Call *c, TypeExpr *t);
    void RenderLit(Loc &out, const string &text);
    void RenderN(Loc &out, const string &nexpr);
    void RenderLoc(Loc &out, Loc lv, TypeExpr *t, bool nested, Call *c, Line ln);
    void RenderVariant(Loc &out, Loc lv, TypeExpr *t, Call *c, Line ln);
    string RefArg(const Loc &lv, TypeExpr *sub, Line ln);
    string PrefArg(const Loc &lv, Line ln);
    void EmitUserFormat(Loc &out, Loc lv, FnSpec *sp, Line ln);

    // A type that reaches itself through references renders the levels of a
    // value below the first through a C function of its own, which calls
    // itself for the level below: the value is as deep as its references go
    // (RenderFn). No format overload renders a part of such a type (the
    // checker's CheckPrintable), so one function serves every rendering.
    struct RenderFnReq {
        TypeExpr *t = nullptr;
        Line ln;
        string sig;
    };
    unordered_map<string, string> renderfns;   // Type mangle -> function name.
    vector<RenderFnReq> renderqueue;
    vector<TypeExpr *> rendering;   // The nominal types RenderLoc is inside of here.
    string RenderFn(TypeExpr *t, Line ln);
    void EmitRenderCall(Loc &out, const Loc &lv, TypeExpr *t, Line ln);
    void EmitRenderFn(RenderFnReq r);
    Loc RenderedLoc(Node *a);
    Loc RenderToTemp(Node *a, Call *c);
    string FmtCall(Node *a, const string &dst);
    void EmitFormatInto(Loc lv, Node *a, Line ln, Call *c);
    vector<string> EmitStr(Call *c, vector<Node *> &an, Dst d0, Line ln);
    void EmitLeCheck(Line ln);
    void PayloadOf(Node *n, string &src, string &sz);
    void AppendBytes(const Loc &lv, const string &src, const string &n, Line ln);
    vector<string> EmitBytesOf(Call *c, vector<Node *> &an, Line ln);
    vector<string> EmitToBytes(vector<Node *> &an, Dst d0, Line ln);
    vector<string> EmitFromBytes(Call *c, vector<Node *> &an, Dst d0, Line ln);

    // The u8[>..] / T[>..] destination a builtin result is built at: the
    // caller's when it has one, else a fresh temporary named by `hdr`. A
    // value slot (a u8[] field or element) has no length lvalue, and takes
    // the count in a prefix reserved in front of the elements instead.
    struct RzDest {
        string stk, lenlv, hdr, pref, elems;
        TypeArray *at = nullptr;   // As NrvoDest::at, where `pref` is reserved.
    };

    RzDest OpenRzDest(TypeExpr *t, Dst d0, Line ln, const char *what);
    void CloseRzDest(RzDest &rd, const string &count);
    string NewElemResult(const string &e, TypeExpr *elem, const Loc &lv, Line ln);
    vector<string> EmitPush(vector<Node *> &an, Line ln, bool nobc);
    string ElemValue(Node *n, TypeExpr *elem);
    void StoreElemAt(Node *n, TypeExpr *elem, const string &e, const string &ev, Line ln);
    bool CheckFillBytes(Node *n, TypeExpr *t, int &byte);
    bool UniformFillByte(Node *n, TypeExpr *t, int &byte);
    void EmitAppend(vector<Node *> &an, Line ln, bool nobc);
    vector<string> EmitAlloc(Call *c, vector<Node *> &an, Line ln);
    vector<string> EmitSlicePool(Call *c, vector<Node *> &an, Line ln);
    string SpanArgs(const Loc &lv);
    string PlaceRun(const Loc &lv, const string &n);
    string SliceLen(Node *n, TypeExpr *elem, Line ln, const char *error = "GS_E_SLICELEN",
                    Node *msg = nullptr);
    string FailCall(const char *error, Node *msg, Line ln);
    void EmitSliceExtend(const Loc &lv, const string &end, int64_t esz);
    void EmitDefaultElems(const ArrView &v, const string &first, const string &count, Node *init);
    bool BulkDefaultLoop(ForLoop *loop);

    // thread_spawn(worker, args...): pack the flat arguments contiguously on
    // a scratch stack, hand them to the runtime, unpack in a per-worker thunk.
    unordered_map<FnSpec *, string> thunks;

    vector<string> EmitThreadSpawn(Call *c, vector<Node *> &an);
    string EnsureThreadThunk(FnSpec *sp);
    void EmitThreadThunk(FnSpec *sp, int64_t stacks);
    // The image of a resizable value at a scratch stack's top: [int64 count]
    // [fixed fields][tail elements] (queue elements and copied globals).
    void EmitRzImage(Loc src, TypeExpr *t, const string &stk, Line ln);

    // ------------------------------------------------------------------
    // Function bodies.

    void DetectNrvo(FnSpec *sp, bool er);
    // What a specialization's C declaration says besides its signature.
    // In multi-TU / split builds functions live in separate units, so omit GS_INLINE
    // (always_inline) on cross-TU prototypes/definitions.
    string FnAttrs(FnSpec *sp) const {
        string a;
        auto h = sp->sf ? ParseFnHintNotes(sp->sf->notes) : FnHintFlags {};
        bool can_force_inline = sp->sf && !sp->sf->isrec && !sp->incycle && !sp->sf->coro &&
                                !sp->sf->issimd && !sp->sf->isexport && !sp->sf->isthread;
        bool want_noinline = sp->outofline || h.noinl;
        bool want_inline = (sp->cinline || h.inl) && can_force_inline;
        if (h.hot && !h.cold) a += "GS_HOT ";
        if (h.cold) a += "GS_COLD ";
        if (auto it = (ro_sinfo ? *ro_sinfo : sinfo).find(sp); it != (ro_sinfo ? *ro_sinfo : sinfo).end()) {
            if (it->second.pure_attr == 2) a += "GS_CONST ";
            else if (it->second.pure_attr == 1) a += "GS_PURE ";
        }
        if (want_noinline) a += "GS_NOINLINE ";
        else if (want_inline && !multitu && !splitbuild) a += "GS_INLINE ";
        return a;
    }
    const VarDef *NamedResult(Block *fnbody, SFunction *target, size_t nrets, size_t resultidx);
    const VarDef *OpenIbNrvo(InlineBlock *ib, const Dst &d);
    void PlanTopClasses(FnSpec *sp);
    bool RefTopsOk(FnSpec *sp, bool farreturn);
    void ResetFnState();
    string EnsureEr(FnSpec *sp);
    void EmitSpec(FnSpec *sp, bool er = false);
    // The instruction-set levels above the baseline a function may have a
    // version for; runtime.h names them (GS_SIMD_TARGET1, ...).
    static constexpr int SIMD_LEVELS = 2;
    // The `simd for` loops of the function being emitted, which give it
    // versions (§11.3): none; some, each left to the C compiler's
    // vectorizer; or at least one lowered to lanes.
    enum SimdLoops { SL_NONE, SL_CC, SL_LANES };
    SimdLoops fnsimd = SL_NONE;
    void EmitSimdVersions(bool declared, bool lowered, const string &linkage, const string &ret,
                          const string &name, const string &params, const string &fnbody,
                          vector<string> *names);

    // ------------------------------------------------------------------
    // Globals (§11.1): C globals plus dedicated data stacks for nonfixed
    // ones; initializers run in declaration order before main.

    // Globals whose declaration carries a C initializer, so gs_init_globals
    // has nothing left to do for them (§11.1), with the initializer, which
    // a later global's initializer naming one is spelled out from.
    map<const VarDef *, Node *> gstatic;
    // Constant globals of flat fixed type whose initializer has no static
    // spelling: a C static of its own that gs_init_globals fills once, read
    // in place by every instance (§11.2) rather than copied to a worker.
    set<const VarDef *> gshared;

    // Spelling out more elements of a fill or a string than this would trade
    // startup work for source size; such a value keeps its runtime
    // initialization, a loop or a copy, as a shared static (gshared). Listed
    // elements are spelled out either way. Nested fills divide the budget
    // between their copies, including fills reached through a named constant.
    static constexpr int64_t MAXSTATICELEMS = 256;

    bool StaticInitX(Node *n, TypeExpr *t, string &out, int64_t budget = MAXSTATICELEMS);
    void EmitGlobalDecls();
    void InitGlobalValue(VarDef *d, Node *init);
    void EmitGlobalInit();
    string GlobalLenLv(VarDef *d);
    void InitGlobalStack(VarDef *d);
    void EmitProgramInit();
    void EmitExports();
    string MainCall();
    void EmitMain();

    // ------------------------------------------------------------------
    // Identical functions (codegen_merge.h). Specializations that differ
    // only in their key often have the same C, but for the names of the
    // functions they call and the numbers of their long-distance returns:
    // MergeSpecs keeps one function of each such group.

    // A function EmitSpec wrote: where it lies in `code`, and the names it
    // defines there (its own, then a simd function's versions).
    struct SpecText {
        FnSpec *sp;
        bool er;
        size_t thunk_begin, begin, end;
        vector<string> names;
    };
    vector<SpecText> spectexts;
    void MergeSpecs();

    // Odin-style sharded multi-TU C emission (for `goose build`): one shared
    // common.h, one main_shard.c (globals/init/exports/main), and per-source-file
    // function shards so editing one Goose file recompiles only one tiny C shard.
    static void SplitDataDecls(const string &raw, string &ext_decls, string &defs) {
        size_t i = 0, n = raw.size();
        while (i < n) {
            if (raw[i] == '\n') { i++; continue; }
            if (raw[i] == '#') {
                auto e = raw.find('\n', i);
                e = e == string::npos ? n : e + 1;
                auto line = string_view(raw).substr(i, e - i);
                ext_decls.append(line);
                if (line.rfind("#if", 0) == 0 || line.rfind("#else", 0) == 0 ||
                    line.rfind("#endif", 0) == 0)
                    defs.append(line);
                i = e;
                continue;
            }
            // Find statement end `;\n` outside string literals and brace blocks.
            auto start = i;
            int depth = 0;
            bool instr = false;
            size_t eq_pos = string::npos;
            while (i < n) {
                char c = raw[i];
                if (instr) {
                    if (c == '\\' && i + 1 < n) i++;
                    else if (c == '"') instr = false;
                } else {
                    if (c == '"') instr = true;
                    else if (c == '{') depth++;
                    else if (c == '}') depth--;
                    else if (depth == 0 && c == '=' && eq_pos == string::npos &&
                             i > start && raw[i - 1] == ' ' && i + 1 < n && raw[i + 1] == ' ')
                        eq_pos = i - 1;
                    else if (depth == 0 && c == ';') {
                        i++;
                        if (i < n && raw[i] == '\n') i++;
                        break;
                    }
                }
                i++;
            }
            auto stmt = string_view(raw).substr(start, i - start);
            if (stmt.rfind("static ", 0) == 0) {
                auto nostatic = stmt.substr(7);
                defs.append(nostatic);
                if (eq_pos != string::npos) {
                    auto lhs_len = eq_pos - (start + 7);
                    Append(ext_decls, "extern ", nostatic.substr(0, lhs_len), ";\n");
                } else {
                    Append(ext_decls, "extern ", nostatic);
                }
            } else {
                ext_decls.append(stmt);
            }
        }
    }

    ShardedProgram EmitSharded(const string &filename, const string &preamble,
                               const string &runtime_ext_text, const string &incsec,
                               size_t max_shard_bytes = 256 * 1024) const {
        ShardedProgram sp;
        string ext_pdata, def_pdata, ext_data, def_data;
        SplitDataDecls(pdata, ext_pdata, def_pdata);
        SplitDataDecls(data, ext_data, def_data);

        // Split `protos` into per-function prototype entries so `common_h` stays tiny
        // (~55 KiB instead of ~550 KiB on 96k LOC) and editing a function signature in
        // one module only invalidates shards that actually reference that function.
        vector<string_view> proto_lines;
        unordered_map<string_view, uint32_t> proto_idx;
        string common_protos;
        {
            size_t p = 0, pn = protos.size();
            proto_lines.reserve(livespecs.size() + 64);
            proto_idx.reserve(livespecs.size() + 64);
            while (p < pn) {
                auto nl = protos.find('\n', p);
                auto end = nl == string::npos ? pn : nl + 1;
                string_view ln(protos.data() + p, end - p);
                p = end;
                auto lp = ln.find('(');
                if (lp != string_view::npos && lp > 0) {
                    size_t ne = lp;
                    while (ne > 0 && ln[ne - 1] == ' ') ne--;
                    size_t ns = ne;
                    while (ns > 0 && (isalnum((unsigned char)ln[ns - 1]) || ln[ns - 1] == '_')) ns--;
                    if (ns < ne) {
                        auto cname = ln.substr(ns, ne - ns);
                        if (proto_idx.emplace(cname, (uint32_t)proto_lines.size()).second) {
                            proto_lines.push_back(ln);
                            continue;
                        }
                    }
                }
                common_protos.append(ln);
            }
        }
        vector<uint32_t> proto_seen(proto_lines.size(), 0);
        uint32_t proto_stamp = 0;
        vector<uint32_t> matched_protos;
        auto collect_protos_with = [&](string_view body_text, vector<uint32_t> &seen,
                                       uint32_t &stamp, vector<uint32_t> &matched, string &out) {
            if (proto_lines.empty()) return;
            stamp++;
            matched.clear();
            const char *s = body_text.data();
            size_t i = 0, n = body_text.size();
            while (i < n) {
                unsigned char c = (unsigned char)s[i];
                if (c == '"') {
                    i++;
                    while (i < n && s[i] != '"') {
                        if (s[i] == '\\' && i + 1 < n) i++;
                        i++;
                    }
                    if (i < n) i++;
                    continue;
                }
                if (isalpha(c) || c == '_') {
                    size_t st = i++;
                    while (i < n && (isalnum((unsigned char)s[i]) || s[i] == '_')) i++;
                    size_t len = i - st;
                    // Every function in `protos` is either called (`cname(...)`) or a
                    // `gs_*` helper/thunk referenced by name; skip plain C keywords & locals.
                    if ((i < n && s[i] == '(') ||
                        (len >= 3 && s[st] == 'g' && s[st + 1] == 's' && s[st + 2] == '_')) {
                        auto it = proto_idx.find(string_view(s + st, len));
                        if (it != proto_idx.end() && seen[it->second] != stamp) {
                            seen[it->second] = stamp;
                            matched.push_back(it->second);
                        }
                    }
                } else {
                    i++;
                }
            }
            std::sort(matched.begin(), matched.end());
            for (auto idx : matched) out.append(proto_lines[idx]);
        };
        auto collect_protos = [&](string_view body_text, string &out) {
            collect_protos_with(body_text, proto_seen, proto_stamp, matched_protos, out);
        };

        Append(sp.common_h, "/* Generated by the Goose compiler from ", ReproPath(filename, 0), " (common.h) */\n",
               preamble,
               "\n/* ---- types ---- */\n#pragma pack(push, 1)\n", tdecls, ext_pdata,
               "#pragma pack(pop)\n\n/* ---- data decls ---- */\n", ext_data,
               "\n", runtime_ext_text, incsec,
               "\n/* ---- extern prototypes ---- */\n", extern_protos_text,
               "\n/* ---- prototypes ---- */\n", common_protos);

        // Partition spectexts by declaring source file so editing one .goose file
        // only invalidates that file's shard. Sub-split oversized single-file shards
        // (e.g. generated TLA+ checkers) into parallel C shards.
        string main_code;
        vector<vector<string>> by_file(ast.sources.size() + 1);
        vector<vector<vector<ShardSpecRange>>> ranges_by_file(ast.sources.size() + 1);
        vector<int> active_files;
        size_t pos = 0;
        for (auto &st : spectexts) {
            if (st.thunk_begin > pos) main_code.append(code, pos, st.thunk_begin - pos);
            int fidx = st.sp->sf->line.fileidx;
            size_t slot = (fidx >= 0 && (size_t)fidx < ast.sources.size()) ? (size_t)fidx : ast.sources.size();
            auto &parts = by_file[slot];
            auto &rparts = ranges_by_file[slot];
            if (parts.empty()) {
                active_files.push_back((int)slot);
                parts.emplace_back();
                rparts.emplace_back();
            } else if (parts.back().size() >= max_shard_bytes) {
                parts.emplace_back();
                rparts.emplace_back();
            }
            size_t off = parts.back().size();
            size_t len = st.end - st.thunk_begin;
            parts.back().append(code, st.thunk_begin, len);
            rparts.back().push_back({ st.sp, off, len });
            pos = st.end;
        }
        if (pos < code.size()) main_code.append(code, pos, code.size() - pos);
        sort(active_files.begin(), active_files.end());

        string main_protos;
        collect_protos(main_code, main_protos);
        sp.main_c.reserve(def_pdata.size() + def_data.size() + dl_tables_text.size() +
                          main_protos.size() + main_code.size() + 256);
        Append(sp.main_c, "#define GS_MAIN_TU 1\n#include \"gs_shard_common.h\"\n",
               "\n/* ---- data defs ---- */\n#pragma pack(push, 1)\n", def_pdata,
               "#pragma pack(pop)\n", def_data,
               "\n/* ---- dynamic extern tables ---- */\n", dl_tables_text,
               "\n/* ---- main prototypes ---- */\n", main_protos,
               "\n/* ---- runtime entry & helpers ---- */\n", main_code);

        // Parallelize per-shard prototype collection & assembly when >= 4 shards exist.
        struct RawShard {
            string name;
            string body;
            int fileidx = -1;
            vector<ShardSpecRange> specs;
        };
        vector<RawShard> raw_shards;
        raw_shards.reserve(active_files.size() * 2);
        for (int slot : active_files) {
            string stem;
            if (slot >= 0 && slot < (int)ast.sources.size()) {
                auto &fn = ast.sources[slot].first;
                auto sl = fn.find_last_of("/\\");
                auto base = sl == string::npos ? fn : fn.substr(sl + 1);
                auto dot = base.rfind('.');
                if (dot != string::npos) base = base.substr(0, dot);
                stem = cat("shard_", slot, "_", base);
            } else {
                stem = "shard_other";
            }
            for (auto &c : stem)
                if (!isalnum((unsigned char)c) && c != '_') c = '_';
            auto &parts = by_file[slot];
            auto &rparts = ranges_by_file[slot];
            if (parts.size() == 1) {
                raw_shards.push_back({ std::move(stem), std::move(parts[0]), slot, std::move(rparts[0]) });
            } else {
                for (size_t pi = 0; pi < parts.size(); pi++)
                    raw_shards.push_back({ cat(stem, "_", pi), std::move(parts[pi]), slot, std::move(rparts[pi]) });
            }
        }
        sp.shards.resize(raw_shards.size());
        sp.shard_fileidx.resize(raw_shards.size());
        sp.shard_specs.resize(raw_shards.size());
        sp.proto_lines.reserve(proto_lines.size());
        for (auto sv : proto_lines) sp.proto_lines.emplace_back(sv.data(), sv.size());
        auto build_one_shard = [&](size_t idx, vector<uint32_t> &seen, uint32_t &stamp,
                                   vector<uint32_t> &matched) {
            auto &rs = raw_shards[idx];
            string spr;
            collect_protos_with(rs.body, seen, stamp, matched, spr);
            sp.shard_fileidx[idx] = rs.fileidx;
            if (!spr.empty()) {
                size_t prefix_len = spr.size() + 1;
                for (auto &sr : rs.specs) sr.off += prefix_len;
                string full;
                full.reserve(prefix_len + rs.body.size() + 1);
                full.append(spr);
                full.push_back('\n');
                full.append(rs.body);
                sp.shards[idx] = { std::move(rs.name), std::move(full) };
            } else {
                sp.shards[idx] = { std::move(rs.name), std::move(rs.body) };
            }
            sp.shard_specs[idx] = std::move(rs.specs);
        };
        if (raw_shards.size() >= 4) {
            unsigned nt = EffectiveCompilerJobs(raw_shards.size(), 8u);
            atomic<size_t> si { 0 };
            vector<std::thread> spool;
            spool.reserve(nt);
            for (unsigned t = 0; t < nt; t++) {
                spool.emplace_back([&] {
                    vector<uint32_t> seen(proto_lines.size(), 0);
                    uint32_t stamp = 0;
                    vector<uint32_t> matched;
                    for (;;) {
                        auto idx = si.fetch_add(1, std::memory_order_relaxed);
                        if (idx >= raw_shards.size()) break;
                        build_one_shard(idx, seen, stamp, matched);
                    }
                });
            }
            for (auto &th : spool) th.join();
        } else {
            for (size_t idx = 0; idx < raw_shards.size(); idx++)
                build_one_shard(idx, proto_seen, proto_stamp, matched_protos);
        }
        return sp;
    }

    // Specs kept by MergeSpecs that stand in for >= 2 merged specializations:
    // resident incremental mode must not edit them in place (would hijack merged siblings).
    unordered_set<FnSpec *> merged_reps;

    // Phase 29B: Re-emit one single rechecked FnSpec for resident incremental shard splice.
    // Returns false if the edit violates frozen ABI/stack/sinfo invariants or introduces a
    // new C type, extern, prototype, or cross-shard symbol requiring a clean full rebuild.
    bool EmitSingleSpec(FnSpec *sp, string &fn_code, string &static_data) {
        if (!sp || !sp->sf || sp->sf->issimd || sp->sf->coro || merged_reps.count(sp)) return false;
        if (auto it = ernames.find(sp); it != ernames.end() && !it->second.empty()) return false;
        auto si_it = sinfo.find(sp);
        if (si_it == sinfo.end()) return false;
        const auto &cur_si = si_it->second;
        if (cur_si.pure_attr) return false;

        // Pre-validate body against frozen sinfo (ABI, stack depth, callee liveness, globals),
        // mirroring codegen_frames.h's CollectSpecs scan over RunChildren.
        bool abi_ok = true;
        set<TypeExpr *> named_seen;
        auto check_callee = [&](FnSpec *k) {
            if (!k || !k->live) { abi_ok = false; return; }
            auto cit = sinfo.find(k);
            if (cit == sinfo.end()) { abi_ok = false; return; }
            const auto &csi = cit->second;
            if ((csi.needssp && !cur_si.needssp) ||
                (csi.located && !cur_si.located) ||
                (csi.readsalltops && !cur_si.readsalltops) ||
                (csi.hasrf && !cur_si.hasrf)) {
                abi_ok = false; return;
            }
            for (auto g : csi.globals)
                if (!cur_si.globals.count(g)) { abi_ok = false; return; }
        };
        function<void(Node *)> check_abi = [&](Node *x) {
            if (!abi_ok || !x) return;
            if (!ast.globals.empty()) {
                NodeNamedArrays(x, named_seen, [&](VarDef *a, bool length) {
                    if (length && !cur_si.globals.count(a)) abi_ok = false;
                });
                if (!abi_ok) return;
            }
            if (x->exprtype && x->exprtype->kind != TY_VOID && x->exprtype->kind != TY_FN &&
                x->exprtype->kind != TY_GENERIC && NeedsStack(x->exprtype) && !cur_si.needssp) {
                abi_ok = false; return;
            }
            if (auto from = AdtFrom(x); from && NeedsStack(from) && !cur_si.needssp) {
                abi_ok = false; return;
            }
            if (auto c = Is<Call>(x)) {
                if (c->builtin < 0) check_callee(c->spec);
                for (auto d : c->dispatch) check_callee(d);
                for (auto &fs : c->fmtspecs) check_callee(fs.second);
                if (!abi_ok) return;
                if (c->spec && c->spec->sf->isextern && c->spec->sf->readsalltops && !cur_si.readsalltops) {
                    abi_ok = false; return;
                }
                if ((c->builtin == B_PRINT || c->builtin == B_EPRINT ||
                     c->builtin == B_THREAD_SPAWN || c->builtin == B_THREAD_SPAWN_CONTAINED ||
                     c->builtin == B_FORMAT) && !cur_si.needssp) {
                    abi_ok = false; return;
                }
                for (auto rt : c->rettypes)
                    if (NeedsStack(rt) && !cur_si.needssp) { abi_ok = false; return; }
                if (!c->dispatch.empty() && !cur_si.needssp) {
                    auto an_c = CallArgNodes(c, c->dispatch[0]->params.size());
                    auto check_dpos = [&](int pos) {
                        auto st = an_c[pos]->exprtype;
                        if (st && st->kind == TY_REF) st = st->ref->sub;
                        if (st && st->kind == TY_ENUM && st->enu->varmode) {
                            for (auto d : c->dispatch)
                                if (d->argtypes[pos]->kind != TY_REF) { abi_ok = false; return; }
                        }
                    };
                    if (!c->dispatchargs.empty()) { for (int pos : c->dispatchargs) check_dpos(pos); }
                    else check_dpos(c->dispatcharg);
                    if (!abi_ok) return;
                }
            } else if (auto vd = Is<VarDecl>(x)) {
                for (auto d : vd->defs)
                    if (d && d->type && d->type->kind != TY_VOID && d->type->kind != TY_FN &&
                        d->type->kind != TY_GENERIC && NeedsStack(d->type) && !cur_si.needssp) {
                        abi_ok = false; return;
                    }
            } else if (auto al = Is<ArrayLit>(x); al && al->exprtype && al->exprtype->kind == TY_SLICE &&
                       IsFix(al->exprtype->sub) && !cur_si.needssp) {
                auto count = LitCount(al);
                if (count > NativeValueLimit() / std::max<int64_t>(FixedSize(al->exprtype->sub), 1)) {
                    abi_ok = false; return;
                }
            } else if (auto m = Is<MatchExpr>(x); m && !m->lowered && !cur_si.needssp) {
                for (auto &arm : m->arms)
                    if (arm.binder && arm.binder->type && NeedsStack(arm.binder->type)) {
                        abi_ok = false; return;
                    }
            } else if (auto id = Is<Ident>(x)) {
                if (id->vdef && id->vdef->isglobal && id->vdef->type &&
                    (NeedsStack(id->vdef->type) || IsBytesT(id->vdef->type) || HoldsFatRef(id->vdef->type)) &&
                    !cur_si.globals.count(id->vdef)) {
                    abi_ok = false; return;
                }
            } else if (auto ret = Is<Return>(x)) {
                if (!ret->from.empty() && !cur_si.hasrf) { abi_ok = false; return; }
            }
            RunChildren(x, check_abi);
        };
        if (sp->body) check_abi(sp->body);
        if (!abi_ok) return false;

        fn_code.clear();
        static_data.clear();
        size_t prev_tdecls = tdecls.size();
        size_t prev_protos = protos.size();
        size_t prev_externs = usedexterns.size();
        size_t prev_pdata = pdata.size();
        size_t prev_data = data.size();
        size_t prev_specs = spectexts.size();
        size_t prev_erq = erqueue.size();
        size_t prev_rq = renderqueue.size();
        size_t prev_from = fromids.size();
        auto prev_filerefs = filerefs;
        auto prev_fileidx_refs = fileidx_refs;
        auto prev_locrefs = locrefs;
        auto prev_traprefs = traprefs;
        string saved_code;
        saved_code.swap(code);
        bool emit_ok = true;
        try {
            EmitSpec(sp, false);
        } catch (...) {
            emit_ok = false;
        }
        fn_code.swap(code);
        code.swap(saved_code);
        spectexts.resize(prev_specs);
        // Always roll back shard-local filerefs/locrefs maps so future edits in other shards
        // never reference a `static` symbol that was only emitted into this shard.
        filerefs = std::move(prev_filerefs);
        fileidx_refs = std::move(prev_fileidx_refs);
        locrefs = std::move(prev_locrefs);
        traprefs = std::move(prev_traprefs);
        if (!emit_ok || tdecls.size() != prev_tdecls || protos.size() != prev_protos ||
            usedexterns.size() != prev_externs || pdata.size() != prev_pdata ||
            erqueue.size() != prev_erq || renderqueue.size() != prev_rq ||
            fromids.size() != prev_from) {
            tdecls.resize(prev_tdecls);
            protos.resize(prev_protos);
            pdata.resize(prev_pdata);
            data.resize(prev_data);
            erqueue.resize(prev_erq);
            renderqueue.resize(prev_rq);
            return false;
        }
        if (data.size() > prev_data) {
            // Only accept clean single-line `static ` data definitions (string/loc/file literals);
            // fall back cleanly on any preprocessor directive or non-static global emission.
            string_view delta(data.data() + prev_data, data.size() - prev_data);
            size_t p = 0;
            bool data_ok = true;
            while (p < delta.size()) {
                auto nl = delta.find('\n', p);
                auto end = nl == string_view::npos ? delta.size() : nl + 1;
                auto ln = delta.substr(p, end - p);
                p = end;
                if (ln.empty() || ln[0] == '\n' || ln[0] == '/') { static_data.append(ln); continue; }
                if (ln.rfind("static ", 0) == 0) { static_data.append(ln); continue; }
                data_ok = false;
                break;
            }
            data.resize(prev_data);
            if (!data_ok) return false;
        }
        return true;
    }

    string extern_protos_text;
    string dl_tables_text;

    // ------------------------------------------------------------------
    // Driver.

    // The program's C, in two parts: between them the driver splices the
    // runtime's extern support (runtime_ext.h), which is written against
    // the types in the first.
    string head;     // Types and data.
    string result;   // Extern prototypes, prototypes and code.
    string ExportHeader();

    // Formats the #include directives emitted between runtime_ext.h and
    // extern prototypes. Kept outside the constructor so a run with both -o
    // and --jit can write paths relative to the .c file while feeding the
    // unrewritten paths to TinyCC's in-memory compile.
    static string IncludeSection(const vector<string> &headers) {
        string out = "\n/* ---- includes ---- */\n";
        for (auto inc : headers) {
            // Forward slashes even for a Windows path: a backslash inside a
            // header name is undefined, and every C compiler on Windows takes
            // the slash form.
            for (auto &c : inc) if (c == '\\') c = '/';
            Append(out, "#include \"", inc, "\"\n");
        }
        return out;
    }

    // Lightweight worker clone for lock-free parallel EmitSpec: shares frozen large
    // lookup tables (`used`, `sinfo`) by const pointer with zero copying
    // and bails back to serial on any global table miss for 100% byte-identical C.
    CodeGen(const CodeGen &m, WorkerTag)
        : ast(m.ast), is_worker(true), usedexterns(m.usedexterns), usesthreads(m.usesthreads),
          usespar(m.usespar), library(m.library), sharedlibrary(m.sharedlibrary),
          flat_c_abi(m.flat_c_abi), symbol_prefix(m.symbol_prefix),
          checkfree_exports(m.checkfree_exports), mainstacks_count(m.mainstacks_count), multitu(m.multitu),
          norfcheck(m.norfcheck), noelide(m.noelide), splitbuild(m.splitbuild), linedirs(m.linedirs),
          filerefs(m.filerefs), fileidx_refs(m.fileidx_refs), locrefs(m.locrefs),
          traprefs(m.traprefs),
          layouts(m.layouts), colinfos(m.colinfos), ro_used(&m.used), ixmangles(m.ixmangles),
          manglecache(m.manglecache), mangleowners(m.mangleowners), mangles(m.mangles),
          ctypes(m.ctypes), corebuiltins(m.corebuiltins), cdefined(m.cdefined),
          slicects(m.slicects), tagconstants(m.tagconstants),
          zerovars(m.zerovars), varianttypes(m.varianttypes), sizefns(m.sizefns), eqfns(m.eqfns),
          verifyfns(m.verifyfns), ro_sinfo(&m.sinfo), maxstacks(m.maxstacks), fromids(m.fromids),
          fromemitted(m.fromemitted), ernames(m.ernames),
          gstkexprs(m.gstkexprs), gnames(m.gnames), gstks(m.gstks), gpools(m.gpools),
          poolglobals(m.poolglobals), capturedvars(m.capturedvars),
          knownrootparams(m.knownrootparams), splitroots(m.splitroots), strdata(m.strdata),
          strval(m.strval), blobdata(m.blobdata), splitrelroot(m.splitrelroot),
          relrootmax(m.relrootmax), queues(m.queues), growu8(m.growu8), renderfns(m.renderfns),
          thunks(m.thunks), gstatic(m.gstatic), gshared(m.gshared) {}

    struct PreWarmItem {
        vector<Line> files;
        vector<TypeExpr *> types;
        vector<StrLit *> strs;
        vector<Line> callerlocs;
        vector<EnumInst *> enums;
    };
    vector<PreWarmItem> prewarm_items;

    // Deterministic serial pre-warm of types, file refs, strings, enum tags, and caller
    // locations collected in parallel by CollectSpecs so parallel workers hit >99% cache.
    void PreWarmSpecs() {
        unordered_set<TypeExpr *> warmed_types;
        warmed_types.reserve(256);
        auto warm_type = [&](TypeExpr *t) {
            if (!t || !warmed_types.insert(t).second) return;
            if (t->kind == TY_VOID || t->kind == TY_FN || t->kind == TY_GENERIC ||
                t->kind == TY_CONSTVAL || t->kind == TY_UNRESOLVED) return;
            if (t->kind == TY_INT && t->intstorage == IS_VARINT) return;
            if (t->kind == TY_REF && t->ref->lenstorage == IS_VARINT) return;
            if (t->kind == TY_ENUM && EIOf(t)) EnsureTagEnum(EIOf(t));
            if (IsFix(t) || IsFrameObj(t) || t->kind == TY_SLICE || t->kind == TY_REF) CT(t);
        };
        for (size_t i = 0; i < livespecs.size(); i++) {
            auto sp = livespecs[i];
            if (IsParBody(sp)) continue;
            if (fromids.count(sp)) EnsureFromChannels(sp);
            if (i >= prewarm_items.size()) continue;
            auto &pw = prewarm_items[i];
            for (auto l : pw.files) FileRef(l);
            for (auto t : pw.types) warm_type(t);
            for (auto s : pw.strs) StrRaw(s->val);
            for (auto l : pw.callerlocs) CallerLoc(l);
            for (auto ei : pw.enums) EnsureTagEnum(ei);
        }
        prewarm_items.clear();
        prewarm_items.shrink_to_fit();
    }

    void EmitSpecsParallel() {
        size_t n = livespecs.size();
        struct SpecResult {
            string text;
            SpecText st {};
            vector<StackCall> scalls;
            int stkown = 0;
            vector<string> locals;
            bool bailed = true;
        };
        vector<SpecResult> results(n);
        unsigned nthreads = EffectiveCompilerJobs((n + 15) / 16, 8u);
        if (nthreads <= 1) {
            for (auto sp : livespecs) if (!IsParBody(sp)) EmitSpec(sp);
            return;
        }
        // Launch workers directly; SliceRestrict is per-spec and reads only `sp`.
        atomic<size_t> next { 0 };
        atomic<size_t> nbail { 0 };
        atomic<bool> fatal { false };
        CompileError fatal_err { "" };
        std::mutex err_mu;
        auto t_par0 = chrono::steady_clock::now();
        const size_t chunk = std::clamp<size_t>(n / (nthreads * 4), 4, 16);
        vector<std::thread> pool;
        pool.reserve(nthreads);
        for (unsigned t = 0; t < nthreads; t++) {
            pool.emplace_back([&] {
                CodeGen w(*this, WorkerTag {});
                for (;;) {
                    if (fatal.load(std::memory_order_relaxed)) break;
                    size_t start = next.fetch_add(chunk, std::memory_order_relaxed);
                    if (start >= n) break;
                    size_t end = std::min(n, start + chunk);
                    for (size_t i = start; i < end; i++) {
                        auto sp = livespecs[i];
                        if (IsParBody(sp)) { results[i].bailed = false; continue; }
                        w.code.clear();
                        w.spectexts.clear();
                        w.stackcalls.clear();
                        w.stackown.clear();
                        try {
                            w.EmitSpec(sp);
                            auto &r = results[i];
                            r.text = std::move(w.code);
                            r.st = std::move(w.spectexts[0]);
                            if (auto it = w.stackcalls.find(sp); it != w.stackcalls.end())
                                r.scalls = std::move(it->second);
                            if (auto it = w.stackown.find(sp); it != w.stackown.end())
                                r.stkown = it->second;
                            r.locals.reserve(w.fnused.size());
                            for (auto &ln : w.fnused) r.locals.push_back(ln);
                            r.bailed = false;
                        } catch (const WorkerBail &) {
                            results[i].bailed = true;
                            nbail.fetch_add(1, std::memory_order_relaxed);
                        } catch (const CompileError &e) {
                            std::lock_guard<std::mutex> lk(err_mu);
                            if (!fatal.exchange(true)) fatal_err = e;
                            return;
                        }
                    }
                }
            });
        }
        for (auto &th : pool) th.join();
        if (fatal.load()) throw fatal_err;
        auto t_merge0 = chrono::steady_clock::now();

        // Pre-reserve exact total code size to avoid reallocations during merge.
        size_t total_text = code.size();
        for (auto &r : results) if (!r.bailed) total_text += r.text.size();
        code.reserve(total_text);

        // Deterministic serial merge in exact 0..N-1 order: insert each accepted
        // spec's locals into `allfnused` in order before any later bailed spec runs
        // `Unique`, guaranteeing 100% identical naming & byte-exact C output.
        unordered_set<string> added_globals;
        for (size_t i = 0; i < n; i++) {
            auto sp = livespecs[i];
            if (IsParBody(sp)) continue;
            auto &r = results[i];
            bool conflict = false;
            if (!r.bailed && !added_globals.empty()) {
                for (auto &ln : r.locals)
                    if (added_globals.count(ln)) { conflict = true; break; }
            }
            if (r.bailed || conflict) {
                vector<string> newly_added;
                used_log = &newly_added;
                EmitSpec(sp);
                used_log = nullptr;
                for (auto &u : newly_added) added_globals.insert(u);
                continue;
            }
            size_t base = code.size();
            code.append(r.text);
            r.st.thunk_begin += base;
            r.st.begin += base;
            r.st.end += base;
            spectexts.push_back(std::move(r.st));
            if (!r.scalls.empty()) {
                auto &dst = stackcalls[sp];
                dst.insert(dst.end(), r.scalls.begin(), r.scalls.end());
            }
            if (r.stkown > 0) stackown[sp] = std::max(stackown[sp], r.stkown);
            for (auto &ln : r.locals) allfnused.insert(ln);
        }
        if (getenv("GOOSE_CG_PROFILE")) {
            auto t_end = chrono::steady_clock::now();
            double par_ms = chrono::duration<double, milli>(t_merge0 - t_par0).count();
            double mrg_ms = chrono::duration<double, milli>(t_end - t_merge0).count();
            fprintf(stderr, "cg-par: n=%zu threads=%u bailed=%zu par=%.1fms merge=%.1fms\n",
                    n, nthreads, nbail.load(), par_ms, mrg_ms);
        }
    }

    // Extern-support C is an input to this emission, not process state that
    // the driver must install before constructing us. A function the extern
    // support declares gets no prototype here.
    CodeGen(Ast &_ast, string_view runtime_ext_text,
            bool _norfcheck = false, bool _library = false, bool _sharedlibrary = false,
            int64_t _maxstacks = 0, bool _noelide = false, bool _linedirs = false,
            bool _multitu = false, bool _slim_ext = false, bool _splitbuild = false,
            bool _flat_c_abi = false, const string &_symbol_prefix = "",
            const unordered_set<FnSpec *> *_checkfree_exports = nullptr,
            bool _spmdreport = false, bool checkonly = false, bool _spmdon = true,
            bool _reportaborts = false, bool _skip_merge_specs = false)
        : ast(_ast), slim_ext(_slim_ext), library(_library), sharedlibrary(_sharedlibrary),
          flat_c_abi(_flat_c_abi), symbol_prefix(_symbol_prefix),
          checkfree_exports(_checkfree_exports),
          multitu(_multitu), norfcheck(_norfcheck), noelide(_noelide), splitbuild(_splitbuild),
          linedirs(_linedirs), maxstacks(_maxstacks) {
        auto t_cg0 = chrono::steady_clock::now();
        spmdon = _spmdon;
        spmdreport = _spmdreport;
        reportaborts = _reportaborts;
        if (auto e = getenv("GOOSE_SPMD_REPORT")) spmdreport = spmdreport || (*e && *e != '0');
        if (spmdreport) spmdon = true;
        if (auto e = getenv("GOOSE_SPMD")) spmdon = *e != '0';
        if (auto e = getenv("GOOSE_SPMD_SUMS")) spmdsums = *e && *e != '0';
        if (auto e = getenv("GOOSE_SPMD_GUARD")) spmdguard = *e && *e != '0';
        if (auto e = getenv("GOOSE_SPMD_RANGES")) spmdranges = *e != '0';
        if (auto e = getenv("GOOSE_SPMD_RANGECHECK")) spmdcheck = *e && *e != '0';
        if (auto e = getenv("GOOSE_SPMD_ENTRY")) spmdentry = *e != '0';
        for (auto t : ast.alltypes)
            if (t->kind == TY_REF && t->ref->pool) poolglobals.insert(t->ref->pool);
        ComputeRelRootMax();
        for (auto sp : ast.fnspecs)
            if (sp->live && sp->body) FindParLoops(sp, sp->body);
        CollectSpecs();
        auto t_cs = chrono::steady_clock::now();
        for (auto &pl : parloops) {
            if (!sinfo[pl.spec].needssp) continue;
            Diagnostic d;
            d.where = LocOf(pl.loop->line);
            d.message = cat("the body of this ",
                            (pl.loop->par == (PF_PAR | PF_SIMD) ? "par simd for"
                             : (pl.loop->par & PF_PAR) ? "par for" : "simd for"),
                            " needs a data stack (§11.3): a variable-size value or a fixed value "
                            "larger than ", NATIVE_VALUE_LIMIT, " bytes, directly or in a function "
                            "it calls");
            d.text = ast.DiagnosticText(d);
            throw CompileError { d.text, { d } };
        }
        if (checkonly) return;
        for (auto sp : livespecs)
            for (auto fv : sinfo[sp].freevars) capturedvars.insert(fv);
        FindKnownRootParams();
        FindSplitRootParams();
        auto t_fr = chrono::steady_clock::now();
        // Zero means "no long-distance return in flight", which is also the
        // state every propagating function's ordinary exit leaves behind.
        if (!fromids.empty())
            Append(data, "#ifndef gs_rf\n", DataLinkage(), "GS_TLS int32_t gs_rf;\n#endif\n");
        EmitGlobalDecls();
        // Reserve C-ABI struct/enum names of declared extern fns before any
        // function body binds locals, so a local never bumps an extern typedef.
        for (auto sp : ast.fnspecs) {
            if (!sp->sf->isextern) continue;
            for (auto t : sp->argtypes) {
                CT(t);
                // CT only forward-declares a struct behind a pointer; an
                // adapter needs its fields too. Builders use gs_rref instead.
                if (t->kind == TY_REF && !IsResz(t->ref->sub)) CT(t->ref->sub);
            }
            for (auto t : sp->rets) CT(t);
        }
        // Prototypes for every live specialization, then their bodies.
        protos.reserve(livespecs.size() * 96);
        code.reserve(livespecs.size() * 512);
        for (auto sp : livespecs) {
            if (IsParBody(sp)) continue;   // Its prototype and body are the loop's (GenParFork).
            auto ret = SigRet(sp), params = SigParams(sp, false);
            Append(protos, FnLinkage(), FnAttrs(sp), ret, " ", sinfo[sp].cname, "(", params, ");\n");
        }
        auto t_pr = chrono::steady_clock::now();
        for (auto sp : livespecs) deadloops.Of(sp);
        bool can_parallel = !linedirs && !reportaborts && livespecs.size() >= 64;
        if (can_parallel) PreWarmSpecs();
        auto t_pw = chrono::steady_clock::now();
        if (can_parallel && !getenv("GOOSE_SERIAL_CG")) EmitSpecsParallel();
        else for (auto sp : livespecs) if (!IsParBody(sp)) EmitSpec(sp);
        // The par for bodies the functions above forked (may be inside one
        // another; each is in parloops already).
        for (size_t i = 0; i < parloops.size(); i++) EmitParBody(parloops[i]);
        auto t_em = chrono::steady_clock::now();
        if (getenv("GOOSE_CG_PROFILE")) {
            auto ms = [](auto a, auto b) { return chrono::duration<double, milli>(b - a).count(); };
            fprintf(stderr, "cg-prof: collect=%.1fms roots=%.1fms protos=%.1fms prewarm=%.1fms emit=%.1fms\n",
                    ms(t_cg0, t_cs), ms(t_cs, t_fr), ms(t_fr, t_pr), ms(t_pr, t_pw), ms(t_pw, t_em));
        }
        EmitGlobalInit();
        // Element-run twins requested by call sites, the globals'
        // initializers included (may request more).
        for (size_t i = 0; i < erqueue.size(); i++) EmitSpec(erqueue[i], true);
        // The render functions any of those asked for (may ask for more).
        for (size_t i = 0; i < renderqueue.size(); i++) EmitRenderFn(renderqueue[i]);
        EmitProgramInit();
        EmitExports();
        if (!library) EmitMain();
        if (!_skip_merge_specs) MergeSpecs();
        if ((usesthreads || usespar) && IsWasmTarget())
            throw CompileError { cat("threads (`thread_spawn` / `thread_wait` / `par for` / `mput` / `qput`) are not supported on WebAssembly target `", ast.target.arch, "`") };
        if ((usesthreads || library) && !IsWasmTarget()) predefs = "#define GS_NEED_THREADS 1\n";
        if (usespar && !IsWasmTarget()) predefs += "#define GS_NEED_PAR 1\n";
        // The instance block: with workers or C-ABI libraries (goose_thread_attach),
        // each thread reaches its own globals through gs_gl; without them there is only main's.
        Append(data, "typedef struct {\n", gblock.empty() ? "    uint8_t gs_none;\n" : gblock,
               "} gs_globals_t;\n", DataLinkage(), "gs_globals_t gs_globals_main;\n",
               (usesthreads || library) ? "#define GS_GL ((gs_globals_t *)gs_gl)\n"
                                        : "#define GS_GL (&gs_globals_main)\n");
        // Extern fns: the runtime's own C follows the types it is written
        // against, then user headers, then prototypes for whatever neither
        // declares. Under `slim_ext` (cold TinyCC JIT), filter `runtime_ext.h`
        // strictly to blocks needed by `usedexterns` + `cttick` BEFORE checking
        // which externs need explicit `ExternProto` (preventing implicit-`int`).
        if (slim_ext && !runtime_ext_text.empty())
            emitted_runtime_ext = FilterRuntimeExtForExterns(runtime_ext_text, usedexterns, ast.cttick);
        string_view ext_view = slim_ext ? string_view(emitted_runtime_ext) : runtime_ext_text;
        string externs, dltables;
        if (!usedexterns.empty() || !ext_view.empty()) {
            EmitCoreTypes();
            CT(ast.SliceOf(ast.inttypes[IS_U8], Line {}));
        }
        for (auto sp : usedexterns) {
            if (sp->sf->dylib.empty() &&
                ext_view.find(cat(" ", sp->sf->cname, "(")) != string_view::npos)
                continue;
            externs += ExternProto(sp);
        }
        // The shared libraries the dynamic externs bind from and the
        // pointers each symbol fills, which gs_program_init hands to
        // gs_dl_bind (docs/implementation.md §6.6). Only a used extern is
        // bound, so a declared library no call reaches is never opened.
        auto dllibs = DlLibs();
        if (!dllibs.empty()) {
            auto spelling = [&](const string &s) { return s.empty() ? string("0") : CStr(s); };
            // Only gs_program_init in the owner uses these tables.
            if (splitbuild) dltables += "#ifdef GS_SPLIT_OWNER\n";
            dltables += "static const gs_dllib gs_dllibs[] = {\n";
            for (auto &lib : dllibs)
                Append(dltables, "    { ", CStr(lib.name), ", ", spelling(lib.onwindows), ", ",
                       spelling(lib.onmacos), ", ", spelling(lib.onlinux), " },\n");
            dltables += "};\nstatic const gs_dlbind gs_dlbinds[] = {\n";
            size_t n = 0;
            for (auto sp : usedexterns) {
                if (sp->sf->dylib.empty()) continue;
                ++n;
                assert(n <= dlbinds && "an extern bound after gs_program_init was emitted");
                auto d = DlSpelling(sp);
                auto lib = std::find_if(dllibs.begin(), dllibs.end(),
                                        [&](auto &l) { return SameDylib(l, d); }) - dllibs.begin();
                Append(dltables, "    { ", lib, ", ", CStr(sp->sf->cname), ", (void **)&",
                       DlSlot(sp), " },\n");
            }
            (void)n;
            dltables += "};\n";
            if (splitbuild) dltables += "#endif\n";
        }
        extern_protos_text = externs;
        dl_tables_text = dltables;
        if (splitbuild)
            for (auto s : { &pdata, &data, &protos })
                if (s->starts_with("static ") || s->find("\nstatic ") != string::npos)
                    Fail(Line {}, "internal: a split build's shared declarations hold a static");
        if (!multitu) {
            Append(head, "\n/* ---- types ---- */\n#pragma pack(push, 1)\n", tdecls, pdata,
                   "#pragma pack(pop)\n\n/* ---- data ---- */\n", data);
            Append(result, "\n/* ---- extern prototypes ---- */\n", externs, dltables,
                   "\n/* ---- prototypes ---- */\n", protos, "\n/* ---- code ---- */\n", code);
        }
    }
};

}  // namespace goose
