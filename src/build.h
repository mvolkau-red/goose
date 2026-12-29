// Goose compiler — `goose build` (docs/implementation.md §1): the C the
// compiler wrote, the runtime object and the native modules' response files,
// compiled and linked into an executable by the toolchain of toolchain.h.
// Intermediates live under GOOSE_HOME; the executable lands beside the root
// source unless -o says otherwise.
#pragma once
#ifdef __linux__
#include <unistd.h>
#include <sys/wait.h>
#endif

namespace goose {

// In main.cpp: the runtime's text hash, the runtime object's C, a path's directory and the
// running compiler's path.
string RuntimeVersion();
string RuntimeObjectSource();
string DirOf(const string &path);
string ExePath(const char *argv0);

struct BuildOptions {
    bool debug = false;       // --debug: GS_DEBUG=1, debug information, no C optimization
    bool verbose = false;     // -v: print every command and what it prints
    bool dryrun = false;      // --dry-run: print the commands and run nothing
    bool standalone = false;  // --standalone: no runtime object
    bool shared = false;      // --shared: build a self-contained shared library
    bool fast = false;        // --fast: compile shards in-process with vendored TinyCC
    bool noshards = false;    // --no-shards: emit and compile one single C translation unit
    string exe;               // -o: the executable/library; "" puts it beside the root source
    TargetSpec target = HostTargetSpec();
    bool release = false;     // --release: -O3 (MSVC /O2 /Ob3) release codegen
    bool checked = false;     // --profile checked: -O3 codegen with GS_DEBUG=1 + runtime contracts ON
    bool opt_remarks = false; // --opt-remarks[=inline,vec,slp,regalloc]: emit C compiler optimization remarks
    string opt_remarks_filter; // optional CSV filter (inline,vec,slp,regalloc,all); empty => loop-vectorize
    string cpu;               // --cpu=<arch|native>: target microarchitecture (-march/-mcpu)
    string lto;               // --lto[=thin|full]: cross-TU LTO (-flto=thin|auto / MSVC /GL+/LTCG)
    string pgo_gen;           // --pgo-gen[=dir]: PGO instrumentation directory
    string pgo_use;           // --pgo-use=<path>: PGO profile path/directory
    string pgo_use_hash;      // Content/stat hash of pgo_use so regenerated profiles bust cache
    bool staticlib = false;   // --static-lib: build a self-contained static archive (.a/.lib)
    string fp_contract;       // CP-172: --fp-contract=off|fast (defaults to "off" under --verdict=full)
    bool jcc_align = false;   // CP-188a: opt-in --jcc-align (-mbranches-within-32B-boundaries, NEVER default!)
    int simdmin = 0;          // --simd: the instruction-set level the program's C is built for
    string cert_json;         // Stage 48A: `goose build --verdict=full` `.note.gfork.cert` / `.gfcert` JSON payload
    bool wasm_tail_call = false; // CP-193a: opt-in --tail-call (-mtail-call on wasm32)

    bool HasCustomProfile() const {
        return release || checked || !cpu.empty() || !lto.empty() || !pgo_gen.empty() || !pgo_use.empty() || !fp_contract.empty() || jcc_align || simdmin != 0 || wasm_tail_call;
    }
};

inline string HashPgoProfile(const string &path) {
    std::error_code ec;
    filesystem::path p(path);
    string sig = path;
    if (filesystem::is_regular_file(p, ec)) {
        string bytes;
        if (LoadFile(path, bytes)) return Hex8(cat(path, "|", Hex8(bytes)));
        auto sz = filesystem::file_size(p, ec);
        auto mt = filesystem::last_write_time(p, ec).time_since_epoch().count();
        Append(sig, "|", (long long)sz, "|", (long long)mt);
    } else if (filesystem::is_directory(p, ec)) {
        vector<string> ents;
        for (auto &de : filesystem::directory_iterator(p, ec)) {
            if (!de.is_regular_file(ec)) continue;
            auto sz = de.file_size(ec);
            auto mt = de.last_write_time(ec).time_since_epoch().count();
            ents.push_back(cat(de.path().filename().string(), ":", (long long)sz, ":", (long long)mt));
        }
        std::sort(ents.begin(), ents.end());
        for (auto &e : ents) Append(sig, "\n", e);
    }
    return Hex8(sig);
}

inline bool IsValidCpuArch(const string &s) {
    if (s.empty() || s.size() > 64 || s.find("..") != string::npos) return false;
    for (unsigned char c : s) {
        if (!(isalnum(c) || c == '-' || c == '_' || c == '.' || c == '+')) return false;
    }
    return s[0] != '-';
}

inline string AbsolutePath(const string &path) {
    std::error_code ec;
    auto abs = filesystem::absolute(filesystem::path(path), ec);
    return ec ? path : abs.lexically_normal().string();
}

// GOOSE_HOME/build/prog/<stem>-<hash of the root's absolute path>/: where a
// program's C, objects and logs go.
inline string ProgramBuildDir(const string &rootfile) {
    auto abs = AbsolutePath(rootfile);
    #ifdef _WIN32
        for (auto &c : abs) c = (char)tolower((unsigned char)c);   // One directory per file, however spelled.
    #endif
    return cat(GooseHome(), "/build/prog/", PathStem(rootfile), "-", Hex8(abs));
}

// Runs the toolchain's commands, printing them as -v and --dry-run ask, and
// a failed one with what it printed.
struct Builder {
    const Toolchain &tc;
    const BuildOptions &opts;
    FILE *msgs;

    vector<string> CcPrefix() const {
        if (!tc.cc_argv.empty()) return tc.cc_argv;
        return { tc.cc };
    }

    const string &TargetOs() const { return opts.target.os; }
    const string &TargetArch() const { return opts.target.arch; }
    bool IsWasm() const { return TargetArch() == "wasm32" || TargetArch() == "wasm64"; }

    bool IsGcc() const { return tc.style != "msvc" && (tc.name == "gcc" || tc.name == "cc"); }
    bool IsClangCl() const { return tc.style == "msvc" && tc.name == "clang-cl"; }

    string ProfileTag(bool include_pic = true) const {
        string tag = opts.debug ? "debug" : (opts.fast ? "fast" : (opts.checked ? "checked" : (opts.release ? "O3" : "release")));
        if (!opts.debug && !opts.fast) {
            if (!opts.cpu.empty()) Append(tag, "-cpu_", opts.cpu);
            if (!opts.lto.empty()) Append(tag, "-lto_", opts.lto);
            if (!opts.pgo_gen.empty()) Append(tag, "-pgog_", Hex8(opts.pgo_gen));
            if (!opts.pgo_use.empty())
                Append(tag, "-pgou_", opts.pgo_use_hash.empty() ? Hex8(opts.pgo_use) : opts.pgo_use_hash);
        } else if (IsWasm() && !opts.cpu.empty()) {
            Append(tag, "-cpu_", opts.cpu);
        }
        if (!opts.fp_contract.empty()) Append(tag, "-fpc_", opts.fp_contract);
        if (opts.jcc_align) tag += "-jcc32";
        if (opts.wasm_tail_call && IsWasm()) tag += "-tc";
        if (include_pic && (opts.shared || opts.staticlib)) tag += "-pic";
        return tag;
    }

    string NativeProfileSuffix() const {
        if (!opts.HasCustomProfile() && !opts.shared && !opts.staticlib) return "";
        return cat("-", ProfileTag(true));
    }

    // The compile flags of both styles: optimization, or debug information
    // and none of it, then the toolchain's own cflags. Defines go into the C
    // itself (main.cpp), never here.
    vector<string> CFlags(bool with_remarks = false) const {
        vector<string> f;
        if (tc.style == "msvc") {
            f = { "/nologo" };
            if (opts.debug) f.push_back("/Od"), f.push_back("/Zi");
            else if (opts.fast) f.push_back("/Od");
            else if (opts.release || opts.checked) { f.push_back("/O2"); f.push_back("/Ob3"); }
            else f.push_back("/O2");
            if (!opts.debug && !opts.fast) {
                if (IsClangCl()) {
                    if (!opts.cpu.empty())
                        f.push_back(cat(TargetArch() == "aarch64" ? "/clang:-mcpu=" : "/clang:-march=", opts.cpu));
                    if (!opts.lto.empty())
                        f.push_back(opts.lto == "thin" ? "-flto=thin" : "-flto");
                    if (!opts.pgo_gen.empty())
                        f.push_back(cat("-fprofile-instr-generate=", opts.pgo_gen, "/goose_%p.profraw"));
                    else if (!opts.pgo_use.empty())
                        f.push_back(cat("-fprofile-instr-use=", opts.pgo_use));
                } else {
                    if (!opts.cpu.empty() || !opts.pgo_gen.empty() || !opts.pgo_use.empty())
                        throw CompileError { "--cpu, --pgo-gen, and --pgo-use are not supported with MSVC cl.exe; use --cc clang-cl or --cc clang" };
                    if (!opts.lto.empty()) f.push_back("/GL");
                }
            }
        } else if (opts.debug) {
            f = { "-O0", "-g" };
        } else if (opts.fast) {
            f = { "-O0" };
        } else {
            f = { (opts.release || opts.checked) ? "-O3" : "-O2" };
            if (opts.release && TargetOs() != "wasi" && tc.name != "tcc") {
                if (IsGcc()) f.push_back("-falign-loops=32");
                f.push_back("-falign-functions=32");
                if (TargetOs() == "linux") {
                    f.push_back("-ffunction-sections");
                    f.push_back("-fdata-sections");
                }
            }
            if (!IsWasm()) {
                if (!opts.cpu.empty()) {
                    f.push_back(cat(TargetArch() == "aarch64" ? "-mcpu=" : "-march=", opts.cpu));
                } else if (TargetArch() == "x86_64" && tc.name != "zig" && opts.simdmin == 0) {
                    bool hasarch = false;
                    for (auto &c : tc.cflags)
                        if (c.rfind("-march=", 0) == 0 || c.rfind("-mcpu=", 0) == 0) hasarch = true;
                    if (!hasarch) f.push_back("-march=x86-64-v2");
                }
            }
            if (!opts.lto.empty()) {
                if (opts.lto == "thin") f.push_back(IsGcc() ? "-flto=auto" : "-flto=thin");
                else f.push_back(IsGcc() ? "-flto=auto" : "-flto");
            }
            if (!opts.pgo_gen.empty() || !opts.pgo_use.empty()) {
                bool is_clang = tc.name.find("clang") != string::npos || tc.name == "zig";
                if (TargetOs() == "windows" && is_clang) {
                    // CP-189a (R9): WinLibs MinGW-Clang omits libclang_rt.profile.a; diagnose cleanly up front.
                    bool has_prof_rt = false;
                    for (const char *rtname : { "libclang_rt.profile-x86_64.a", "libclang_rt.profile.a" }) {
                        auto pr = CcPrefix();
                        pr.push_back(cat("-print-file-name=", rtname));
                        auto r = RunProcess(pr);
                        string p = r.output;
                        while (!p.empty() && (p.back() == '\n' || p.back() == '\r' || p.back() == ' ')) p.pop_back();
                        if (r.started && r.code == 0 && !p.empty() && p != rtname && PathExists(p)) {
                            has_prof_rt = true;
                            break;
                        }
                    }
                    if (!has_prof_rt) {
                        throw CompileError { "--pgo-gen/--pgo-use require Linux/WSL2 Clang or GCC (libclang_rt.profile.a is absent on WinLibs MinGW-Clang)" };
                    }
                }
                if (!opts.pgo_gen.empty()) {
                    if (is_clang) f.push_back(cat("-fprofile-instr-generate=", opts.pgo_gen, "/goose_%p.profraw"));
                    else f.push_back(cat("-fprofile-generate=", opts.pgo_gen));
                } else {
                    if (is_clang) {
                        f.push_back(cat("-fprofile-instr-use=", opts.pgo_use));
                        if (TargetOs() == "linux") {
                            f.push_back("-mllvm");
                            f.push_back("-enable-ext-tsp-block-placement");
                        }
                    } else {
                        f.push_back(cat("-fprofile-use=", opts.pgo_use));
                        f.push_back("-fprofile-correction");
                    }
                }
            }
        }
        if (opts.shared || opts.staticlib) {
            f.push_back(tc.style == "msvc" ? "/DGS_HOSTED_LIB=1" : "-DGS_HOSTED_LIB=1");
            if (tc.style != "msvc" && !IsWasm()) {
                if (TargetOs() != "windows") f.push_back("-fPIC");
                if (opts.shared && tc.name != "tcc") f.push_back("-fvisibility=hidden");
            }
        }
        if (IsWasm()) {
            f.push_back("-ffunction-sections");
            f.push_back("-fdata-sections");
            if (opts.cpu == "relaxed-simd") {
                f.push_back("-msimd128");
                f.push_back("-mrelaxed-simd");
            } else if (opts.cpu != "no-simd") {
                f.push_back("-msimd128");
            }
            if (opts.wasm_tail_call) f.push_back("-mtail-call");
        }
        if (with_remarks && opts.opt_remarks && tc.name != "tcc") {
            bool want_vec = false, want_slp = false, want_inline = false, want_regalloc = false;
            if (opts.opt_remarks_filter.empty()) {
                want_vec = true;
            } else {
                size_t p = 0;
                const string &flt = opts.opt_remarks_filter;
                while (p < flt.size()) {
                    size_t c = flt.find(',', p);
                    string tok = flt.substr(p, c == string::npos ? string::npos : c - p);
                    if (tok == "vec") want_vec = true;
                    else if (tok == "slp") want_slp = true;
                    else if (tok == "inline") want_inline = true;
                    else if (tok == "regalloc") want_regalloc = true;
                    else if (tok == "all") { want_vec = want_slp = want_inline = want_regalloc = true; }
                    if (c == string::npos) break;
                    p = c + 1;
                }
                if (!want_vec && !want_slp && !want_inline && !want_regalloc) want_vec = true;
            }
            if (tc.style != "msvc" && IsGcc()) {
                if (want_vec || want_slp) {
                    f.push_back("-fopt-info-vec-optimized");
                    f.push_back("-fopt-info-vec-missed");
                }
                if (want_inline) {
                    f.push_back("-fopt-info-inline-optimized");
                    f.push_back("-fopt-info-inline-missed");
                }
            } else if (tc.style != "msvc" || IsClangCl()) {
                string re;
                auto add_re = [&](const char *pat) {
                    if (!re.empty()) re += "|";
                    re += pat;
                };
                if (want_vec) add_re("loop-vectorize");
                if (want_slp) add_re("slp-vectorizer");
                if (want_inline) add_re("inline");
                if (want_regalloc) add_re("regalloc");
                const char *pfx = IsClangCl() ? "/clang:" : "";
                f.push_back(cat(pfx, "-Rpass=", re));
                f.push_back(cat(pfx, "-Rpass-missed=", re));
                f.push_back(cat(pfx, "-Rpass-analysis=", re));
            } else {
                f.push_back("/Qvec-report:2");
            }
        }
        if (!opts.fp_contract.empty() && tc.name != "tcc") {
            if (tc.style == "msvc" && !IsClangCl()) {
                f.push_back("/fp:precise");
                if (opts.fp_contract == "fast") f.push_back("/fp:contract");
            } else {
                const char *pfx = IsClangCl() ? "/clang:" : "";
                f.push_back(cat(pfx, "-ffp-contract=", opts.fp_contract));
            }
        }
        if (opts.jcc_align && !opts.debug && !opts.fast && TargetArch() == "x86_64" && tc.name != "tcc") {
            if (tc.style != "msvc" && IsGcc()) {
                f.push_back("-Wa,-mbranches-within-32B-boundaries");
            } else if (tc.style != "msvc" || IsClangCl()) {
                const char *pfx = IsClangCl() ? "/clang:" : "";
                f.push_back(cat(pfx, "-mbranches-within-32B-boundaries"));
            }
        }
        for (auto &c : tc.cflags) f.push_back(c);
        return f;
    }

    // What builds the program's own C for --simd's level, where that is
    // above the target's: the features the runtime asks a CPU for at that
    // level (runtime.h, gs_simd_detect), which are also what a version of a
    // function at that level is compiled with. MSVC has one switch for
    // them. The runtime object and the packages' native parts stay at the
    // target's baseline, which links with any level.
    vector<string> SimdFlags() const {
        vector<string> f;
        #if defined(_M_X64) || defined(__x86_64__)
            if (opts.simdmin < 1) return f;
            if (tc.name == "msvc") return { opts.simdmin >= 2 ? "/arch:AVX512" : "/arch:AVX2" };
            vector<const char *> features = { "avx2", "fma", "bmi", "bmi2", "lzcnt", "popcnt" };
            if (opts.simdmin >= 2)
                features.insert(features.end(),
                                { "avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl" });
            // clang-cl takes clang's own options behind /clang:.
            for (auto x : features) f.push_back(cat(tc.style == "msvc" ? "/clang:-m" : "-m", x));
        #endif
        return f;
    }

    // The system libraries a program links beyond the C library, in the cc
    // style: decoupled from host `#ifdef _WIN32` via TargetOs().
    vector<string> SystemLibs() const {
        if (tc.style == "msvc" || TargetOs() == "windows" || TargetOs() == "wasi") return {};
        vector<string> libs = { "-lm", "-pthread" };
        if (TargetOs() == "linux" && opts.target.abi != "musl") libs.push_back("-ldl");
        return libs;
    }

    // Runs `argv`, `what` being what it does ("compiling the runtime"), with
    // its output kept in `logfile`. False when it failed, after saying so.
    bool Run(const vector<string> &argv, const string &what, const string &logfile,
             bool use_progress = true, bool stream_out = false) const {
        bool show = opts.verbose || stream_out;
        if (opts.dryrun) {
            if (!use_progress) ProgressPrint(CommandLineText(argv));
            else fprintf(msgs, "%s\n", CommandLineText(argv).c_str());
            return true;
        }
        ProcessResult r;
        if (!use_progress) {
            if (opts.verbose) ProgressPrint(CommandLineText(argv));
            // ProgressStep is a stack, not a collection of independent jobs.
            // Keep one parent step and print each worker's verbose output
            // together rather than mixing pieces of different diagnostics.
            r = RunProcess(argv, "", stream_out, false);
            if (opts.verbose && !stream_out && !r.output.empty())
                ProgressPrint(cat(what, ":\n", r.output));
        } else {
            if (opts.verbose) fprintf(msgs, "%s\n", CommandLineText(argv).c_str());
            fflush(msgs);
            ProgressStep step(what);
            r = RunProcess(argv, "", show);
        }
        if (!logfile.empty()) WriteFileMakingDirs(logfile, r.output);
        if (r.started && r.code == 0) return true;
        auto msg = cat(what, " failed", r.started ? cat(" (exit ", r.code, ")") : string(), ":\n    ",
                       CommandLineText(argv), "\n");
        if (!show) msg += r.output;
        if (!logfile.empty())
            Append(msg, msg.back() == '\n' ? "" : "\n", "(the output is in ", logfile, ")");
        ProgressPrint(msg);
        return false;
    }

    // A system library by name, as the style's linker takes it.
    string LibFlag(const string &lib) const {
        return tc.style == "msvc" ? cat(lib, ".lib") : cat("-l", lib);
    }

    // Whether CompileObject's `depfile` is MSVC's JSON (/sourceDependencies),
    // not make's rule: cl's, where clang-cl writes make's through /clang:.
    bool DepFileIsJson() const { return tc.style == "msvc" && tc.name != "clang-cl"; }

    // Compiles the C file `src` to the object `obj`, with `extra` flags
    // (a package's includes and defines) after the usual ones. With a
    // `depfile`, the compiler writes there the files it read besides `src`
    // (its headers, and any file it #includes): make's rule, or MSVC's JSON
    // as DepFileIsJson says. When `use_progress` is false, skips constructing
    // ProgressStep so worker threads can invoke it concurrently without racing.
    bool CompileObject(const string &src, const string &obj, const string &what,
                       const string &logfile, const vector<string> &extra = {},
                       const string &depfile = "", bool use_progress = true) const {
        bool emit_rmk = opts.opt_remarks && what.find("runtime") == string::npos;
        vector<string> argv = CcPrefix();
        for (auto &f : CFlags(emit_rmk)) argv.push_back(f);
        for (auto &f : extra) argv.push_back(f);
        if (!depfile.empty()) {
            if (DepFileIsJson()) {
                argv.push_back("/sourceDependencies");
                argv.push_back(depfile);
            } else if (tc.style == "msvc") {
                argv.push_back("/clang:-MMD");
                argv.push_back(cat("/clang:-MF", depfile));
            } else {
                argv.push_back("-MMD");
                argv.push_back("-MF");
                argv.push_back(depfile);
            }
        }
        if (tc.style == "msvc") {
            argv.push_back("/c");
            argv.push_back(src);
            argv.push_back(cat("/Fo:", obj));
            if (opts.debug) argv.push_back(cat("/Fd:", obj, ".pdb"));
        } else {
            argv.push_back("-c");
            argv.push_back(src);
            argv.push_back("-o");
            argv.push_back(obj);
        }
        return Run(argv, what, logfile, use_progress, emit_rmk);
    }

    // Links `objects` and the system libraries `libs` (LibFlag spellings)
    // into the shared library `out`, with `builddir` taking the
    // intermediates: a package's JIT library.
    bool LinkShared(const vector<string> &objects, const vector<string> &libs, const string &out,
                    const string &builddir, const string &logfile, const string &what) const {
        vector<string> argv = CcPrefix();
        if (tc.style == "msvc") {
            argv.push_back("/nologo");
            argv.push_back("/LD");
            if (IsClangCl() && !tc.ldflag.empty()) argv.push_back(tc.ldflag);
            argv.push_back(cat("/Fe:", out));
            argv.push_back(cat("/Fo:", builddir, "/"));
            for (auto &o : objects) argv.push_back(o);
            for (auto &l : libs) argv.push_back(l);
        } else {
            argv.push_back("-shared");
            if (!tc.ldflag.empty()) argv.push_back(tc.ldflag);
            for (auto &o : objects) argv.push_back(o);
            argv.push_back("-o");
            argv.push_back(out);
            for (auto &l : libs) argv.push_back(l);
            for (auto &l : SystemLibs()) argv.push_back(l);
        }
        return Run(argv, what, logfile);
    }

    // Compiles `src` to an object and archives it with `objects` and every native-package
    // `.o`/`.obj` listed in `rsps` into a self-contained static library (`lib<stem>.a` / `<stem>.lib`).
    bool ArchiveStatic(const string &src, const vector<string> &objects, const vector<string> &rsps,
                       const string &outlib, const string &builddir, const string &logfile) const {
        vector<string> all_objs = objects;
        if (!src.empty()) {
            auto main_obj = cat(builddir, "/", PathStem(outlib), tc.style == "msvc" ? ".obj" : ".o");
            if (!CompileObject(src, main_obj, "compiling static library", logfile, SimdFlags())) return false;
            all_objs.push_back(main_obj);
        }
        auto has_file = [](const string &p) {
            std::error_code ec;
            return filesystem::is_regular_file(p, ec);
        };
        for (auto &rpath : rsps) {
            string text;
            if (!LoadFile(rpath, text)) {
                if (!opts.dryrun) {
                    fprintf(msgs, "error: reading native package response file failed: %s\n", rpath.c_str());
                    return false;
                }
                continue;
            }
            size_t pos = 0;
            while (pos < text.size()) {
                size_t nl = text.find('\n', pos);
                auto line = text.substr(pos, nl == string::npos ? string::npos : nl - pos);
                pos = nl == string::npos ? text.size() : nl + 1;
                while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
                size_t s0 = 0;
                while (s0 < line.size() && (line[s0] == ' ' || line[s0] == '\t')) s0++;
                line = line.substr(s0);
                if (line.size() >= 2 && line.front() == '"' && line.back() == '"') {
                    if (tc.style != "msvc") {
                        string unesc;
                        for (size_t k = 1; k + 1 < line.size(); k++) {
                            if (line[k] == '\\' && k + 2 < line.size() &&
                                (line[k + 1] == '"' || line[k + 1] == '\\')) {
                                unesc.push_back(line[++k]);
                            } else unesc.push_back(line[k]);
                        }
                        line = std::move(unesc);
                    } else {
                        line = line.substr(1, line.size() - 2);
                    }
                }
                bool is_obj = (line.size() > 2 && line.compare(line.size() - 2, 2, ".o") == 0) ||
                              (line.size() > 4 && line.compare(line.size() - 4, 4, ".obj") == 0);
                bool is_lib = (line.size() > 2 && line.compare(line.size() - 2, 2, ".a") == 0) ||
                              (line.size() > 4 && line.compare(line.size() - 4, 4, ".lib") == 0);
                bool is_path = line.find_first_of("/\\") != string::npos || has_file(line);
                if (is_obj) all_objs.push_back(line);
                else if (is_lib && is_path) {
                    if (tc.style == "msvc") all_objs.push_back(line);
                    else {
                        fprintf(msgs, "error: --static-lib cannot nest prebuilt archive %s inside a POSIX static archive; link it separately in the host\n", line.c_str());
                        return false;
                    }
                }
            }
        }
        if (!opts.dryrun) {
            std::error_code ec;
            filesystem::remove(outlib, ec);
        }
        vector<string> argv;
        if (tc.style == "msvc") {
            string libtool;
            if (IsClangCl()) {
                auto cand = cat(DirOf(tc.cc), "llvm-lib.exe");
                if (has_file(cand)) libtool = cand;
                else libtool = FindOnPath("llvm-lib");
            }
            if (libtool.empty()) {
                auto cand = cat(DirOf(tc.cc), "lib.exe");
                if (has_file(cand)) libtool = cand;
                else libtool = FindOnPath("lib");
            }
            if (libtool.empty()) libtool = "lib";
            argv.push_back(libtool);
            argv.push_back("/nologo");
            argv.push_back(cat("/OUT:", outlib));
            for (auto &o : all_objs) argv.push_back(o);
        } else if (tc.name == "zig") {
            argv.push_back(tc.cc);
            argv.push_back("ar");
            argv.push_back("rcs");
            argv.push_back(outlib);
            for (auto &o : all_objs) argv.push_back(o);
        } else {
#ifdef _WIN32
            const char *ar_ext = ".exe";
#else
            const char *ar_ext = "";
#endif
            string ar;
            if (!opts.lto.empty()) {
                if (IsGcc()) ar = FindOnPath("gcc-ar");
                else {
                    auto cand = cat(DirOf(tc.cc), "llvm-ar", ar_ext);
                    if (has_file(cand)) ar = cand;
                    else ar = FindOnPath("llvm-ar");
                }
            }
            if (ar.empty()) {
                auto cand = cat(DirOf(tc.cc), "llvm-ar", ar_ext);
                if (has_file(cand)) ar = cand;
                else if (!(ar = FindOnPath("llvm-ar")).empty()) {}
                else {
                    auto cand2 = cat(DirOf(tc.cc), "ar", ar_ext);
                    if (has_file(cand2)) ar = cand2;
                    else ar = FindOnPath("ar");
                }
            }
            if (ar.empty()) ar = "ar";
            argv.push_back(ar);
            argv.push_back("rcs");
            argv.push_back(outlib);
            for (auto &o : all_objs) argv.push_back(o);
        }
        return Run(argv, "archiving static library", logfile);
    }

    // Compiles `src` and links it with `objects` and the response files
    // `rsps` into `exe`, with `builddir` taking the intermediates: an
    // executable, or with --shared a shared library, whose C holds the
    // runtime (a shared build is standalone) and whose package objects are
    // position independent already (native.h).
    bool Link(const string &src, const vector<string> &objects, const vector<string> &rsps,
              const string &exe, const string &builddir, const string &logfile) const {
        bool emit_rmk = !src.empty() && opts.opt_remarks;
        vector<string> argv = CcPrefix();
        for (auto &f : CFlags(emit_rmk)) argv.push_back(f);
        if (!src.empty()) for (auto &f : SimdFlags()) argv.push_back(f);
        auto norm_slashes = [](string s) {
            for (char &ch : s) if (ch == '\\') ch = '/';
            return s;
        };
        auto append_objects = [&] {
            if (objects.size() > 32 && !opts.dryrun) {
                auto rsp = norm_slashes(cat(builddir, "/objs.rsp"));
                string list;
                for (auto &o : objects) {
                    auto of = norm_slashes(o);
                    list.push_back('"');
                    for (char ch : of) {
                        if (ch == '"') list.push_back('\\');
                        list.push_back(ch);
                    }
                    list.append("\"\n");
                }
                if (!WriteFileMakingDirs(rsp, list))
                    throw CompileError { cat("cannot write ", rsp) };
                argv.push_back(cat("@", rsp));
            } else {
                for (auto &o : objects) argv.push_back(o);
            }
        };
        if (tc.style == "msvc") {
            if (opts.shared) argv.push_back("/LD");
            // clang-cl ignores cl's /F.
            else argv.push_back(tc.name == "clang-cl" ? "/clang:-Wl,/STACK:67108864" : "/F67108864");
            argv.push_back(cat("/Fe:", exe));
            if (!src.empty()) argv.push_back(cat("/Fo:", builddir, "/"));
            if (opts.debug) argv.push_back(cat("/Fd:", builddir, "/", PathStem(exe), ".pdb"));
            if (!src.empty()) argv.push_back(src);
            append_objects();
            for (auto &r : rsps) argv.push_back(cat("@", r));
            if (IsClangCl() && !tc.ldflag.empty()) argv.push_back(tc.ldflag);
            if (!opts.debug && !opts.fast && !opts.lto.empty()) {
                if (IsClangCl()) {
                    if (tc.ldflag.empty()) argv.push_back("-fuse-ld=lld");
                } else {
                    argv.push_back("/link");
                    argv.push_back("/LTCG");
                }
            }
        } else {
            // GCC GIMPLE LTO and wild do not support cross-linker LTO bitcode; fall back to default linker.
            if (!tc.ldflag.empty() && !(!opts.lto.empty() && (IsGcc() || tc.ldflag == "-fuse-ld=wild")))
                argv.push_back(tc.ldflag);
            if (TargetOs() == "linux" && opts.fast) {
                argv.push_back("-Wl,--no-eh-frame-hdr");
                if (!opts.shared) argv.push_back("-no-pie");
            }
            if (TargetOs() == "linux" && opts.release && !opts.debug && tc.name != "tcc") {
                argv.push_back("-Wl,--gc-sections");
                if (!opts.cert_json.empty()) argv.push_back("-Wl,-u,gfork_cert_section_data");
            }
            if (IsWasm()) {
                // Raise C shadow stack to 1 MiB (and place below .data/.bss on toolchains supporting --stack-first).
                if (tc.name == "zig") argv.push_back("-Wl,-z,stack-size=1048576");
                else argv.push_back("-Wl,-z,stack-size=1048576,--stack-first");
                argv.push_back("-Wl,--gc-sections");
                if (opts.release && !opts.debug) argv.push_back("-Wl,--strip-all");
                if (opts.shared) {
                    if (opts.target.abi == "freestanding") argv.push_back("-Wl,--no-entry");
                    else argv.push_back("-mexec-model=reactor");
                }
            } else if (opts.shared) {
                argv.push_back("-shared");
                if (TargetOs() == "linux") {
                    argv.push_back("-Xlinker");
                    argv.push_back("-soname");
                    argv.push_back("-Xlinker");
                    argv.push_back(filesystem::path(exe).filename().string());
                }
                if (TargetOs() == "macos") {
                    argv.push_back(cat("-Wl,-install_name,@rpath/", BaseName(exe)));
                }
            } else {
                if (TargetOs() == "windows") {
                    if (tc.name == "zig" || opts.target.is_cross) {
                        argv.push_back(opts.target.abi == "msvc"
                                           ? "-Wl,/STACK:67108864"
                                           : "-Wl,--stack,67108864");
                    } else if (opts.dryrun) {
                        argv.push_back("-Wl,--stack,67108864");
                    } else {
                        static mutex dm_mu;
                        static unordered_map<string, bool> dm_cache;
                        bool is_msvc = false, hit = false;
                        {
                            lock_guard<mutex> lk(dm_mu);
                            if (auto it = dm_cache.find(tc.id); it != dm_cache.end()) {
                                is_msvc = it->second;
                                hit = true;
                            }
                        }
                        if (!hit) {
                            auto dm_key = cas::KeyHex("dumpmachine1", tc.id);
                            string saved;
                            if (cas::Z3CacheEnabled() && cas::Get(dm_key, saved, "txt") && !saved.empty()) {
                                is_msvc = (saved[0] == '1');
                            } else {
                                auto probe = CcPrefix();
                                probe.push_back("-dumpmachine");
                                auto r = RunProcess(probe);
                                is_msvc = (r.output.find("msvc") != string::npos);
                                if (cas::Z3CacheEnabled()) cas::Put(dm_key, is_msvc ? "1" : "0", "txt");
                            }
                            lock_guard<mutex> lk(dm_mu);
                            dm_cache[tc.id] = is_msvc;
                        }
                        argv.push_back(is_msvc ? "-Wl,/STACK:67108864" : "-Wl,--stack,67108864");
                    }
                } else if (TargetOs() == "macos") {
                    argv.push_back("-Wl,-stack_size,0x4000000");
                }
            }
            if (!src.empty()) argv.push_back(src);
            append_objects();
            argv.push_back("-o");
            argv.push_back(exe);
            for (auto &r : rsps) argv.push_back(cat("@", r));
            for (auto &l : SystemLibs()) argv.push_back(l);
        }
        return Run(argv, cat("building ", exe), logfile, true, emit_rmk);
    }
};

// The runtime object for this toolchain and configuration, compiled from
// `goose --emit-runtime`'s C on first use: GOOSE_HOME/build/runtime/<runtime
// hash>/<toolchain id>-<config>/goose_runtime.o. "" when it could not be
// built, after the builder said why.
inline string RuntimeObject(const Builder &b) {
    auto dir = cat(GooseHome(), "/build/runtime/", RuntimeVersion(), "/", b.tc.id, "-", b.ProfileTag());
    auto obj = cat(dir, "/goose_runtime.", b.tc.style == "msvc" ? "obj" : "o");
    if (PathExists(obj) && !b.opts.dryrun) return obj;
    auto src = cat(dir, "/goose_runtime.c");
    auto log = cat(dir, "/cc.log");
    if (b.opts.dryrun) {
        b.CompileObject(src, obj, "compiling the runtime", log);
        return obj;
    }
    std::error_code ec;
    filesystem::create_directories(filesystem::path(dir), ec);
    if (ec) throw CompileError { cat("cannot create ", dir, ": ", ec.message()) };
    // Every first build shares these paths. Wait before writing the source
    // or invoking the compiler, then recheck what the previous builder left.
    FileLock lock(cat(dir, "/build.lock"), "waiting for another goose compiling the runtime");
    if (PathExists(obj)) return obj;
    ProgressStep step(cat("compiling the runtime for ", b.tc.desc), true);
    if (!WriteFileMakingDirs(src, RuntimeObjectSource()))
        throw CompileError { cat("cannot write ", src) };
    // A failed or interrupted compiler may leave a partial object. Only a
    // successful compile publishes the name readers use, by atomic rename.
    auto tmp = cat(dir, "/goose_runtime.tmp.", b.tc.style == "msvc" ? "obj" : "o");
    filesystem::remove(filesystem::path(tmp), ec);
    if (ec) throw CompileError { cat("cannot remove ", tmp, ": ", ec.message()) };
    if (!b.CompileObject(src, tmp, "compiling the runtime", log)) return "";
    ec = RenamePath(tmp, obj);
    if (ec) throw CompileError { cat("cannot publish ", obj, ": ", ec.message()) };
    return obj;
}

// Hex16 is defined in utils.h.

inline string ResolveExePath(const string &rootfile, const BuildOptions &opts, const string &output) {
    auto exe = opts.exe;
    if (exe.empty()) {
        auto stem = output.empty() ? PathStem(rootfile) : output;
        auto tos = opts.target.os;
        if (opts.shared) {
            if (tos == "windows") exe = cat(DirOf(rootfile), stem, ".dll");
            else if (tos == "macos") exe = cat(DirOf(rootfile), "lib", stem, ".dylib");
            else if (tos == "wasi") exe = cat(DirOf(rootfile), stem, ".wasm");
            else exe = cat(DirOf(rootfile), "lib", stem, ".so");
        } else if (opts.staticlib) {
            if (tos == "windows") exe = cat(DirOf(rootfile), stem, ".lib");
            else exe = cat(DirOf(rootfile), "lib", stem, ".a");
        } else {
            exe = cat(DirOf(rootfile), stem);
            if (tos == "windows") {
                if (exe.size() < 4 || exe.compare(exe.size() - 4, 4, ".exe") != 0) exe += ".exe";
            } else if (tos == "wasi") {
                if (exe.size() < 5 || exe.compare(exe.size() - 5, 5, ".wasm") != 0) exe += ".wasm";
            }
        }
    }
    return exe;
}

inline string BuildOutput(const string &rootfile, const BuildOptions &opts, const string &output) {
    return ResolveExePath(rootfile, opts, output);
}

// Declared in jit.h; compiles a C source string directly into a relocatable
// object file or Linux ELF / Windows PE32+ executable via vendored libtcc (`goose build --fast`).
bool CompileJitObject(const string &source, const string &libpath, const string &objpath,
                      bool debuginfo, const string &incdir, string &err,
                      bool use_goose_inc);
bool CompileJitExecutable(const string &source, const vector<string> &extra_objs,
                          const string &libpath, const string &exepath,
                          bool debuginfo, const string &incdir, string &err);

// Compiles and caches goose_runtime.o using vendored libtcc (ELF .o readable by
// TinyCC's own PE32+ linker on Windows without invoking an external C compiler).
inline string TccRuntimeObject(const string &tcc_libpath, bool debug, string *err_out = nullptr) {
    auto dir = cat(GooseHome(), "/build/runtime/", RuntimeVersion(), "/tcc-",
                   debug ? "debug" : "release");
    auto obj = cat(dir, "/goose_runtime.o");
    if (PathExists(obj)) return obj;
    std::error_code ec;
    filesystem::create_directories(filesystem::path(dir), ec);
    if (ec) {
        if (err_out) *err_out = cat("cannot create ", dir, ": ", ec.message());
        return "";
    }
    FileLock lock(cat(dir, "/build.lock"), "waiting for another goose compiling the runtime");
    if (PathExists(obj)) return obj;
    ProgressStep step("compiling the runtime for libtcc", true);
    auto tmp = cat(dir, "/goose_runtime.tmp.o");
    filesystem::remove(filesystem::path(tmp), ec);
    string err;
    if (!CompileJitObject(RuntimeObjectSource(), tcc_libpath, tmp, debug, "", err, false)) {
        filesystem::remove(filesystem::path(tmp), ec);
        if (err_out) *err_out = std::move(err);
        return "";
    }
    ec = RenamePath(tmp, obj);
    if (ec) {
        std::error_code remec;
        filesystem::remove(filesystem::path(tmp), remec);
        if (!PathExists(obj)) {
            if (err_out) *err_out = cat("cannot publish ", obj, ": ", ec.message());
            return "";
        }
    }
    return obj;
}

// Reuses any already-built native-host ELF runtime object for this Goose version
// on Linux so `goose build --fast` avoids spawning `cc --version` when cached.
inline string FindCachedLinuxRuntimeObject(bool debug) {
    auto root = cat(GooseHome(), "/build/runtime/", RuntimeVersion());
    std::error_code ec;
    if (!filesystem::is_directory(filesystem::path(root), ec)) return "";
    string suffix = debug ? "-debug" : "-release";
#if defined(__x86_64__)
    constexpr uint16_t kHostMachine = 62;   // EM_X86_64
#elif defined(__aarch64__)
    constexpr uint16_t kHostMachine = 183;  // EM_AARCH64
#else
    constexpr uint16_t kHostMachine = 0;
#endif
    auto is_native_elf = [&](const string &p) -> bool {
        FILE *f = fopen(p.c_str(), "rb");
        if (!f) return false;
        unsigned char hdr[20] = {};
        bool ok = fread(hdr, 1, sizeof(hdr), f) == sizeof(hdr) &&
                  hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F' &&
                  hdr[4] == 2 && hdr[5] == 1;   // ELFCLASS64, ELFDATA2LSB
        fclose(f);
        if (!ok) return false;
        uint16_t mach = (uint16_t)(hdr[18] | ((uint16_t)hdr[19] << 8));
        return kHostMachine == 0 || mach == kHostMachine;
    };
    for (auto &ent : filesystem::directory_iterator(filesystem::path(root), ec)) {
        if (!ent.is_directory(ec)) continue;
        auto name = ent.path().filename().string();
        if (name.size() > suffix.size() &&
            name.compare(name.size() - suffix.size(), suffix.size(), suffix) == 0 &&
            name.rfind("tcc-", 0) != 0) {
            auto cand = cat(ent.path().string(), "/goose_runtime.o");
            if (is_native_elf(cand)) return cand;
        }
    }
    return "";
}

struct BuildTimings {
    double hash_ms = 0;
    double compile_ms = 0;
    double link_ms = 0;
};

// Single source of truth for whether `--fast` sharded builds compile shard `.o`
// files via in-process TinyCC (`TCC_OUTPUT_OBJ`) and link directly via `TCC_OUTPUT_EXE`
// (Linux & Windows) or system linker (Linux with native packages).
inline bool CanUseTccObjects(const BuildOptions &opts, bool has_native) {
    #if defined(__linux__)
        (void)has_native;
        return opts.fast && !opts.shared && !opts.dryrun &&
               !opts.target.is_cross && opts.target.os == "linux";
    #elif defined(_WIN32)
        return opts.fast && !opts.shared && !opts.dryrun && !opts.target.is_cross &&
               opts.target.os == "windows" && !has_native && !getenv("GOOSE_NO_TCC_EXE");
    #else
        (void)opts; (void)has_native;
        return false;
    #endif
}

// Per-file sharded build: content-addressed shard `.o` cache in
// GOOSE_HOME/build/obj/ + parallel compilation of changed shards (or in-process
// TinyCC TCC_OUTPUT_OBJ + TCC_OUTPUT_EXE under --fast on Linux & Windows),
// followed by a single fast link.
struct ResidentLinkInfo {
    bool valid = false;
    bool use_tcc_obj = true;
    bool use_sys_linker = false;
    string runtime_obj;
    string main_obj;
    vector<string> shard_objs;
    vector<string> nativersps;
    string tcc_support_lib;
    Toolchain tc;
    BuildOptions opts;
};

inline int BuildShardedExecutable(const string &rootfile, const ShardedProgram &sp,
                                  const string &builddir, Toolchain &tc,
                                  const function<bool()> &ensure_tc,
                                  const BuildOptions &opts, FILE *msgs,
                                  const vector<string> &nativersps, const string &output,
                                  const string &tcc_libpath, BuildTimings *timings = nullptr,
                                  ResidentLinkInfo *res_info = nullptr) {
    auto t_hash0 = chrono::steady_clock::now();
    bool use_tcc_obj = CanUseTccObjects(opts, !nativersps.empty());

    auto exe = ResolveExePath(rootfile, opts, output);
    auto nonce = ((unsigned long long)std::random_device{}() << 32) | std::random_device{}();
    auto publish_obj = [](const string &tmp, const string &dst) -> bool {
        return cas::PublishFile(tmp, dst);
    };

    struct ShardJob {
        string stem;
        string_view body;
        bool is_main;
        string objpath;
    };
    auto prepare_shards = [&](const string &cfgtag, const char *objext, string &cachebase,
                              string &common_hash, vector<ShardJob> &jobs,
                              vector<size_t> &missing) {
        cachebase = cas::BaseDir();
        common_hash = cas::KeyHex2("obj_common", cfgtag, sp.common_h);
        jobs.resize(sp.shards.size() + 1);
        jobs[0] = { "main_shard", sp.main_c, true, "" };
        for (size_t i = 0; i < sp.shards.size(); i++)
            jobs[i + 1] = { sp.shards[i].first, sp.shards[i].second, false, "" };
        vector<char> hit(jobs.size(), 0);
        auto hash_one = [&](size_t i) {
            auto key = cas::KeyHex3("obj", common_hash, jobs[i].body, jobs[i].is_main ? "M" : "S");
            jobs[i].objpath = cas::ObjectPath(key, objext);
            hit[i] = (!opts.opt_remarks && !jobs[i].objpath.empty() && PathExists(jobs[i].objpath)) ? 1 : 0;
        };
        if (jobs.size() >= 8) {
            atomic<size_t> hi { 0 };
            unsigned nh = std::min<unsigned>(std::max(1u, std::thread::hardware_concurrency()),
                                             (unsigned)jobs.size());
            vector<std::thread> hpool;
            hpool.reserve(nh);
            for (unsigned t = 0; t < nh; t++)
                hpool.emplace_back([&] {
                    for (;;) {
                        auto i = hi.fetch_add(1);
                        if (i >= jobs.size()) break;
                        hash_one(i);
                    }
                });
            for (auto &th : hpool) th.join();
        } else {
            for (size_t i = 0; i < jobs.size(); i++) hash_one(i);
        }
        missing.clear();
        for (size_t i = 0; i < jobs.size(); i++)
            if (!hit[i]) missing.push_back(i);
    };

    // Fast in-process libtcc shard compile + cache + link path (Linux ELF & Windows PE32+).
    if (use_tcc_obj) {
        string rtobj, rt_err;
        #ifdef _WIN32
            rtobj = TccRuntimeObject(tcc_libpath, opts.debug, &rt_err);
        #else
            rtobj = FindCachedLinuxRuntimeObject(opts.debug);
            if (rtobj.empty()) {
                if (!ensure_tc()) return 1;
                // CP-151: Compile the cached Linux `--fast` runtime at `-O3` (`fast=false, release=!debug`)
                // so TinyCC `--fast` links full-speed AVX2 `GS_API` kernels with zero warm-rebuild cost.
                BuildOptions rt_opts = opts;
                rt_opts.fast = false;
                rt_opts.release = !opts.debug;
                Builder b { tc, rt_opts, msgs };
                rtobj = RuntimeObject(b);
            }
        #endif
        if (rtobj.empty() && opts.verbose && !rt_err.empty())
            ProgressPrint(cat("libtcc runtime fallback: ", rt_err));
        if (!rtobj.empty()) {
            string cfgtag = cat("tcc-", opts.debug ? "debug" : "fast");
            string cachebase, common_hash;
            vector<ShardJob> jobs;
            vector<size_t> missing;
            prepare_shards(cfgtag, "o", cachebase, common_hash, jobs, missing);
            if (timings)
                timings->hash_ms = chrono::duration<double, milli>(chrono::steady_clock::now() - t_hash0).count();

            if (opts.verbose)
                fprintf(msgs, "shards: %zu total, %zu cached, %zu to compile (libtcc)\n",
                        jobs.size(), jobs.size() - missing.size(), missing.size());

            auto t_comp0 = chrono::steady_clock::now();
            bool tcc_ok = true;
            string tcc_err;
            if (!missing.empty()) {
                std::error_code ec;
                filesystem::create_directories(filesystem::path(cachebase), ec);
                const string inc = "#include \"gs_shard_common.h\"\n";
                auto compile_one_tcc = [&](size_t m, string &csrc, string &err_out) -> bool {
                    auto &j = jobs[missing[m]];
                    std::error_code lec;
                    filesystem::create_directories(filesystem::path(j.objpath).parent_path(), lec);
                    csrc.clear();
                    csrc.reserve(sp.common_h.size() + j.body.size() + 4);
                    if (j.is_main) {
                        auto p = j.body.find(inc);
                        if (p != string_view::npos) {
                            csrc.append(j.body.data(), p);
                            csrc.append(sp.common_h);
                            csrc.push_back('\n');
                            csrc.append(j.body.data() + p + inc.size(), j.body.size() - p - inc.size());
                        } else {
                            csrc.append(sp.common_h);
                            csrc.push_back('\n');
                            csrc.append(j.body.data(), j.body.size());
                        }
                    } else {
                        csrc.append(sp.common_h);
                        csrc.push_back('\n');
                        csrc.append(j.body.data(), j.body.size());
                    }
                    auto tmp = cat(j.objpath, ".", nonce, ".", m, ".tmp.o");
                    if (!CompileJitObject(csrc, tcc_libpath, tmp, opts.debug, builddir, err_out, true)) {
                        filesystem::remove(filesystem::path(tmp), lec);
                        return false;
                    }
                    if (!publish_obj(tmp, j.objpath)) {
                        err_out = cat("publishing ", j.objpath, " failed");
                        return false;
                    }
                    return true;
                };
#ifdef __linux__
                // libtcc holds process-global state, so parallelize cold multi-shard
                // builds across short-lived COW fork() workers. Keep ProgressStep out
                // of scope here so no background ticker thread exists across fork().
                unsigned nw = missing.size() >= 8
                    ? (unsigned)std::min<size_t>(std::min<unsigned>(6u, std::max(1u, std::thread::hardware_concurrency())),
                                                 missing.size() / 2)
                    : 1u;
                if (nw > 1) {
                    fflush(nullptr);
                    vector<pid_t> pids;
                    pids.reserve(nw);
                    bool fork_failed = false;
                    for (unsigned w = 0; w < nw; w++) {
                        pid_t pid = fork();
                        if (pid == 0) {
                            string csrc, werr;
                            bool wok = true;
                            for (size_t m = w; m < missing.size(); m += nw) {
                                if (!compile_one_tcc(m, csrc, werr)) {
                                    if (!werr.empty()) {
                                        fwrite(werr.data(), 1, werr.size(), stderr);
                                        if (werr.back() != '\n') fputc('\n', stderr);
                                        fflush(stderr);
                                    }
                                    wok = false;
                                    break;
                                }
                            }
                            _exit(wok ? 0 : 1);
                        } else if (pid > 0) {
                            pids.push_back(pid);
                        } else {
                            fork_failed = true;
                            break;
                        }
                    }
                    if (!fork_failed) {
                        for (pid_t pid : pids) {
                            int status = 0;
                            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
                            if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) tcc_ok = false;
                        }
                        if (!tcc_ok) tcc_err = "libtcc parallel shard worker failed (see diagnostics above)";
                    } else {
                        for (pid_t pid : pids) {
                            int status = 0;
                            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
                        }
                        ProgressStep step(cat("compiling ", missing.size(), " shards (libtcc)"));
                        string csrc;
                        for (size_t m = 0; m < missing.size(); m++) {
                            if (!PathExists(jobs[missing[m]].objpath) &&
                                !compile_one_tcc(m, csrc, tcc_err)) {
                                tcc_ok = false;
                                break;
                            }
                        }
                    }
                } else
#elif defined(_WIN32)
                // Windows parallel libtcc shards (`CP-138`): libtcc holds process-global state, so
                // dispatch stripes 1..nw-1 to `goose --tcc-worker` child processes while parent builds stripe 0.
                unsigned nw = missing.size() >= 8
                    ? (unsigned)std::min<size_t>(std::min<unsigned>(6u, std::max(1u, std::thread::hardware_concurrency())),
                                                 missing.size() / 3)
                    : 1u;
                if (nw > 1) {
                    ProgressStep step(cat("compiling ", missing.size(), " shards (libtcc x", nw, ")"));
                    vector<string> bfiles(nw);
                    auto append_u32 = [](string &buf, uint32_t v) {
                        for (int k = 0; k < 4; k++) buf.push_back((char)((v >> (8 * k)) & 0xFFu));
                    };
                    auto nonce = (uint64_t)chrono::steady_clock::now().time_since_epoch().count();
                    bool prep_ok = true;
                    for (unsigned w = 1; w < nw && prep_ok; w++) {
                        string bdata;
                        bdata.reserve(missing.size() / nw * 4096);
                        for (size_t m = w; m < missing.size(); m += nw) {
                            auto &j = jobs[missing[m]];
                            std::error_code lec;
                            filesystem::create_directories(filesystem::path(j.objpath).parent_path(), lec);
                            auto tmp = cas::TempPathFor(j.objpath, cat(".tcc.", m, ".o"));
                            string csrc;
                            csrc.reserve(sp.common_h.size() + j.body.size() + 4);
                            csrc.append(sp.common_h);
                            csrc.push_back('\n');
                            csrc.append(j.body);
                            append_u32(bdata, (uint32_t)csrc.size()); bdata.append(csrc);
                            append_u32(bdata, (uint32_t)tmp.size());  bdata.append(tmp);
                            append_u32(bdata, (uint32_t)j.objpath.size()); bdata.append(j.objpath);
                        }
                        bfiles[w] = cat(builddir, "/tcc_batch_", nonce, "_", w, ".bin");
                        FILE *bfp = fopen(bfiles[w].c_str(), "wb");
                        if (!bfp || (!bdata.empty() && fwrite(bdata.data(), 1, bdata.size(), bfp) != bdata.size()))
                            prep_ok = false;
                        if (bfp) fclose(bfp);
                    }
                    struct CleanBatches {
                        vector<string> &fs;
                        ~CleanBatches() {
                            std::error_code ec;
                            for (auto &f : fs) if (!f.empty()) filesystem::remove(filesystem::path(f), ec);
                        }
                    } clean_batches { bfiles };
                    if (prep_ok) {
                        auto gexe = ExePath("goose");
                        vector<std::thread> wthreads;
                        vector<string> werrs(nw);
                        vector<char> woks(nw, 1);
                        for (unsigned w = 1; w < nw; w++) {
                            wthreads.emplace_back([&, w] {
                                auto r = RunProcess({ gexe, "--tcc-worker", tcc_libpath, builddir,
                                                      opts.debug ? "1" : "0", bfiles[w] });
                                if (r.code != 0) { woks[w] = 0; werrs[w] = r.output; }
                            });
                        }
                        string csrc;
                        for (size_t m = 0; m < missing.size(); m += nw) {
                            if (!compile_one_tcc(m, csrc, werrs[0])) { woks[0] = 0; break; }
                        }
                        for (auto &th : wthreads) th.join();
                        for (unsigned w = 0; w < nw; w++) {
                            if (!woks[w]) {
                                tcc_ok = false;
                                if (tcc_err.empty()) tcc_err = werrs[w].empty() ? "libtcc parallel shard worker failed" : werrs[w];
                            }
                        }
                    } else {
                        string csrc;
                        for (size_t m = 0; m < missing.size(); m++)
                            if (!compile_one_tcc(m, csrc, tcc_err)) { tcc_ok = false; break; }
                    }
                } else
#endif
                {
                    ProgressStep step(cat("compiling ", missing.size(), " shards (libtcc)"));
                    string csrc;
                    for (size_t m = 0; m < missing.size(); m++)
                        if (!compile_one_tcc(m, csrc, tcc_err)) { tcc_ok = false; break; }
                }
            }
            if (timings)
                timings->compile_ms = chrono::duration<double, milli>(chrono::steady_clock::now() - t_comp0).count();

            if (tcc_ok) {
                vector<string> objects;
                objects.reserve(jobs.size() + 2);
                for (auto &j : jobs) objects.push_back(j.objpath);
                objects.push_back(rtobj);
                std::error_code ec;
                auto exedirpath = filesystem::path(exe).parent_path();
                if (!exedirpath.empty()) filesystem::create_directories(exedirpath, ec);
                auto t_link0 = chrono::steady_clock::now();
                if (nativersps.empty() && !getenv("GOOSE_NO_TCC_EXE")) {
                    string exe_err;
                    if (CompileJitExecutable("", objects, tcc_libpath, exe, opts.debug, builddir, exe_err)) {
                        if (timings)
                            timings->link_ms = chrono::duration<double, milli>(chrono::steady_clock::now() - t_link0).count();
                        if (res_info) {
                            res_info->valid = true;
                            res_info->use_tcc_obj = true;
                            res_info->use_sys_linker = false;
                            res_info->runtime_obj = rtobj;
                            res_info->main_obj = jobs[0].objpath;
                            res_info->shard_objs.clear();
                            res_info->shard_objs.reserve(sp.shards.size());
                            for (size_t si = 0; si < sp.shards.size(); si++)
                                res_info->shard_objs.push_back(jobs[si + 1].objpath);
                            res_info->nativersps.clear();
                            res_info->tcc_support_lib.clear();
                        }
                        fprintf(msgs, "built %s\n", exe.c_str());
                        return 0;
                    }
                    tcc_err = exe_err;
                    if (opts.verbose)
                        ProgressPrint(cat("libtcc direct link fallback (", exe_err, ")"));
                }
                #ifdef __linux__
                    // On Linux, TinyCC ELF objects link cleanly via the system linker even
                    // with native packages or GOOSE_NO_TCC_EXE.
                    if (!ensure_tc()) return 1;
                    Builder b { tc, opts, msgs };
                    auto support = cat(tcc_libpath, "/libtcc1.a");
                    if (PathExists(support)) objects.push_back(support);
                    if (!b.Link("", objects, nativersps, exe, builddir, cat(builddir, "/cc.log"))) return 1;
                    if (res_info) {
                        res_info->valid = true;
                        res_info->use_tcc_obj = true;
                        res_info->use_sys_linker = true;
                        res_info->runtime_obj = rtobj;
                        res_info->main_obj = jobs[0].objpath;
                        res_info->shard_objs.clear();
                        res_info->shard_objs.reserve(sp.shards.size());
                        for (size_t si = 0; si < sp.shards.size(); si++)
                            res_info->shard_objs.push_back(jobs[si + 1].objpath);
                        res_info->nativersps = nativersps;
                        res_info->tcc_support_lib = PathExists(support) ? support : "";
                        res_info->tc = tc;
                        res_info->opts = opts;
                    }
                    if (timings)
                        timings->link_ms = chrono::duration<double, milli>(chrono::steady_clock::now() - t_link0).count();
                    fprintf(msgs, "built %s\n", exe.c_str());
                    return 0;
                #endif
            }
            if (opts.verbose && !tcc_err.empty())
                ProgressPrint(cat("libtcc --fast fallback to system toolchain: ", tcc_err));
            // Reset hash timer before falling through to system toolchain compilation.
            t_hash0 = chrono::steady_clock::now();
        }
    }

    if (!ensure_tc()) return 1;
    Builder b { tc, opts, msgs };
    auto rtobj = RuntimeObject(b);
    if (rtobj.empty()) return 1;

    auto objext = tc.style == "msvc" ? "obj" : "o";
    string cfgtag = cat(tc.id, "-", b.ProfileTag(), "-s", opts.simdmin);
    string cachebase, common_hash;
    vector<ShardJob> jobs;
    vector<size_t> missing;
    prepare_shards(cfgtag, objext, cachebase, common_hash, jobs, missing);

    // Write gs_shard_common.h only when its content changes (avoids gratuitous mtime churn
    // and never collides with a user header named common.h).
    auto common_path = cat(builddir, "/gs_shard_common.h");
    auto common_hash_path = cat(builddir, "/gs_shard_common.hash");
    {
        string prev;
        if (!LoadFile(common_hash_path, prev) || prev != common_hash) {
            if (!WriteFileAtomic(common_path, sp.common_h))
                throw CompileError { cat("cannot write ", common_path) };
            WriteFileAtomic(common_hash_path, common_hash);
        }
    }
    if (timings)
        timings->hash_ms = chrono::duration<double, milli>(chrono::steady_clock::now() - t_hash0).count();

    if (opts.verbose)
        fprintf(msgs, "shards: %zu total, %zu cached, %zu to compile (%s)\n",
                jobs.size(), jobs.size() - missing.size(), missing.size(), tc.name.c_str());

    auto t_comp0 = chrono::steady_clock::now();
    if (!missing.empty()) {
        std::error_code ec;
        filesystem::create_directories(filesystem::path(cachebase), ec);
        // Parallel compilation across CPU cores via the system C compiler.
        ProgressStep step(cat("compiling ", missing.size(), " shards"));
        atomic<size_t> next { 0 };
        atomic<bool> failed { false };
        unsigned nthreads = std::max(1u, std::thread::hardware_concurrency());
        nthreads = (unsigned)std::min<size_t>(nthreads, missing.size());
        vector<std::thread> pool;
        pool.reserve(nthreads);
        for (unsigned t = 0; t < nthreads; t++) {
            pool.emplace_back([&, t] {
                try {
                    for (;;) {
                        auto k = next.fetch_add(1);
                        if (k >= missing.size() || failed.load()) break;
                        auto &j = jobs[missing[k]];
                        std::error_code tec;
                        filesystem::create_directories(filesystem::path(j.objpath).parent_path(), tec);
                        auto cpath = cat(builddir, "/", j.stem, ".c");
                        string csrc = j.is_main ? string(j.body) : cat("#include \"gs_shard_common.h\"\n", j.body);
                        if (!WriteFileAtomic(cpath, csrc)) { failed = true; break; }
                        auto tmp = cat(j.objpath, ".", nonce, ".", t, ".tmp.", objext);
                        auto log = cat(builddir, "/", j.stem, ".log");
                        if (!b.CompileObject(cpath, tmp, cat("compiling ", j.stem), log, b.SimdFlags(),
                                             "", false)) {
                            filesystem::remove(filesystem::path(tmp), tec);
                            failed = true;
                            break;
                        }
                        if (!publish_obj(tmp, j.objpath)) {
                            failed = true;
                            break;
                        }
                    }
                } catch (...) {
                    failed = true;
                }
            });
        }
        for (auto &th : pool) th.join();
        if (failed.load()) return 1;
    }
    if (timings) timings->compile_ms = chrono::duration<double, milli>(chrono::steady_clock::now() - t_comp0).count();

    vector<string> objects;
    objects.reserve(jobs.size() + 2);
    for (auto &j : jobs) objects.push_back(j.objpath);
    objects.push_back(rtobj);

    if (!opts.dryrun) {
        std::error_code ec;
        auto exedirpath = filesystem::path(exe).parent_path();
        if (!exedirpath.empty()) filesystem::create_directories(exedirpath, ec);
    }
    auto t_link0 = chrono::steady_clock::now();
    if (!b.Link("", objects, nativersps, exe, builddir, cat(builddir, "/cc.log"))) return 1;
    if (res_info && !opts.dryrun && !opts.shared) {
        res_info->valid = true;
        res_info->use_tcc_obj = false;
        res_info->use_sys_linker = true;
        res_info->runtime_obj = rtobj;
        res_info->main_obj = jobs[0].objpath;
        res_info->shard_objs.clear();
        res_info->shard_objs.reserve(sp.shards.size());
        for (size_t si = 0; si < sp.shards.size(); si++)
            res_info->shard_objs.push_back(jobs[si + 1].objpath);
        res_info->nativersps = nativersps;
        res_info->tcc_support_lib.clear();
        res_info->tc = tc;
        res_info->opts = opts;
    }
    if (timings) timings->link_ms = chrono::duration<double, milli>(chrono::steady_clock::now() - t_link0).count();
    if (!opts.dryrun) fprintf(msgs, "built %s\n", exe.c_str());
    return 0;
}
// What `goose build` does once the compiler has written the program's C to
// `cfiles` in `builddir`: finds the runtime object for the toolchain `tc`,
// which built the native parts whose response files are `nativersps`
// (native.h and builtin.h, found by the caller) in link order, a package's
// before the packages it requires and the program's own C first of all, and
// links the executable, or with --shared the shared library (lib<stem>.so,
// lib<stem>.dylib or <stem>.dll), named by -o, the program's sidecar
// (`output`) or the root file. The exit code.
struct PrehashedC {
    string decls_hash;
    vector<string> unit_hashes;
    bool mono_self_contained = false;
};

// Stage 48A: Proof-Carrying Executable `.note.gfork.cert` (ELF) / `.gfcert` (PE) / `__GFORK,__cert` (Mach-O).
// Emits a fixed 8,192-byte non-executable read-only section (0% .text/runtime tax) and patches
// `text_blake3` in-place from the final linked binary's `.text` section right after linking (0 TOCTOU).
inline bool EmitCertNoteSource(const string &cpath, const string &cert_json, bool is_elf) {
    constexpr size_t kSlotBytes = 8192;
    constexpr size_t kHdrBytes = 16; // "GFORKCERTv1\0" (12B) + u32 payload_len (4B)
    if (cert_json.size() > kSlotBytes - kHdrBytes) return false;
    vector<uint8_t> raw;
    if (is_elf) {
        // Standard 20-byte ELF SHT_NOTE header: namesz=8 ("GFORK\0\0\0"), descsz=8192, type=0x47464354 ("GFCT").
        auto push32 = [&](uint32_t v) {
            for (int k = 0; k < 4; k++) raw.push_back((uint8_t)((v >> (k * 8)) & 0xFF));
        };
        push32(8);
        push32((uint32_t)kSlotBytes);
        push32(0x47464354u);
        const char nm[8] = { 'G', 'F', 'O', 'R', 'K', 0, 0, 0 };
        raw.insert(raw.end(), nm, nm + 8);
    }
    const char magic[12] = { 'G', 'F', 'O', 'R', 'K', 'C', 'E', 'R', 'T', 'v', '1', 0 };
    raw.insert(raw.end(), magic, magic + 12);
    uint32_t plen = (uint32_t)cert_json.size();
    for (int k = 0; k < 4; k++) raw.push_back((uint8_t)((plen >> (k * 8)) & 0xFF));
    raw.insert(raw.end(), cert_json.begin(), cert_json.end());
    raw.resize((is_elf ? 20u : 0u) + kSlotBytes, 0);
    string src;
    src.reserve(raw.size() * 4 + 512);
    src += "/* Auto-generated by Gfork Stage 48A (`goose build --verdict=full`). */\n";
    src += "#if defined(__APPLE__)\n";
    src += "__attribute__((section(\"__GFORK,__cert\"), aligned(4), used))\n";
    src += "#elif defined(_WIN32)\n";
    src += "#if defined(_MSC_VER)\n";
    src += "#if defined(_M_IX86)\n";
    src += "#pragma comment(linker, \"/INCLUDE:_gfork_cert_section_data\")\n";
    src += "#else\n";
    src += "#pragma comment(linker, \"/INCLUDE:gfork_cert_section_data\")\n";
    src += "#endif\n";
    src += "#pragma section(\".gfcert\", read)\n";
    src += "__declspec(allocate(\".gfcert\"))\n";
    src += "#else\n";
    src += "__attribute__((section(\".gfcert\"), aligned(4), used))\n";
    src += "#endif\n";
    src += "#else\n";
    src += "#if defined(__has_attribute)\n";
    src += "#if __has_attribute(retain)\n";
    src += "__attribute__((section(\".note.gfork.cert\"), aligned(4), used, retain))\n";
    src += "#else\n";
    src += "__attribute__((section(\".note.gfork.cert\"), aligned(4), used))\n";
    src += "#endif\n";
    src += "#else\n";
    src += "__attribute__((section(\".note.gfork.cert\"), aligned(4), used))\n";
    src += "#endif\n";
    src += "#endif\n";
    src += "const unsigned char gfork_cert_section_data[";
    Append(src, (unsigned long long)raw.size(), "] = {\n");
    for (size_t i = 0; i < raw.size(); i++) {
        if ((i & 15) == 0) src += "  ";
        Append(src, (unsigned)raw[i], ",");
        if ((i & 15) == 15 || i + 1 == raw.size()) src.push_back('\n');
    }
    src += "};\n";
    FILE *f = fopen(cpath.c_str(), "wb");
    if (!f) return false;
    bool ok = fwrite(src.data(), 1, src.size(), f) == src.size();
    return fclose(f) == 0 && ok;
}

inline bool PatchBinaryTextBlake3(const string &exe_path, FILE *msgs) {
    string bin;
    if (!LoadFile(exe_path, bin) || bin.size() < 64) {
        fprintf(msgs, "error: .note.gfork.cert: cannot read built binary %s\n", exe_path.c_str());
        return false;
    }
    auto rd16 = [&](size_t o) -> uint16_t {
        return (uint16_t)((uint8_t)bin[o] | ((uint16_t)(uint8_t)bin[o + 1] << 8));
    };
    auto rd32 = [&](size_t o) -> uint32_t {
        return (uint32_t)(uint8_t)bin[o] | ((uint32_t)(uint8_t)bin[o + 1] << 8) |
               ((uint32_t)(uint8_t)bin[o + 2] << 16) | ((uint32_t)(uint8_t)bin[o + 3] << 24);
    };
    auto rd64 = [&](size_t o) -> uint64_t {
        return (uint64_t)rd32(o) | ((uint64_t)rd32(o + 4) << 32);
    };
    auto in_bounds = [&](uint64_t off, uint64_t sz) -> bool {
        return off <= bin.size() && sz <= bin.size() - off;
    };
    uint64_t text_off = 0, text_sz = 0, cert_off = 0, cert_sz = 0;
    bool found_text = false, found_cert = false;
    if (bin[0] == 0x7F && bin[1] == 'E' && bin[2] == 'L' && bin[3] == 'F' && bin[4] == 2 && bin[5] == 1) {
        // ELF64 little-endian
        uint64_t shoff = rd64(40);
        uint16_t shent = rd16(58), shnum = rd16(60), shstr = rd16(62);
        if (shent >= 64 && shstr < shnum && in_bounds(shoff, (uint64_t)shnum * shent)) {
            uint64_t str_hdr = shoff + (uint64_t)shstr * shent;
            uint64_t str_off = rd64((size_t)str_hdr + 24), str_sz = rd64((size_t)str_hdr + 32);
            if (in_bounds(str_off, str_sz)) {
                for (uint16_t i = 0; i < shnum; i++) {
                    size_t h = (size_t)(shoff + (uint64_t)i * shent);
                    if (rd32(h + 4) == 8u) continue; // SHT_NOBITS occupies 0 file bytes
                    uint32_t noff = rd32(h);
                    if (noff >= str_sz) continue;
                    const char *nm = bin.data() + str_off + noff;
                    size_t maxn = (size_t)(str_sz - noff);
                    size_t nlen = 0;
                    while (nlen < maxn && nm[nlen] != 0) nlen++;
                    string sname(nm, nlen);
                    uint64_t soff = rd64(h + 24), ssz = rd64(h + 32);
                    if (!in_bounds(soff, ssz)) continue;
                    if (sname == ".text") {
                        if (found_text) return false;
                        text_off = soff; text_sz = ssz; found_text = true;
                    } else if (sname == ".note.gfork.cert") {
                        if (found_cert) return false;
                        cert_off = soff; cert_sz = ssz; found_cert = true;
                    }
                }
            }
        }
    } else if (bin[0] == 'M' && bin[1] == 'Z') {
        // PE/COFF (Win64)
        uint32_t pe = rd32(60);
        if (in_bounds(pe, 24) && bin[pe] == 'P' && bin[pe + 1] == 'E' && bin[pe + 2] == 0 && bin[pe + 3] == 0) {
            uint16_t nsec = rd16(pe + 6), optsz = rd16(pe + 20);
            uint64_t sec0 = (uint64_t)pe + 24 + optsz;
            if (in_bounds(sec0, (uint64_t)nsec * 40)) {
                for (uint16_t i = 0; i < nsec; i++) {
                    size_t h = (size_t)(sec0 + (uint64_t)i * 40);
                    size_t nlen = 0;
                    while (nlen < 8 && bin[h + nlen] != 0) nlen++;
                    string sname(bin.data() + h, nlen);
                    uint32_t rsz = rd32(h + 16), roff = rd32(h + 20);
                    if (!in_bounds(roff, rsz)) continue;
                    if (sname == ".text") {
                        if (found_text) return false;
                        text_off = roff; text_sz = rsz; found_text = true;
                    } else if (sname == ".gfcert") {
                        if (found_cert) return false;
                        cert_off = roff; cert_sz = rsz; found_cert = true;
                    }
                }
            }
        }
    } else if (rd32(0) == 0xFEEDFACFu) {
        // Mach-O 64 LE
        uint32_t ncmds = rd32(16);
        uint64_t pos = 32;
        for (uint32_t ci = 0; ci < ncmds && in_bounds(pos, 8); ci++) {
            uint32_t cmd = rd32((size_t)pos), csz = rd32((size_t)pos + 4);
            if (csz < 8 || !in_bounds(pos, csz)) break;
            if (cmd == 0x19u && csz >= 72) {
                uint32_t nsect = rd32((size_t)pos + 64);
                uint64_t spos = pos + 72;
                for (uint32_t si = 0; si < nsect && spos + 80 <= pos + csz; si++, spos += 80) {
                    string sn(bin.data() + spos, strnlen(bin.data() + spos, 16));
                    string gn(bin.data() + spos + 16, strnlen(bin.data() + spos + 16, 16));
                    uint64_t ssz = rd64((size_t)spos + 40);
                    uint32_t soff = rd32((size_t)spos + 48);
                    if (!in_bounds(soff, ssz)) continue;
                    if (gn == "__TEXT" && sn == "__text") {
                        if (found_text) return false;
                        text_off = soff; text_sz = ssz; found_text = true;
                    } else if (gn == "__GFORK" && sn == "__cert") {
                        if (found_cert) return false;
                        cert_off = soff; cert_sz = ssz; found_cert = true;
                    }
                }
            }
            pos += csz;
        }
    }
    if (!found_text || !found_cert || text_sz == 0 || cert_sz < 64) {
        fprintf(msgs, "error: .note.gfork.cert: missing .text (%d) or cert section (%d) in %s\n",
                (int)found_text, (int)found_cert, exe_path.c_str());
        return false;
    }
    string text_hex = Blake3::HashHex(string_view(bin.data() + text_off, (size_t)text_sz));
    const string needle = "\"text_blake3\":\"0000000000000000000000000000000000000000000000000000000000000000\"";
    string_view cert_sv(bin.data() + cert_off, (size_t)cert_sz);
    size_t mpos = cert_sv.find(string_view("GFORKCERTv1\0", 12));
    size_t tpos = (mpos != string_view::npos) ? cert_sv.find(needle, mpos) : string_view::npos;
    if (tpos == string_view::npos || !in_bounds(cert_off + tpos + 15, 64)) {
        fprintf(msgs, "error: .note.gfork.cert: placeholder not found inside cert section of %s\n", exe_path.c_str());
        return false;
    }
    uint64_t patch_off = cert_off + tpos + 15;
    FILE *f = fopen(exe_path.c_str(), "r+b");
    bool sought = false;
    if (f) {
#ifdef _WIN32
        sought = (_fseeki64(f, (int64_t)patch_off, SEEK_SET) == 0);
#else
        sought = (fseeko(f, (off_t)patch_off, SEEK_SET) == 0);
#endif
    }
    bool wrote = sought && fwrite(text_hex.data(), 1, 64, f) == 64;
    bool closed = f ? (fclose(f) == 0) : false;
    if (!wrote || !closed) {
        fprintf(msgs, "error: .note.gfork.cert: failed to write patched binary %s\n", exe_path.c_str());
        return false;
    }
    return true;
}

inline int BuildExecutable(const string &rootfile, const string &cfile,
                           const vector<string> &cfiles, const string &builddir,
                           const Toolchain &tc, const BuildOptions &opts, FILE *msgs,
                           const vector<string> &nativersps, const string &output,
                           const PrehashedC *prehash = nullptr) {
    Builder b { tc, opts, msgs };
    vector<string> objects;
    if (!opts.standalone) {
        auto obj = RuntimeObject(b);
        if (obj.empty()) return 1;
        objects.push_back(obj);
    }
    auto exe = ResolveExePath(rootfile, opts, output);
    if (!opts.dryrun) {
        std::error_code ec;
        auto exedirpath = filesystem::path(exe).parent_path();
        if (!exedirpath.empty()) filesystem::create_directories(exedirpath, ec);
    }
    string link_cfile = cfile;
    bool can_obj_cas = !opts.dryrun && !opts.opt_remarks && opts.pgo_gen.empty() &&
                       opts.pgo_use.empty() && !(tc.style == "msvc" && opts.debug) &&
                       cas::Z3CacheEnabled();
    const char *oext = tc.style == "msvc" ? "obj" : "o";
    auto mode_tag = cat(tc.id, "|", b.ProfileTag(), "|", opts.simdmin, "|",
                        opts.standalone ? "S" : "R",
                        opts.shared ? "D" : opts.staticlib ? "A" : "E");
    if (cfiles.size() > 1) {
        // Each generated C unit gets its own object and log, backed by per-unit
        // BLAKE3 CAS (`split_obj1`) when eligible. Bound concurrent compiler
        // invocations, and only link after all succeed.
        vector<string> unitobjects;
        const char *ext = b.tc.style == "msvc" ? ".obj" : ".o";
        for (auto &c : cfiles) unitobjects.push_back(cat(c, ext));
        string decls_hash;
        if (can_obj_cas) {
            if (prehash && !prehash->decls_hash.empty()) {
                decls_hash = prehash->decls_hash;
            } else {
                string decls_src;
                if (LoadFile(cat(builddir, "/goose_split_decls.h"), decls_src) && !decls_src.empty())
                    decls_hash = Blake3::HashHex(decls_src);
            }
        }
        vector<char> ok(cfiles.size(), 0);
        vector<exception_ptr> errors(cfiles.size());
        auto compile = [&](size_t i) {
            try {
                if (!decls_hash.empty()) {
                    string uh;
                    if (prehash && i < prehash->unit_hashes.size() && !prehash->unit_hashes[i].empty()) {
                        uh = prehash->unit_hashes[i];
                    } else {
                        string usrc;
                        if (LoadFile(cfiles[i], usrc) && !usrc.empty()) uh = Blake3::HashHex(usrc);
                    }
                    if (!uh.empty()) {
                        auto ukey = cas::KeyHex2("split_obj1",
                                                 cat(decls_hash, "|", uh),
                                                 mode_tag);
                        auto cached_obj = cas::ObjectPath(ukey, oext);
                        if (PathExists(cached_obj)) {
                            unitobjects[i] = cached_obj;
                            ok[i] = 1;
                            return;
                        }
                        std::error_code ec;
                        auto parent = filesystem::path(cached_obj).parent_path();
                        filesystem::create_directories(parent, ec);
                        if (!ec || PathExists(parent.string())) {
                            auto tmp_obj = cas::TempPathFor(cached_obj, cat(".tmp.", i, ".", oext));
                            if (!b.CompileObject(cfiles[i], tmp_obj,
                                                 cat("compiling ", cfiles[i]), cat(unitobjects[i], ".log"),
                                                 b.SimdFlags(), "", false)) {
                                filesystem::remove(filesystem::path(tmp_obj), ec);
                                ok[i] = 0;
                                return;
                            }
                            if (cas::PublishFile(tmp_obj, cached_obj) || PathExists(cached_obj)) {
                                filesystem::remove(filesystem::path(tmp_obj), ec);
                                unitobjects[i] = cached_obj;
                                ok[i] = 1;
                                return;
                            }
                            filesystem::remove(filesystem::path(tmp_obj), ec);
                        }
                    }
                }
                ok[i] = b.CompileObject(cfiles[i], unitobjects[i],
                                        cat("compiling ", cfiles[i]), cat(unitobjects[i], ".log"),
                                        b.SimdFlags(), "", false);
            } catch (...) {
                errors[i] = current_exception();
            }
        };
        if (opts.dryrun) {
            for (size_t i = 0; i < cfiles.size(); i++) compile(i);
        } else {
            ProgressStep step(cat("compiling ", cfiles.size(), " C units"));
            atomic<size_t> next { 0 };
            auto workers = min(cfiles.size(), (size_t)max(1u, thread::hardware_concurrency()));
            vector<thread> jobs;
            jobs.reserve(workers);
            for (size_t i = 0; i < workers; i++) jobs.emplace_back([&] {
                for (;;) {
                    auto j = next.fetch_add(1);
                    if (j >= cfiles.size()) break;
                    compile(j);
                }
            });
            for (auto &job : jobs) job.join();
        }
        for (auto &error : errors) if (error) rethrow_exception(error);
        if (std::find(ok.begin(), ok.end(), (char)0) != ok.end()) return 1;
        objects.insert(objects.begin(), unitobjects.begin(), unitobjects.end());
        link_cfile.clear();
    } else if (can_obj_cas && !cfile.empty()) {
        // Stage 38B: Monolithic `--release` / standard `.o` CAS (`mono_obj1`), skipping C compile
        // when generated C & toolchain profile match an already-compiled object in `$GOOSE_HOME/cas`.
        string mhash;
        if (prehash && prehash->mono_self_contained && !prehash->unit_hashes.empty()) {
            mhash = prehash->unit_hashes[0];
        } else {
            string csrc;
            if (LoadFile(cfile, csrc) && !csrc.empty() &&
                csrc.rfind("#include \"", 0) != 0 && csrc.find("\n#include \"") == string::npos)
                mhash = Blake3::HashHex(csrc);
        }
        if (!mhash.empty()) {
            auto mkey = cas::KeyHex2("mono_obj1", mhash, mode_tag);
            auto cached_obj = cas::ObjectPath(mkey, oext);
            if (!PathExists(cached_obj)) {
                std::error_code ec;
                filesystem::create_directories(filesystem::path(cached_obj).parent_path(), ec);
                auto tmp_obj = cas::TempPathFor(cached_obj, cat(".tmp.", oext));
                if (!b.CompileObject(cfile, tmp_obj, cat("compiling ", PathStem(exe)), cat(builddir, "/cc.log"),
                                     b.SimdFlags())) {
                    filesystem::remove(filesystem::path(tmp_obj), ec);
                    return 1;
                }
                if (!cas::PublishFile(tmp_obj, cached_obj)) {
                    filesystem::remove(filesystem::path(tmp_obj), ec);
                }
            }
            if (PathExists(cached_obj)) {
                objects.insert(objects.begin(), cached_obj);
                link_cfile.clear();
            }
        }
    }
    if (!opts.cert_json.empty() && !opts.dryrun && !opts.staticlib) {
        auto cert_c = cat(builddir, "/gfork_cert_note.c");
        auto cert_o = cat(builddir, "/gfork_cert_note.", oext);
        bool is_elf = (opts.target.os != "windows" && opts.target.os != "macos");
        if (!EmitCertNoteSource(cert_c, opts.cert_json, is_elf)) {
            fprintf(msgs, "error: .note.gfork.cert payload exceeds 8,176 B capacity or write failed\n");
            return 1;
        }
        if (!b.CompileObject(cert_c, cert_o, "compiling .note.gfork.cert", cat(builddir, "/cert_note.log"),
                             {}, "", false)) return 1;
        objects.push_back(cert_o);
    }
    bool ok = opts.staticlib
        ? b.ArchiveStatic(link_cfile, objects, nativersps, exe, builddir, cat(builddir, "/cc.log"))
        : b.Link(link_cfile, objects, nativersps, exe, builddir, cat(builddir, "/cc.log"));
    if (!ok) return 1;
    if (!opts.cert_json.empty() && !opts.dryrun && !opts.staticlib) {
        if (!PatchBinaryTextBlake3(exe, msgs)) return 1;
    }
    if (!opts.dryrun) fprintf(msgs, "built %s\n", exe.c_str());
    return 0;
}

}  // namespace goose
