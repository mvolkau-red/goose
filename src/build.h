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
        return release || checked || !cpu.empty() || (!lto.empty() && lto != "off") || !pgo_gen.empty() || !pgo_use.empty() || !fp_contract.empty() || jcc_align || simdmin != 0 || wasm_tail_call;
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
    bool IsCppgm() const { return tc.name == "cppgm"; }

    // True when a Windows gcc-style driver (e.g. clang targeting x86_64-pc-windows-msvc) links via lld-link / MSVC ABI.
    bool IsWindowsMsvcAbi() const {
        if (TargetOs() != "windows") return false;
        if (tc.style == "msvc") return true;
        if (tc.name == "zig" || opts.target.is_cross) return opts.target.abi == "msvc";
        if (opts.dryrun) return false;
        static mutex dm_mu;
        static unordered_map<string, bool> dm_cache;
        {
            lock_guard<mutex> lk(dm_mu);
            if (auto it = dm_cache.find(tc.id); it != dm_cache.end()) return it->second;
        }
        bool is_msvc = false;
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
        return is_msvc;
    }

    // Single Source of Truth for LTO mode (`""`, `"thin"`, or `"full"`):
    // Auto-enables ThinLTO on `--release` (non-checked) with Clang / clang-cl when lld or Apple ld64
    // is available; opt out cleanly with `--lto=off`.
    string EffectiveLto() const {
        if (opts.lto == "off" || opts.debug || opts.fast || opts.staticlib ||
            !opts.pgo_gen.empty() || IsWasm() || tc.name == "tcc" ||
            tc.name == "cppgm" || tc.name == "ftlc")
            return "";
        if (!opts.lto.empty()) return opts.lto;
        if (opts.release && !opts.checked && (tc.name == "clang" || IsClangCl())) {
            if (TargetOs() == "macos" || tc.has_lld) return "thin";
        }
        return "";
    }

    string ProfileTag(bool include_pic = true) const {
        string tag = opts.debug ? "debug" : (opts.fast ? "fast" : (opts.checked ? "checked" : (opts.release ? "O3" : "release")));
        if (!opts.debug && !opts.fast) {
            if (!opts.cpu.empty()) Append(tag, "-cpu_", opts.cpu);
            auto eff_lto = EffectiveLto();
            if (!eff_lto.empty()) Append(tag, "-lto_", eff_lto);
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
        if (!opts.HasCustomProfile() && !opts.shared && !opts.staticlib && EffectiveLto().empty()) return "";
        return cat("-", ProfileTag(true));
    }

    // The compile flags of both styles: optimization, or debug information
    // and none of it, then the toolchain's own cflags. Defines go into the C
    // itself (main.cpp), never here.
    vector<string> CFlags(bool with_remarks = false) const {
        vector<string> f;
        auto eff_lto = EffectiveLto();
        if (IsCppgm()) {
            // Hybrid opt-in cppgm shard compiler: minimal clean flags only (never -D__TINYC__, never PCH/LTO/GNU flags).
            if (opts.debug) f = { "-O0", "-g" };
            else if (opts.fast) f = { "-O0" };
            else if (opts.release || opts.checked) f = { "-O3" };
            else f = { "-O2" };
            return f;
        }
        if (tc.style == "msvc") {
            f = { "/nologo", "/Brepro" };
            if (opts.debug) f.push_back("/Od"), f.push_back("/Zi");
            else if (opts.fast) f.push_back("/Od");
            else if (opts.release || opts.checked) { f.push_back("/O2"); f.push_back("/Ob3"); }
            else f.push_back("/O2");
            if (!opts.debug && !opts.fast) {
                if (opts.release) {
                    f.push_back("/Gy");
                    f.push_back("/Gw");
                }
                if (IsClangCl()) {
                    f.push_back("/clang:-fno-math-errno");
                    if (opts.release && TargetOs() != "wasi") {
                        f.push_back("/clang:-falign-functions=32");
                        f.push_back(TargetArch() == "aarch64" ? "/clang:-falign-loops=8" : "/clang:-falign-loops=32");
                    }
                    if (!opts.cpu.empty())
                        f.push_back(cat(TargetArch() == "aarch64" ? "/clang:-mcpu=" : "/clang:-march=", opts.cpu));
                    else if (TargetArch() == "x86_64" && opts.simdmin == 0)
                        f.push_back("/clang:-march=x86-64-v2");
                    if (!eff_lto.empty())
                        f.push_back(eff_lto == "thin" ? "-flto=thin" : "-flto");
                    if (!opts.pgo_gen.empty())
                        f.push_back(cat("-fprofile-instr-generate=", opts.pgo_gen, "/goose_%p.profraw"));
                    else if (!opts.pgo_use.empty())
                        f.push_back(cat("-fprofile-instr-use=", opts.pgo_use));
                } else {
                    if (!opts.cpu.empty() || !opts.pgo_gen.empty() || !opts.pgo_use.empty())
                        throw CompileError { "--cpu, --pgo-gen, and --pgo-use are not supported with MSVC cl.exe; use --cc clang-cl or --cc clang" };
                    if (!eff_lto.empty()) f.push_back("/GL");
                }
            }
        } else if (opts.debug) {
            f = { "-O0", "-g" };
        } else if (opts.fast) {
            f = { "-O0" };
        } else {
            f = { (opts.release || opts.checked) ? "-O3" : "-O2" };
            if (tc.name != "tcc" && tc.name != "ftlc") {
                f.push_back("-fno-math-errno");
                if (IsGcc()) f.push_back("-fno-trapping-math");
            }
            if (opts.release && TargetOs() != "wasi" && tc.name != "tcc" && tc.name != "ftlc") {
                f.push_back(TargetArch() == "aarch64" ? "-falign-loops=8" : "-falign-loops=32");
                f.push_back("-falign-functions=32");
                if (TargetOs() == "linux") {
                    f.push_back("-ffunction-sections");
                    f.push_back("-fdata-sections");
                    if (!opts.shared && !opts.staticlib) {
                        f.push_back("-fno-plt");
                        f.push_back("-fno-semantic-interposition");
                        f.push_back("-fvisibility=hidden");
                    }
                } else if (TargetOs() == "macos") {
                    if (!opts.shared && !opts.staticlib) f.push_back("-fvisibility=hidden");
                } else if (TargetOs() == "windows" && !IsWindowsMsvcAbi()) {
                    f.push_back("-ffunction-sections");
                    f.push_back("-fdata-sections");
                }
            }
            if (!IsWasm()) {
                if (!opts.cpu.empty()) {
                    f.push_back(cat(TargetArch() == "aarch64" ? "-mcpu=" : "-march=", opts.cpu));
                } else if (TargetArch() == "x86_64" && tc.name != "tcc" && tc.name != "ftlc" && opts.simdmin == 0) {
                    bool hasarch = false;
                    for (auto &c : tc.cflags)
                        if (c.rfind("-march=", 0) == 0 || c.rfind("-mcpu=", 0) == 0) hasarch = true;
                    if (!hasarch) f.push_back("-march=x86-64-v2");
                }
            }
            if (!eff_lto.empty()) {
                if (eff_lto == "thin") f.push_back(IsGcc() ? "-flto=auto" : "-flto=thin");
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
            vector<const char *> features = { "avx2", "fma", "bmi", "bmi2", "lzcnt", "popcnt", "sse4.2", "pclmul" };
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

    // 53C-ABI-REPRO-DETERMINISM: Remap host paths to canonical virtual roots so 2-dir builds
    // produce bit-for-bit identical object files & executables across directories.
    void AppendPrefixMap(vector<string> &argv, const string &from_dir, const string &to_prefix) const {
        if (from_dir.empty() || tc.name == "tcc" || tc.name == "ftlc" || tc.name == "cppgm") return;
        if (tc.style == "msvc" && !IsClangCl()) return;
        string d = from_dir;
        for (char &ch : d) if (ch == '\\') ch = '/';
        while (d.size() > 1 && d.back() == '/') d.pop_back();
        if (d.empty()) return;
        if (IsClangCl()) argv.push_back(cat("/clang:-ffile-prefix-map=", d, "=", to_prefix));
        else argv.push_back(cat("-ffile-prefix-map=", d, "=", to_prefix));
    }

    void AppendReproCompileFlags(vector<string> &argv, const string &src_file) const {
        if (tc.name == "tcc" || tc.name == "ftlc" || tc.name == "cppgm") return;
        if (tc.style == "msvc" && !IsClangCl()) return;
        auto norm_dir = [](string d) -> string {
            for (char &ch : d) if (ch == '\\') ch = '/';
            while (d.size() > 1 && d.back() == '/') d.pop_back();
            return d;
        };
        vector<pair<string, string>> maps;
        if (!src_file.empty()) {
            auto sdir = norm_dir(DirOf(src_file));
            if (!sdir.empty()) maps.push_back({ std::move(sdir), "/goose-build" });
        }
        auto ghome = norm_dir(GooseHome());
        if (!ghome.empty()) maps.push_back({ std::move(ghome), "/goose-home" });
        std::error_code ec;
        auto cwd = norm_dir(filesystem::current_path(ec).lexically_normal().generic_string());
        if (!ec && !cwd.empty()) maps.push_back({ std::move(cwd), "/goose-src" });
        // GCC evaluates -ffile-prefix-map LIFO (last flag wins); emit shortest/most-general
        // prefixes first and longest/most-specific (e.g. build dir) last so both GCC & Clang match!
        sort(maps.begin(), maps.end(), [](const auto &a, const auto &b) {
            return a.first.size() < b.first.size();
        });
        for (const auto &m : maps) AppendPrefixMap(argv, m.first, m.second);
    }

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
        AppendReproCompileFlags(argv, src);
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
            argv.push_back("/Brepro");
            argv.push_back(cat("/OUT:", outlib));
            for (auto &o : all_objs) argv.push_back(o);
        } else if (tc.name == "zig") {
            argv.push_back(tc.cc);
            argv.push_back("ar");
            argv.push_back("rcsD");
            argv.push_back(outlib);
            for (auto &o : all_objs) argv.push_back(o);
        } else {
#ifdef _WIN32
            const char *ar_ext = ".exe";
#else
            const char *ar_ext = "";
#endif
            string ar;
            if (!EffectiveLto().empty()) {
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
#ifdef __APPLE__
            bool host_bsd_ar = ar.find("llvm-ar") == string::npos;
            argv.push_back(host_bsd_ar ? "rcs" : "rcsD");
#else
            argv.push_back("rcsD");
#endif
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
        if (!src.empty()) {
            AppendReproCompileFlags(argv, src);
            for (auto &f : SimdFlags()) argv.push_back(f);
        }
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
        auto eff_lto = EffectiveLto();
        auto lto_cache = cat(GooseHome(), "/cas/thinlto");
        if (eff_lto == "thin" && !opts.dryrun) {
            std::error_code lec;
            filesystem::create_directories(filesystem::path(lto_cache), lec);
        }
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
            if (IsClangCl()) {
                if (!eff_lto.empty()) argv.push_back("-fuse-ld=lld");
                else if (!tc.ldflag.empty()) argv.push_back(tc.ldflag);
                argv.push_back("/clang:-Wl,/Brepro");
                if (opts.release && !opts.debug && !opts.fast) {
                    argv.push_back("/clang:-Wl,/OPT:REF");
                    argv.push_back("/clang:-Wl,/OPT:ICF");
                }
                if (eff_lto == "thin") {
                    argv.push_back(cat("/clang:-Wl,/lldltocache:", lto_cache));
                    argv.push_back("/clang:-Wl,/lldltocachepolicy:cache_size_bytes=536870912");
                }
            } else {
                argv.push_back("/link");
                argv.push_back("/Brepro");
                if (opts.release && !opts.debug && !opts.fast) {
                    argv.push_back("/OPT:REF");
                    argv.push_back("/OPT:ICF");
                }
                if (!eff_lto.empty()) argv.push_back("/LTCG");
            }
        } else {
            // Select effective linker flag: ThinLTO requires ld.lld/lld-link on Linux/Windows (even if mold/wild won ldflag).
            string use_ld = tc.ldflag;
            if (!eff_lto.empty()) {
                if (IsGcc() || use_ld == "-fuse-ld=wild") use_ld.clear();
                if (eff_lto == "thin" && (tc.name == "clang") && tc.has_lld && TargetOs() != "macos")
                    use_ld = "-fuse-ld=lld";
            }
            if (!use_ld.empty()) argv.push_back(use_ld);
            if (TargetOs() == "linux" && opts.fast) {
                argv.push_back("-Wl,--no-eh-frame-hdr");
                if (!opts.shared) argv.push_back("-no-pie");
            }
            bool is_win_msvc = IsWindowsMsvcAbi();
            if (tc.name != "tcc" && tc.name != "ftlc") {
                if (TargetOs() == "linux") argv.push_back("-Wl,--build-id=none");
                else if (TargetOs() == "macos") argv.push_back("-Wl,-no_uuid");
                else if (TargetOs() == "windows")
                    argv.push_back(is_win_msvc ? "-Wl,/Brepro" : "-Wl,--no-insert-timestamp");
            }
            if (opts.release && !opts.debug && tc.name != "tcc" && tc.name != "ftlc") {
                if (TargetOs() == "linux") {
                    argv.push_back("-Wl,--gc-sections");
                    if (use_ld == "-fuse-ld=lld" || use_ld == "-fuse-ld=mold")
                        argv.push_back("-Wl,--icf=safe");
                    if (!opts.cert_json.empty()) argv.push_back("-Wl,-u,gfork_cert_section_data");
                } else if (TargetOs() == "macos") {
                    argv.push_back("-Wl,-dead_strip");
                    if (!opts.cert_json.empty()) argv.push_back("-Wl,-u,_gfork_cert_section_data");
                } else if (TargetOs() == "windows") {
                    if (is_win_msvc) {
                        argv.push_back("-Wl,/OPT:REF");
                        argv.push_back("-Wl,/OPT:ICF");
                    } else {
                        argv.push_back("-Wl,--gc-sections");
                        if (use_ld == "-fuse-ld=lld") argv.push_back("-Wl,--icf=safe");
                        if (!opts.cert_json.empty()) argv.push_back("-Wl,-u,gfork_cert_section_data");
                    }
                }
            }
            if (eff_lto == "thin") {
                if (TargetOs() == "macos") {
                    argv.push_back(cat("-Wl,-cache_path_lto,", lto_cache));
                } else if (TargetOs() == "windows" && is_win_msvc && use_ld == "-fuse-ld=lld") {
                    argv.push_back(cat("-Wl,/lldltocache:", lto_cache));
                    argv.push_back("-Wl,/lldltocachepolicy:cache_size_bytes=536870912");
                } else if (use_ld == "-fuse-ld=lld") {
                    argv.push_back(cat("-Wl,--thinlto-cache-dir=", lto_cache));
                    argv.push_back("-Wl,--thinlto-cache-policy=cache_size_bytes=536870912");
                }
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
                    argv.push_back(is_win_msvc ? "-Wl,/STACK:67108864" : "-Wl,--stack,67108864");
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
#if defined(__x86_64__)
    constexpr uint16_t kHostMachine = 62;   // EM_X86_64
#elif defined(__aarch64__)
    constexpr uint16_t kHostMachine = 183;  // EM_AARCH64
#elif defined(__riscv) && __riscv_xlen == 64
    constexpr uint16_t kHostMachine = 243;  // EM_RISCV
#else
    return "";
#endif
    auto root = cat(GooseHome(), "/build/runtime/", RuntimeVersion());
    std::error_code ec;
    if (!filesystem::is_directory(filesystem::path(root), ec)) return "";
    auto is_native_elf = [&](const string &p) -> bool {
        FILE *f = fopen(p.c_str(), "rb");
        if (!f) return false;
        unsigned char hdr[20] = {};
        bool ok = fread(hdr, 1, sizeof(hdr), f) == sizeof(hdr) &&
                  hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F' &&
                  hdr[4] == 2 && hdr[5] == 1 &&         // ELFCLASS64, ELFDATA2LSB
                  hdr[16] == 1 && hdr[17] == 0;         // ET_REL
        fclose(f);
        if (!ok) return false;
        uint16_t mach = (uint16_t)(hdr[18] | ((uint16_t)hdr[19] << 8));
        return mach == kHostMachine;
    };
    auto has_suffix = [](const string &s, string_view suf) {
        return s.size() > suf.size() &&
               s.compare(s.size() - suf.size(), suf.size(), suf.data(), suf.size()) == 0;
    };
    string fallback;
    for (auto &ent : filesystem::directory_iterator(filesystem::path(root), ec)) {
        if (!ent.is_directory(ec)) continue;
        auto name = ent.path().filename().string();
        if (name.rfind("tcc-", 0) == 0) continue;
        #ifdef __GLIBC__
            if (name.find("-musl") != string::npos || name.find("-android") != string::npos) continue;
        #else
            if (name.find("-gnu") != string::npos || name.find("-android") != string::npos) continue;
        #endif
        bool preferred = debug ? has_suffix(name, "-debug") : has_suffix(name, "-O3");
        bool secondary = !debug && fallback.empty() && has_suffix(name, "-release");
        if (!preferred && !secondary) continue;
        auto cand = cat(ent.path().string(), "/goose_runtime.o");
        if (!is_native_elf(cand)) continue;
        if (preferred) return cand;
        fallback = std::move(cand);
    }
    return fallback;
}

struct BuildTimings {
    double rt_ms = 0;
    double hash_ms = 0;
    double compile_ms = 0;
    double link_ms = 0;
};

// Worker count bounded by optional `GOOSE_JOBS` env var (always in [1, task_count]).
inline unsigned EffectiveJobs(size_t task_count) {
    unsigned hw = std::max(1u, std::thread::hardware_concurrency());
    if (auto env = getenv("GOOSE_JOBS"); env && *env) {
        char *end = nullptr;
        long v = strtol(env, &end, 10);
        if (end && *end == '\0' && v >= 1) {
            if ((unsigned long)v < (unsigned long)hw) hw = (unsigned)v;
        }
    }
    return (unsigned)std::min<size_t>(hw, std::max<size_t>(1, task_count));
}

// Luce-style 6-section hash snapshot of `gs_shard_common.h` for rebuild-cause diagnostics.
inline vector<pair<string, string>> HashCommonSections(string_view common_h) {
    size_t p_types = common_h.find("/* ---- types ---- */");
    size_t p_data  = common_h.find("/* ---- data decls ---- */");
    size_t p_ext   = common_h.find("/* ---- extern prototypes ---- */");
    size_t p_proto = common_h.find("/* ---- prototypes ---- */");
    size_t n = common_h.size();
    auto clamp_end = [&](size_t s, size_t e) { return e == string_view::npos ? n : (e < s ? s : e); };
    size_t s_types = p_types == string_view::npos ? n : p_types;
    size_t s_data  = p_data  == string_view::npos ? n : p_data;
    size_t s_ext   = p_ext   == string_view::npos ? n : p_ext;
    size_t s_proto = p_proto == string_view::npos ? n : p_proto;
    size_t s_rtext = s_ext;
    if (s_data < s_ext) {
        size_t rt_pos = common_h.find("/* Goose runtime", s_data);
        if (rt_pos != string_view::npos && rt_pos < s_ext) s_rtext = rt_pos;
    }
    auto slice = [&](size_t a, size_t b) {
        a = std::min(a, n); b = std::min(b, n);
        return a < b ? common_h.substr(a, b - a) : string_view();
    };
    return {
        { "preamble",    Blake3::HashHex(slice(0, clamp_end(0, s_types))) },
        { "types",       Blake3::HashHex(slice(s_types, clamp_end(s_types, s_data))) },
        { "data",        Blake3::HashHex(slice(s_data, clamp_end(s_data, s_rtext))) },
        { "runtime_ext", Blake3::HashHex(slice(s_rtext, clamp_end(s_rtext, s_ext))) },
        { "externs",     Blake3::HashHex(slice(s_ext, clamp_end(s_ext, s_proto))) },
        { "protos",      Blake3::HashHex(slice(s_proto, n)) },
    };
}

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

inline bool ResolveCppgmHostToolchain(const BuildOptions &opts, Toolchain &host_tc,
                                      BuildOptions &host_opts, FILE *msgs,
                                      const char *ctx = "host C compiler/linker (clang/gcc/cc)") {
    string hwhy;
    if (!FindToolchain("", host_tc, hwhy, false, &opts.target, /*skip_env=*/true)) {
        fprintf(msgs, "error: --cc cppgm requires a %s: %s\n", ctx, hwhy.c_str());
        return false;
    }
    host_opts = opts;
    host_opts.fast = false;
    host_opts.release = !opts.debug;
    host_opts.lto = "off";
    return true;
}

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
            unsigned nh = EffectiveJobs(jobs.size());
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
        auto t_rt0 = chrono::steady_clock::now();
        string rtobj, rt_err;
        #ifdef _WIN32
            rtobj = TccRuntimeObject(tcc_libpath, opts.debug, &rt_err);
        #else
            rtobj = FindCachedLinuxRuntimeObject(opts.debug);
            if (rtobj.empty()) {
                if (!ensure_tc()) return 1;
                // CP-151: Compile the cached Linux `--fast` runtime at `-O3` (`lto=off`, `release=!debug`)
                // so TinyCC `--fast` links full-speed native ELF AVX2 `GS_API` kernels with zero warm-rebuild cost.
                BuildOptions rt_opts;
                rt_opts.debug = opts.debug;
                rt_opts.verbose = opts.verbose;
                rt_opts.dryrun = opts.dryrun;
                rt_opts.target = opts.target;
                rt_opts.release = !opts.debug;
                rt_opts.lto = "off";
                Builder b { tc, rt_opts, msgs };
                rtobj = RuntimeObject(b);
            }
        #endif
        if (timings)
            timings->rt_ms = chrono::duration<double, milli>(chrono::steady_clock::now() - t_rt0).count();
        t_hash0 = chrono::steady_clock::now();
        if (rtobj.empty() && opts.verbose && !rt_err.empty())
            ProgressPrint(cat("libtcc runtime fallback: ", rt_err));
        if (!rtobj.empty()) {
            string cfgtag = cat("tcc-", opts.debug ? "debug" : "fast");
            string cachebase, common_hash;
            vector<ShardJob> jobs;
            vector<size_t> missing;
            prepare_shards(cfgtag, "o", cachebase, common_hash, jobs, missing);
            std::sort(missing.begin(), missing.end(), [&](size_t a, size_t b_idx) {
                return jobs[a].body.size() > jobs[b_idx].body.size();
            });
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
    // Hybrid Sharded `--cc cppgm`: host C compiler builds the cached `-O3` AVX2 runtime object
    // and links the final executable; `cppgm` compiles Goose shards in parallel into BLAKE3 CAS!
    Toolchain host_tc = tc;
    BuildOptions host_opts = opts;
    if (tc.name == "cppgm") {
        if (!ResolveCppgmHostToolchain(opts, host_tc, host_opts, msgs)) return 1;
    }
    Builder b { tc, opts, msgs };
    Builder host_b { host_tc, host_opts, msgs };
    auto t_rt0 = chrono::steady_clock::now();
    auto rtobj = RuntimeObject(tc.name == "cppgm" ? host_b : b);
    if (timings)
        timings->rt_ms = chrono::duration<double, milli>(chrono::steady_clock::now() - t_rt0).count();
    if (rtobj.empty()) return 1;
    t_hash0 = chrono::steady_clock::now();

    auto objext = tc.style == "msvc" ? "obj" : "o";
    string cfgtag = cat(tc.id, "-", b.ProfileTag(), "-s", opts.simdmin);
    string cachebase, common_hash;
    vector<ShardJob> jobs;
    vector<size_t> missing;
    prepare_shards(cfgtag, objext, cachebase, common_hash, jobs, missing);
    // LPT (`largest_first`) shard scheduling cuts straggler tail latency across CPU cores.
    std::sort(missing.begin(), missing.end(), [&](size_t a, size_t b_idx) {
        return jobs[a].body.size() > jobs[b_idx].body.size();
    });

    // Write gs_shard_common.h (guarded with `#ifndef GS_SHARD_COMMON_H` so PCH/GCH and
    // `#include "gs_shard_common.h"` interoperate cleanly across immutable CAS headers)
    // only when its content changes, plus optional Luce-style 6-section rebuild diagnostics.
    auto common_path = cat(builddir, "/gs_shard_common.h");
    auto common_hash_path = cat(builddir, "/gs_shard_common.hash");
    auto common_sec_path = cat(builddir, "/gs_shard_common.sections");
    auto common_guarded = cat("#ifndef GS_SHARD_COMMON_H\n#define GS_SHARD_COMMON_H\n",
                              sp.common_h, "\n#endif\n");
    bool explain_rebuild = opts.verbose || (getenv("GOOSE_EXPLAIN_REBUILD") && *getenv("GOOSE_EXPLAIN_REBUILD") == '1');
    bool common_changed = false;
    {
        string prev;
        if (!LoadFile(common_hash_path, prev) || prev != common_hash || !PathExists(common_path)) {
            common_changed = !prev.empty();
            if (!WriteFileAtomic(common_path, common_guarded))
                throw CompileError { cat("cannot write ", common_path) };
            WriteFileAtomic(common_hash_path, common_hash);
        }
    }
    if (explain_rebuild) {
        auto cur_secs = HashCommonSections(sp.common_h);
        string cur_txt;
        for (auto &[sn, sh] : cur_secs) Append(cur_txt, sn, "=", sh, "\n");
        string prev_txt;
        bool had_prev = LoadFile(common_sec_path, prev_txt);
        WriteFileAtomic(common_sec_path, cur_txt);
        if (!missing.empty()) {
            if (common_changed && had_prev) {
                string changed_names;
                for (auto &[sn, sh] : cur_secs) {
                    auto pat = cat(sn, "=", sh, "\n");
                    if (prev_txt.find(pat) == string::npos) {
                        if (!changed_names.empty()) changed_names += ", ";
                        changed_names += sn;
                    }
                }
                if (!changed_names.empty())
                    fprintf(msgs, "rebuild-cause: common_h changed [%s]\n", changed_names.c_str());
            } else if (!common_changed) {
                string stems;
                size_t cap = std::min<size_t>(missing.size(), 6);
                for (size_t i = 0; i < cap; i++) {
                    if (i > 0) stems += ", ";
                    stems += jobs[missing[i]].stem;
                }
                if (missing.size() > cap) Append(stems, " (+", missing.size() - cap, " more)");
                fprintf(msgs, "rebuild-cause: shard body changed: %s\n", stems.c_str());
            }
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

        // CAS-cached `gs_shard_common.h.pch` for Clang / GCC when >= 4 non-main shards need compiling.
        // Note: `j.is_main` defines `GS_MAIN_TU 1` before including `gs_shard_common.h`, so PCH is
        // passed ONLY to `!j.is_main` shards!
        size_t non_main_missing = 0;
        for (size_t idx : missing) if (!jobs[idx].is_main) non_main_missing++;
        vector<string> pch_extra;
        bool use_pch = non_main_missing >= 4 && !opts.dryrun && !opts.opt_remarks &&
                       tc.style == "cc" && (tc.name == "clang" || tc.name == "gcc") &&
                       cas::Z3CacheEnabled();
        if (use_pch) {
            // Materialize an immutable write-once CAS header so Clang/GCC PCH metadata
            // (which embeds the source header path + mtime) stays valid across edit+revert
            // cycles and cross-worktree builds.
            auto pch_hdr = cas::ObjectPath(cas::KeyHex("pchh1", common_guarded), "h");
            if (!PathExists(pch_hdr)) {
                filesystem::create_directories(filesystem::path(pch_hdr).parent_path(), ec);
                auto tmp_hdr = cat(pch_hdr, ".", nonce, ".tmp.h");
                if (WriteFileChecked(tmp_hdr, common_guarded)) {
                    if (!cas::PublishFile(tmp_hdr, pch_hdr))
                        filesystem::remove(filesystem::path(tmp_hdr), ec);
                } else {
                    filesystem::remove(filesystem::path(tmp_hdr), ec);
                }
            }
            if (tc.name == "clang" && PathExists(pch_hdr)) {
                auto pch_path = cas::ObjectPath(cas::KeyHex3("pch2", cfgtag, pch_hdr, common_guarded), "pch");
                if (!PathExists(pch_path)) {
                    filesystem::create_directories(filesystem::path(pch_path).parent_path(), ec);
                    auto tmp_pch = cat(pch_path, ".", nonce, ".tmp.pch");
                    vector<string> pa = b.CcPrefix();
                    for (auto &fl : b.CFlags(false)) pa.push_back(fl);
                    for (auto &fl : b.SimdFlags()) pa.push_back(fl);
                    pa.push_back("-x");
                    pa.push_back("c-header");
                    pa.push_back(pch_hdr);
                    pa.push_back("-o");
                    pa.push_back(tmp_pch);
                    if (b.Run(pa, "building shard PCH", cat(builddir, "/pch.log"), false)) {
                        if (!cas::PublishFile(tmp_pch, pch_path))
                            filesystem::remove(filesystem::path(tmp_pch), ec);
                    } else {
                        filesystem::remove(filesystem::path(tmp_pch), ec);
                    }
                }
                if (PathExists(pch_path)) {
                    pch_extra.push_back("-include-pch");
                    pch_extra.push_back(pch_path);
                }
            } else if (tc.name == "gcc" && PathExists(pch_hdr)) {
                auto gch_dir = cat(builddir, "/pch");
                auto gch_hdr = cat(gch_dir, "/gs_shard_common.h");
                auto gch_path = cat(gch_hdr, ".gch");
                auto gch_cas = cas::ObjectPath(cas::KeyHex2("gch2", cfgtag, common_guarded), "gch");
                if (!PathExists(gch_cas)) {
                    filesystem::create_directories(filesystem::path(gch_cas).parent_path(), ec);
                    auto tmp_gch = cat(gch_cas, ".", nonce, ".tmp.gch");
                    vector<string> pa = b.CcPrefix();
                    for (auto &fl : b.CFlags(false)) pa.push_back(fl);
                    for (auto &fl : b.SimdFlags()) pa.push_back(fl);
                    pa.push_back("-x");
                    pa.push_back("c-header");
                    pa.push_back(pch_hdr);
                    pa.push_back("-o");
                    pa.push_back(tmp_gch);
                    if (b.Run(pa, "building shard GCH", cat(builddir, "/pch.log"), false)) {
                        if (!cas::PublishFile(tmp_gch, gch_cas))
                            filesystem::remove(filesystem::path(tmp_gch), ec);
                    } else {
                        filesystem::remove(filesystem::path(tmp_gch), ec);
                    }
                }
                if (PathExists(gch_cas)) {
                    filesystem::create_directories(filesystem::path(gch_dir), ec);
                    filesystem::remove(filesystem::path(gch_path), ec);
                    filesystem::create_hard_link(filesystem::path(gch_cas), filesystem::path(gch_path), ec);
                    if (ec) {
                        ec.clear();
                        filesystem::copy_file(filesystem::path(gch_cas), filesystem::path(gch_path),
                                              filesystem::copy_options::overwrite_existing, ec);
                    }
                    if (!ec && PathExists(gch_path)) {
                        pch_extra.push_back("-include");
                        pch_extra.push_back(gch_hdr);
                    }
                }
            }
        }

        // Parallel compilation across CPU cores via the system C compiler (bounded by GOOSE_JOBS).
        ProgressStep step(cat("compiling ", missing.size(), " shards"));
        atomic<size_t> next { 0 };
        atomic<bool> failed { false };
        unsigned nthreads = EffectiveJobs(missing.size());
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
                        auto extra = b.SimdFlags();
                        if (!j.is_main && !pch_extra.empty())
                            extra.insert(extra.end(), pch_extra.begin(), pch_extra.end());
                        if (!b.CompileObject(cpath, tmp, cat("compiling ", j.stem), log, extra,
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
    objects.reserve(jobs.size() + 3);
    for (auto &j : jobs) objects.push_back(j.objpath);
    objects.push_back(rtobj);

    if (!opts.dryrun) {
        std::error_code ec;
        auto exedirpath = filesystem::path(exe).parent_path();
        if (!exedirpath.empty()) filesystem::create_directories(exedirpath, ec);
    }
    auto t_link0 = chrono::steady_clock::now();
    const Builder &link_b = (tc.name == "cppgm") ? host_b : b;
    if (!link_b.Link("", objects, nativersps, exe, builddir, cat(builddir, "/cc.log"))) return 1;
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
        res_info->tc = (tc.name == "cppgm") ? host_tc : tc;
        res_info->opts = (tc.name == "cppgm") ? host_opts : opts;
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

// Stage 53C (`53C-MATH-NOERRNO`): Fail-closed Mach-O `LC_CODE_SIGNATURE` `CS_ADHOC` SHA-256
// page-hash repair. Rehashes ONLY the 1–2 affected `1 << pageSize` pages covering
// `[patch_off, patch_off + patch_len)` across primary & alternate CodeDirectories.
// Rejects non-`CS_ADHOC`, non-empty CMS (`0x10000`), non-SHA256, or OOB headers.
inline bool RepairMachoCodeSig(string &bin, uint64_t cs0, uint64_t csz,
                               uint64_t patch_off, uint64_t patch_len, string &err) {
    auto in_b = [](uint64_t off, uint64_t sz, uint64_t lim) -> bool {
        return off <= lim && sz <= lim - off;
    };
    if (!in_b(cs0, csz, bin.size()) || csz < 12) {
        err = "Mach-O LC_CODE_SIGNATURE out of bounds";
        return false;
    }
    auto rd32be = [&](uint64_t o) -> uint32_t {
        return ((uint32_t)(uint8_t)bin[(size_t)o] << 24) |
               ((uint32_t)(uint8_t)bin[(size_t)o + 1] << 16) |
               ((uint32_t)(uint8_t)bin[(size_t)o + 2] << 8) |
               (uint32_t)(uint8_t)bin[(size_t)o + 3];
    };
    uint32_t sb_magic = rd32be(cs0);
    uint64_t sb_len = rd32be(cs0 + 4);
    uint64_t count = rd32be(cs0 + 8);
    if (sb_magic != 0xFADE0CC0u || sb_len < 12 || sb_len > csz ||
        count < 1 || count > 64 || !in_b(12, count * 8, sb_len)) {
        err = "malformed Mach-O CS_SuperBlob header";
        return false;
    }
    // Pass 1: fail-closed validation of every blob before mutating any digest bytes.
    uint64_t cd_count = 0;
    for (uint64_t i = 0; i < count; i++) {
        uint64_t idx_off = cs0 + 12 + i * 8;
        uint32_t slot_type = rd32be(idx_off);
        uint64_t rel_off = rd32be(idx_off + 4);
        if (rel_off < 12 + count * 8 || !in_b(rel_off, 8, sb_len)) {
            err = "Mach-O CodeSignature blob offset out of bounds";
            return false;
        }
        uint64_t b0 = cs0 + rel_off;
        uint32_t b_magic = rd32be(b0);
        uint64_t b_len = rd32be(b0 + 4);
        if (b_len < 8 || !in_b(rel_off, b_len, sb_len)) {
            err = "Mach-O CodeSignature blob length out of bounds";
            return false;
        }
        if (slot_type == 0x00010000u) { // CSSLOT_CMS_SIGNATURE
            if (b_len > 8) {
                err = "cannot repair Mach-O binary with non-empty CMS signature";
                return false;
            }
            continue;
        }
        if (b_magic == 0xFADE0C02u) { // CSMAGIC_CODEDIRECTORY
            if (b_len < 44) {
                err = "truncated Mach-O CodeDirectory";
                return false;
            }
            uint32_t cd_ver = rd32be(b0 + 8);
            uint32_t flags = rd32be(b0 + 12);
            if ((flags & 0x0002u) == 0) { // CS_ADHOC
                err = "cannot repair non-adhoc Mach-O CodeDirectory (missing CS_ADHOC)";
                return false;
            }
            uint64_t hash_off = rd32be(b0 + 16);
            if (cd_ver >= 0x00020100u && (b_len < 48 || hash_off < 48 || rd32be(b0 + 44) != 0)) {
                err = "unsupported Mach-O CodeDirectory scatterOffset";
                return false;
            }
            uint64_t n_code_slots = rd32be(b0 + 28);
            uint64_t code_limit = rd32be(b0 + 32);
            uint8_t hash_size = (uint8_t)bin[(size_t)b0 + 36];
            uint8_t hash_type = (uint8_t)bin[(size_t)b0 + 37];
            uint8_t page_shift = (uint8_t)bin[(size_t)b0 + 39];
            if (hash_type != 2 || hash_size != 32 || page_shift < 10 || page_shift > 20) {
                err = "unsupported Mach-O CodeDirectory hashType/hashSize/pageSize";
                return false;
            }
            if (code_limit == 0 || code_limit > cs0 || n_code_slots == 0) {
                err = "invalid Mach-O CodeDirectory codeLimit or nCodeSlots";
                return false;
            }
            uint64_t page_sz = 1ull << page_shift;
            uint64_t req_slots = (code_limit + page_sz - 1) / page_sz;
            if (req_slots > n_code_slots || hash_off < 44 || !in_b(hash_off, n_code_slots * 32, b_len)) {
                err = "Mach-O CodeDirectory hash table out of bounds";
                return false;
            }
            cd_count++;
        }
    }
    if (cd_count == 0) {
        err = "Mach-O LC_CODE_SIGNATURE contains no CodeDirectory";
        return false;
    }
    if (patch_len == 0) return true;
    if (!in_b(patch_off, patch_len, bin.size())) {
        err = "Mach-O patch range out of bounds";
        return false;
    }
    // Pass 2: rehash ONLY the pages intersecting `[patch_off, patch_off + patch_len)` clamped to `codeLimit`.
    for (uint64_t i = 0; i < count; i++) {
        uint64_t rel_off = rd32be(cs0 + 12 + i * 8 + 4);
        uint64_t b0 = cs0 + rel_off;
        if (rd32be(b0) != 0xFADE0C02u) continue;
        uint64_t hash_off = rd32be(b0 + 16);
        uint64_t code_limit = rd32be(b0 + 32);
        uint8_t page_shift = (uint8_t)bin[(size_t)b0 + 39];
        uint64_t page_sz = 1ull << page_shift;
        if (patch_off >= code_limit) continue;
        uint64_t p_end = std::min(patch_off + patch_len, code_limit);
        uint64_t first_pg = patch_off / page_sz;
        uint64_t last_pg = (p_end - 1) / page_sz;
        for (uint64_t pg = first_pg; pg <= last_pg; pg++) {
            uint64_t pg_off = pg * page_sz;
            uint64_t pg_end = std::min(pg_off + page_sz, code_limit);
            uint8_t dig[32];
            Sha256Bytes((const uint8_t *)bin.data() + pg_off, (size_t)(pg_end - pg_off), dig);
            memcpy(bin.data() + b0 + hash_off + pg * 32, dig, 32);
        }
    }
    return true;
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
    uint64_t codesig_off = 0, codesig_sz = 0;
    bool found_text = false, found_cert = false, is_macho = false;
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
        // Mach-O 64 LE (fail-closed on truncated load commands or malformed LC_CODE_SIGNATURE)
        is_macho = true;
        uint32_t ncmds = rd32(16);
        uint64_t pos = 32;
        for (uint32_t ci = 0; ci < ncmds; ci++) {
            if (!in_bounds(pos, 8)) return false;
            uint32_t cmd = rd32((size_t)pos), csz = rd32((size_t)pos + 4);
            if (csz < 8 || !in_bounds(pos, csz)) return false;
            if (cmd == 0x19u && csz >= 72) {
                uint32_t nsect = rd32((size_t)pos + 64);
                uint64_t spos = pos + 72;
                for (uint32_t si = 0; si < nsect; si++, spos += 80) {
                    if (spos + 80 > pos + csz) return false;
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
            } else if (cmd == 0x1Du) { // LC_CODE_SIGNATURE
                if (csz < 16 || codesig_sz != 0) return false;
                uint64_t doff = rd32((size_t)pos + 8);
                uint64_t dsz = rd32((size_t)pos + 12);
                if (doff == 0 || dsz < 12 || !in_bounds(doff, dsz)) return false;
                codesig_off = doff;
                codesig_sz = dsz;
            }
            pos += csz;
        }
    }
    if (!found_text || !found_cert || text_sz == 0 || cert_sz < 64) {
        fprintf(msgs, "error: .note.gfork.cert: missing .text (%d) or cert section (%d) in %s\n",
                (int)found_text, (int)found_cert, exe_path.c_str());
        return false;
    }
    // Fail-closed on overlapping `.text`, cert section, or Mach-O `LC_CODE_SIGNATURE` ranges.
    uint64_t text_end = text_off + text_sz;
    uint64_t cert_end = cert_off + cert_sz;
    if (!(cert_end <= text_off || text_end <= cert_off)) {
        fprintf(msgs, "error: .note.gfork.cert: .text and cert sections overlap in %s\n", exe_path.c_str());
        return false;
    }
    if (codesig_sz > 0) {
        uint64_t cs_end = codesig_off + codesig_sz;
        if (!(cert_end <= codesig_off || cs_end <= cert_off) ||
            !(text_end <= codesig_off || cs_end <= text_off)) {
            fprintf(msgs, "error: .note.gfork.cert: Mach-O LC_CODE_SIGNATURE overlaps .text/cert in %s\n", exe_path.c_str());
            return false;
        }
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
    memcpy(bin.data() + patch_off, text_hex.data(), 64);

    if (is_macho && codesig_sz > 0) {
        string cs_err;
        if (!RepairMachoCodeSig(bin, codesig_off, codesig_sz, patch_off, 64, cs_err)) {
            fprintf(msgs, "error: .note.gfork.cert: %s (%s)\n", cs_err.c_str(), exe_path.c_str());
            return false;
        }
    }

    // Publish via sibling `.tmp` + preserved executable mode + atomic `RenamePath` (fresh Darwin vnode!).
    std::error_code pec;
    auto orig_perms = filesystem::status(filesystem::path(exe_path), pec).permissions();
    auto tmp = cat(exe_path, ".", RandomHex16(), ".tmp");
    if (!WriteFileChecked(tmp, bin)) {
        fprintf(msgs, "error: .note.gfork.cert: failed to write staged binary %s\n", tmp.c_str());
        return false;
    }
    if (!pec) {
        std::error_code sec;
        filesystem::permissions(filesystem::path(tmp), orig_perms, sec);
    }
    auto rec = RenamePath(tmp, exe_path);
    if (rec) {
        std::error_code rmec;
        filesystem::remove(filesystem::path(tmp), rmec);
        fprintf(msgs, "error: .note.gfork.cert: failed to publish patched binary %s: %s\n",
                exe_path.c_str(), rec.message().c_str());
        return false;
    }
    return true;
}

// Synthetic Mach-O 64 LE self-test for `PatchBinaryTextBlake3` + `RepairMachoCodeSig`
// (runs on Win11 + Linux without macOS hardware: single-page, cross-4KiB-page, CMS reject,
// non-CS_ADHOC reject, and malformed hashType reject).
inline int RunMachoCodeSigSelfTest(FILE *msgs) {
    auto push32le = [](string &b, uint32_t v) {
        for (int k = 0; k < 4; k++) b.push_back((char)((v >> (k * 8)) & 0xFF));
    };
    auto push64le = [&](string &b, uint64_t v) {
        push32le(b, (uint32_t)(v & 0xFFFFFFFFu));
        push32le(b, (uint32_t)(v >> 32));
    };
    auto push32be = [](string &b, uint32_t v) {
        for (int k = 3; k >= 0; k--) b.push_back((char)((v >> (k * 8)) & 0xFF));
    };
    auto push16 = [](string &b, string_view s) {
        size_t n = std::min<size_t>(s.size(), 16);
        b.append(s.data(), n);
        b.append(16 - n, '\0');
    };
    auto make_macho = [&](uint64_t cert_off, uint32_t cd_flags, uint8_t hash_type, int cms_bytes,
                          uint64_t &cs_off_out, uint64_t &hash_off_out, uint64_t &npages_out,
                          uint32_t scatter_off = 0) -> string {
        string out;
        const string text_b("\xD6\x5F\x03\xC0\xD6\x5F\x03\xC0\x1F\x20\x03\xD5\x1F\x20\x03\xD5", 16);
        const string cert_json = "{\"schema\":\"gfork.cert.v1\",\"text_blake3\":\"0000000000000000000000000000000000000000000000000000000000000000\"}";
        uint64_t text_off = 512;
        uint64_t cert_sz = 16 + 512;
        uint64_t code_limit = cert_off + cert_sz;
        uint64_t page_sz = 4096;
        uint64_t n_pages = (code_limit + page_sz - 1) / page_sz;
        uint64_t cd_hash_off = 48;
        uint64_t cd_len = cd_hash_off + n_pages * 32;
        bool has_cms = cms_bytes >= 0;
        uint32_t blob_cnt = has_cms ? 2 : 1;
        uint64_t cd_rel = 12 + blob_cnt * 8;
        uint64_t cms_rel = cd_rel + cd_len;
        uint64_t cms_len = has_cms ? (uint64_t)(8 + cms_bytes) : 0;
        uint64_t sb_len = cd_rel + cd_len + cms_len;
        uint64_t cs_off = code_limit;

        uint32_t seg_sz = 72 + 80;
        push32le(out, 0xFEEDFACFu); push32le(out, 0x0100000Cu); push32le(out, 0); push32le(out, 2);
        push32le(out, 3); push32le(out, seg_sz * 2 + 16); push32le(out, 0); push32le(out, 0);
        // __TEXT/__text
        push32le(out, 0x19u); push32le(out, seg_sz); push16(out, "__TEXT");
        push64le(out, 0x100000000ull); push64le(out, 0x4000); push64le(out, 0); push64le(out, text_off + text_b.size());
        push32le(out, 5); push32le(out, 5); push32le(out, 1); push32le(out, 0);
        push16(out, "__text"); push16(out, "__TEXT"); push64le(out, 0x100000000ull + text_off);
        push64le(out, text_b.size()); push32le(out, (uint32_t)text_off);
        for (int k = 0; k < 7; k++) push32le(out, 0);
        // __GFORK/__cert
        push32le(out, 0x19u); push32le(out, seg_sz); push16(out, "__GFORK");
        push64le(out, 0x100004000ull); push64le(out, 0x4000); push64le(out, cert_off); push64le(out, cert_sz);
        push32le(out, 1); push32le(out, 1); push32le(out, 1); push32le(out, 0);
        push16(out, "__cert"); push16(out, "__GFORK"); push64le(out, 0x100004000ull);
        push64le(out, cert_sz); push32le(out, (uint32_t)cert_off);
        for (int k = 0; k < 7; k++) push32le(out, 0);
        // LC_CODE_SIGNATURE
        push32le(out, 0x1Du); push32le(out, 16); push32le(out, (uint32_t)cs_off); push32le(out, (uint32_t)sb_len);

        out.resize((size_t)text_off, '\0');
        out.append(text_b);
        out.resize((size_t)cert_off, '\0');
        out.append("GFORKCERTv1\0", 12);
        push32le(out, (uint32_t)cert_json.size());
        out.append(cert_json);
        out.resize((size_t)code_limit, '\0');

        push32be(out, 0xFADE0CC0u); push32be(out, (uint32_t)sb_len); push32be(out, blob_cnt);
        push32be(out, 0u); push32be(out, (uint32_t)cd_rel);
        if (has_cms) { push32be(out, 0x00010000u); push32be(out, (uint32_t)cms_rel); }
        uint64_t cd_abs = out.size();
        push32be(out, 0xFADE0C02u); push32be(out, (uint32_t)cd_len); push32be(out, 0x00020400u);
        push32be(out, cd_flags); push32be(out, (uint32_t)cd_hash_off); push32be(out, 0);
        push32be(out, 0); push32be(out, (uint32_t)n_pages); push32be(out, (uint32_t)code_limit);
        out.push_back((char)32); out.push_back((char)hash_type); out.push_back((char)0); out.push_back((char)12);
        push32be(out, 0);
        push32be(out, scatter_off);
        for (uint64_t pg = 0; pg < n_pages; pg++) {
            uint64_t po = pg * page_sz, pe = std::min(po + page_sz, code_limit);
            uint8_t d[32];
            Sha256Bytes((const uint8_t *)out.data() + po, (size_t)(pe - po), d);
            out.append((const char *)d, 32);
        }
        if (has_cms) {
            push32be(out, 0xFADE0B01u); push32be(out, (uint32_t)cms_len);
            out.append((size_t)cms_bytes, (char)0xAA);
        }
        cs_off_out = cs_off; hash_off_out = cd_abs + cd_hash_off; npages_out = n_pages;
        return out;
    };
    auto check_hashes = [](const string &bin, uint64_t code_limit, uint64_t hash_off, uint64_t n_pages) -> bool {
        for (uint64_t pg = 0; pg < n_pages; pg++) {
            uint64_t po = pg * 4096, pe = std::min(po + 4096, code_limit);
            uint8_t d[32];
            Sha256Bytes((const uint8_t *)bin.data() + po, (size_t)(pe - po), d);
            if (hash_off + (pg + 1) * 32 > bin.size()) return false;
            if (memcmp(bin.data() + hash_off + pg * 32, d, 32) != 0) return false;
        }
        return true;
    };
    auto tdir = cat(filesystem::temp_directory_path().generic_string(),
                    "/gfork_macho_test_", RandomHex16());
    std::error_code ec;
    filesystem::create_directories(filesystem::path(tdir), ec);
    struct Clean { string d; ~Clean() { std::error_code e; filesystem::remove_all(filesystem::path(d), e); } } clean { tdir };
    FILE *devnull = fopen(
#ifdef _WIN32
        "NUL"
#else
        "/dev/null"
#endif
        , "wb");
    FILE *quiet = devnull ? devnull : msgs;
    int fails = 0;
    uint64_t cs0 = 0, ho = 0, np = 0;
    // 1. Single-page CS_ADHOC patch + hash check
    {
        auto b = make_macho(1024, 0x0002u, 2, -1, cs0, ho, np);
        auto p = cat(tdir, "/single.bin");
        WriteFileChecked(p, b);
        string after;
        if (!PatchBinaryTextBlake3(p, msgs) || !LoadFile(p, after) ||
            !check_hashes(after, cs0, ho, np) || after.find("0000000000000000") != string::npos) {
            fprintf(msgs, "FAIL: macho_codesig single-page\n"); fails++;
        }
    }
    // 2. Cross-4KiB-page boundary patch (`patch_off` straddles 4096!)
    {
        // `cert_off + 16 + 42` = 4070 -> 64-byte digest spans [4070..4134) across page 0 & page 1!
        auto b = make_macho(4012, 0x0002u, 2, -1, cs0, ho, np);
        auto p = cat(tdir, "/xpage.bin");
        WriteFileChecked(p, b);
        string after;
        if (!PatchBinaryTextBlake3(p, msgs) || !LoadFile(p, after) || np < 2 ||
            !check_hashes(after, cs0, ho, np)) {
            fprintf(msgs, "FAIL: macho_codesig cross-4kib-page\n"); fails++;
        }
    }
    // 3. Reject non-empty CMS signature (`CSSLOT_CMS_SIGNATURE`)
    {
        auto b = make_macho(1024, 0x0002u, 2, 16, cs0, ho, np);
        auto p = cat(tdir, "/cms.bin");
        WriteFileChecked(p, b);
        if (PatchBinaryTextBlake3(p, quiet)) { fprintf(msgs, "FAIL: macho_codesig cms reject\n"); fails++; }
    }
    // 4. Reject non-CS_ADHOC (`flags = 0`)
    {
        auto b = make_macho(1024, 0x0000u, 2, -1, cs0, ho, np);
        auto p = cat(tdir, "/nonadhoc.bin");
        WriteFileChecked(p, b);
        if (PatchBinaryTextBlake3(p, quiet)) { fprintf(msgs, "FAIL: macho_codesig non-adhoc reject\n"); fails++; }
    }
    // 5. Reject unsupported hashType (`hashType = 1` SHA-1)
    {
        auto b = make_macho(1024, 0x0002u, 1, -1, cs0, ho, np);
        auto p = cat(tdir, "/sha1.bin");
        WriteFileChecked(p, b);
        if (PatchBinaryTextBlake3(p, quiet)) { fprintf(msgs, "FAIL: macho_codesig sha1 reject\n"); fails++; }
    }
    // 6. Reject non-zero scatterOffset
    {
        auto b = make_macho(1024, 0x0002u, 2, -1, cs0, ho, np, 44u);
        auto p = cat(tdir, "/scatter.bin");
        WriteFileChecked(p, b);
        if (PatchBinaryTextBlake3(p, quiet)) { fprintf(msgs, "FAIL: macho_codesig scatter reject\n"); fails++; }
    }
    // 7. 53C-ABI-REPRO-DETERMINISM (Jolt #3): 2-dir bit-for-bit LC_CODE_SIGNATURE determinism (0 leaked paths/timings)
    {
        auto da = cat(tdir, "/dir_alpha_111");
        auto db = cat(tdir, "/dir_beta_999999");
        filesystem::create_directories(filesystem::path(da), ec);
        filesystem::create_directories(filesystem::path(db), ec);
        auto ba = make_macho(4012, 0x0002u, 2, -1, cs0, ho, np);
        uint64_t cs1 = 0, ho1 = 0, np1 = 0;
        auto bb = make_macho(4012, 0x0002u, 2, -1, cs1, ho1, np1);
        auto pa = cat(da, "/app.bin");
        auto pb = cat(db, "/app.bin");
        WriteFileChecked(pa, ba);
        WriteFileChecked(pb, bb);
        string aa, ab;
        if (!PatchBinaryTextBlake3(pa, msgs) || !PatchBinaryTextBlake3(pb, msgs) ||
            !LoadFile(pa, aa) || !LoadFile(pb, ab) || aa != ab ||
            !check_hashes(aa, cs0, ho, np) ||
            aa.find("dir_alpha_111") != string::npos || ab.find("dir_beta_999999") != string::npos) {
            fprintf(msgs, "FAIL: macho_codesig 2-dir determinism\n"); fails++;
        }
    }
    if (devnull) fclose(devnull);
    if (fails == 0) fprintf(msgs, "macho_codesig self-test: PASS (7/7: single-page, cross-4KiB, cms-rej, non-adhoc-rej, sha1-rej, scatter-rej, 2dir-repro)\n");
    return fails == 0 ? 0 : 1;
}

inline int BuildExecutable(const string &rootfile, const string &cfile,
                           const vector<string> &cfiles, const string &builddir,
                           const Toolchain &tc, const BuildOptions &opts, FILE *msgs,
                           const vector<string> &nativersps, const string &output,
                           const PrehashedC *prehash = nullptr) {
    if (tc.name == "cppgm") {
        fprintf(msgs, "error: --cc cppgm requires sharded build mode\n");
        return 1;
    }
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
            auto workers = (size_t)EffectiveJobs(cfiles.size());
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
        vector<string> cert_extra;
        if (!b.EffectiveLto().empty()) {
            if (b.IsClangCl()) cert_extra.push_back("/clang:-fno-lto");
            else if (tc.style == "msvc") cert_extra.push_back("/GL-");
            else cert_extra.push_back("-fno-lto");
        }
        if (!b.CompileObject(cert_c, cert_o, "compiling .note.gfork.cert", cat(builddir, "/cert_note.log"),
                             cert_extra, "", false)) return 1;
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

// --- optional build-time SPIR-V optimization (spirv-opt) ---------------------

inline bool ValidSpirv(const string &spv) {
    if (spv.size() < 20 || (spv.size() & 3)) return false;
    uint32_t magic = 0;
    memcpy(&magic, spv.data(), 4);
    return magic == 0x07230203u;
}

// 128-bit content hash (32 lowercase hex chars) for disk-cached optimized SPIR-V.
inline string SpirvCacheKey(const ToolInfo &tool, string_view spv) {
    uint64_t h1 = 14695981039346656037ull, h2 = 0x9e3779b97f4a7c15ull;
    auto feed = [&](string_view s) {
        for (unsigned char c : s) {
            h1 = (h1 ^ c) * 1099511628211ull;
            h2 = (h2 ^ (uint64_t)(c + 17)) * 0xbf58476d1ce4e5b9ull;
            h2 ^= h2 >> 31;
        }
        h1 ^= 0xff;
        h2 ^= 0x55;
    };
    feed("spirv-opt-v1");
    feed(tool.path);
    feed(tool.version);
    feed("-O --preserve-bindings --preserve-spec-constants");
    feed(spv);
    char buf[33];
    snprintf(buf, sizeof buf, "%016llx%016llx", (unsigned long long)h1, (unsigned long long)h2);
    return buf;
}

struct ShaderOptStats {
    size_t before = 0, after = 0;
    bool optimized = false, cached = false;
    string warn;
};

// Replaces the SPIR-V section of a compiled gfx shader blob (`src/gfx_blob.h`)
// with `spirv-opt -O --preserve-bindings --preserve-spec-constants` output,
// caching results under GOOSE_HOME/build/shaders/. On failure, leaves `blob`
// untouched and records the reason in `st.warn`.
inline bool OptimizeShaderBlob(string &blob, const ToolInfo &tool, ShaderOptStats &st) {
    if (tool.path.empty() || blob.size() < sizeof(gs_gfx_blob_header)) return false;
    gs_gfx_blob_header h;
    memcpy(&h, blob.data(), sizeof h);
    if (memcmp(h.magic, GS_GFX_BLOB_MAGIC, 4) != 0 || h.version != GS_GFX_BLOB_VERSION) return false;
    if (h.spirv_offset < sizeof(gs_gfx_blob_header) ||
        (uint64_t)h.spirv_offset + h.spirv_size > blob.size() ||
        (uint64_t)h.msl_offset + h.msl_size >= blob.size() ||
        (uint64_t)h.hlsl_offset + h.hlsl_size >= blob.size()) return false;
    auto spv = string_view(blob).substr(h.spirv_offset, h.spirv_size);
    if (spv.size() < 20 || (spv.size() & 3)) return false;
    st.before = spv.size();
    st.after = spv.size();

    auto cachedir = cat(GooseHome(), "/build/shaders");
    auto key = SpirvCacheKey(tool, spv);
    auto cachepath = cat(cachedir, "/", key, ".spv");
    string opt;
    if (LoadFile(cachepath, opt) && ValidSpirv(opt)) {
        st.cached = true;
    } else {
        opt.clear();
        static atomic<uint64_t> seq { 0 };
        auto nonce = cat((uint64_t)chrono::steady_clock::now().time_since_epoch().count(), ".",
                         seq.fetch_add(1));
        auto inpath = cat(cachedir, "/", key, ".", nonce, ".in.spv");
        auto outpath = cat(cachedir, "/", key, ".", nonce, ".out.spv");
        if (!WriteFileMakingDirs(inpath, string(spv))) {
            st.warn = cat("cannot write ", inpath);
            return false;
        }
        auto r = RunProcess({ tool.path, "-O", "--preserve-bindings", "--preserve-spec-constants",
                              inpath, "-o", outpath }, "", false, false);
        std::error_code ec;
        filesystem::remove(filesystem::path(inpath), ec);
        if (!r.started || r.code != 0 || !LoadFile(outpath, opt) || !ValidSpirv(opt)) {
            filesystem::remove(filesystem::path(outpath), ec);
            st.warn = !r.started ? r.output
                    : r.code != 0 ? cat("exit ", r.code, r.output.empty() ? string() : cat(": ", FirstLine(r.output)))
                                  : string("produced invalid SPIR-V");
            return false;
        }
        // Publish to the shared cache atomically; another worker may have beaten us.
        if (RenamePath(outpath, cachepath)) filesystem::remove(filesystem::path(outpath), ec);
    }

    size_t new_msl_off = h.spirv_offset + opt.size();
    size_t new_hlsl_off = new_msl_off + h.msl_size + 1;
    size_t new_total = new_hlsl_off + h.hlsl_size + 1;
    if (new_total > UINT32_MAX) {
        st.warn = "optimized shader exceeds 4 GiB";
        return false;
    }
    string out(new_total, '\0');
    memcpy(out.data(), blob.data(), h.spirv_offset);
    memcpy(out.data() + h.spirv_offset, opt.data(), opt.size());
    memcpy(out.data() + new_msl_off, blob.data() + h.msl_offset, h.msl_size);
    memcpy(out.data() + new_hlsl_off, blob.data() + h.hlsl_offset, h.hlsl_size);
    h.spirv_size = (uint32_t)opt.size();
    h.msl_offset = (uint32_t)new_msl_off;
    h.hlsl_offset = (uint32_t)new_hlsl_off;
    memcpy(out.data(), &h, sizeof h);
    blob = std::move(out);
    st.after = opt.size();
    st.optimized = true;
    return true;
}

// `54A-UPSTREAM-SYNC-56C7BAA2` (#2): Unwraps the trailing `GSHD` payload inside a `GBDL`
// `gpu_bundle` blob (v1, `flags & 4`, `gshd_off` at +28, `gshd_len` at +32) so release
// `OptimizeShaders` runs parallel disk-cached `spirv-opt -O` across Gfork Vulkan compute kernels.
inline bool IsOptimizableGbdl(string_view v) {
    return v.size() >= 44 && memcmp(v.data(), "GBDL", 4) == 0 &&
           (unsigned char)v[4] == 1 && (unsigned char)v[5] == 0 && ((unsigned char)v[6] & 4) != 0;
}

inline bool OptimizeGpuBundleBlob(string &blob, const ToolInfo &tool, ShaderOptStats &st) {
    if (!IsOptimizableGbdl(blob)) return false;
    auto rd_u32 = [&](size_t off) -> uint32_t {
        const auto *p = (const unsigned char *)blob.data() + off;
        return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    };
    uint32_t gshd_off = rd_u32(28);
    uint32_t gshd_len = rd_u32(32);
    if (gshd_off < 44 || gshd_len < sizeof(gs_gfx_blob_header) ||
        (uint64_t)gshd_off + gshd_len != blob.size() ||
        memcmp(blob.data() + gshd_off, GS_GFX_BLOB_MAGIC, 4) != 0)
        return false;
    string gshd(blob.data() + gshd_off, gshd_len);
    if (!OptimizeShaderBlob(gshd, tool, st)) return false;
    if (gshd.size() > UINT32_MAX || (uint64_t)gshd_off + gshd.size() > UINT32_MAX) {
        st.optimized = false;
        st.warn = "optimized GBDL exceeds 4 GiB";
        return false;
    }
    blob.resize(gshd_off);
    blob.append(gshd);
    uint32_t new_len = (uint32_t)gshd.size();
    for (int k = 0; k < 4; k++) blob[32 + k] = (char)((new_len >> (k * 8)) & 0xff);
    return true;
}

// Optimizes every embedded shader blob in `ast.shaders` in parallel when
// `spirv-opt` is installed. Preserves `std::map` value addresses (`Call::shaderblob`).
inline void OptimizeShaders(Ast &ast, bool verbose, FILE *msgs) {
    vector<pair<const string *, string *>> items;
    for (auto &[k, v] : ast.shaders) {
        if (k.starts_with("file\n")) continue;
        bool is_gshd = v.size() >= sizeof(gs_gfx_blob_header) &&
                       memcmp(v.data(), GS_GFX_BLOB_MAGIC, 4) == 0;
        if (is_gshd || IsOptimizableGbdl(v))
            items.emplace_back(&k, &v);
    }
    if (items.empty()) return;
    auto tool = FindSpirvOpt();
    if (tool.path.empty()) {
        if (verbose) fprintf(msgs, "spirv-opt: not found (keeping unoptimized SPIR-V)\n");
        return;
    }
    vector<ShaderOptStats> stats(items.size());
    {
        ProgressStep step(cat("optimizing ", items.size(), " shader(s) with spirv-opt"));
        atomic<size_t> next { 0 };
        auto workers = min(items.size(), (size_t)max(1u, thread::hardware_concurrency()));
        vector<thread> jobs;
        jobs.reserve(workers);
        for (size_t i = 0; i < workers; i++) jobs.emplace_back([&] {
            for (;;) {
                auto j = next.fetch_add(1);
                if (j >= items.size()) break;
                auto &blob = *items[j].second;
                if (IsOptimizableGbdl(blob))
                    OptimizeGpuBundleBlob(blob, tool, stats[j]);
                else
                    OptimizeShaderBlob(blob, tool, stats[j]);
            }
        });
        for (auto &job : jobs) job.join();
    }
    size_t nopt = 0, ncached = 0, before = 0, after = 0;
    for (size_t i = 0; i < items.size(); i++) {
        if (stats[i].optimized) {
            nopt++;
            if (stats[i].cached) ncached++;
            before += stats[i].before;
            after += stats[i].after;
        } else if (!stats[i].warn.empty()) {
            auto label = *items[i].first;
            auto nl = label.find('\n');
            if (nl != string::npos) label.resize(nl);
            fprintf(stderr, "warning: spirv-opt failed on %s (%s); keeping unoptimized SPIR-V\n",
                    label.c_str(), stats[i].warn.c_str());
        }
    }
    if (verbose && nopt > 0)
        fprintf(msgs, "spirv-opt (%s): optimized %zu/%zu shader(s), SPIR-V %zu -> %zu bytes (%zu cached)\n",
                tool.path.c_str(), nopt, items.size(), before, after, ncached);
}

}  // namespace goose
