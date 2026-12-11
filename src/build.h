// Goose compiler — `goose build` (docs/design/packages.md §6): the C the
// compiler wrote, the runtime object and the native modules' response files,
// compiled and linked into an executable by the toolchain of toolchain.h.
// Intermediates live under GOOSE_HOME; the executable lands beside the root
// source unless -o says otherwise.
#pragma once

namespace goose {

// In main.cpp: the runtime's text hash, the runtime object's C, and a path's directory.
string RuntimeVersion();
string RuntimeObjectSource();
string DirOf(const string &path);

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
};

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

    // The compile flags of both styles: optimization, or debug information
    // and none of it, then the toolchain's own cflags. Defines go into the C
    // itself (main.cpp), never here.
    vector<string> CFlags() const {
        vector<string> f;
        if (tc.style == "msvc") {
            f = { "/nologo" };
            if (opts.debug) f.push_back("/Od"), f.push_back("/Zi");
            else if (opts.fast) f.push_back("/Od");
            else f.push_back("/O2");
        } else if (opts.debug) {
            f = { "-O0", "-g" };
        } else if (opts.fast) {
            f = { "-O0" };
        } else {
            f = { "-O2" };
            if (TargetArch() == "x86_64" && tc.name != "zig") {
                bool hasarch = false;
                for (auto &c : tc.cflags)
                    if (c.rfind("-march=", 0) == 0 || c.rfind("-mcpu=", 0) == 0) hasarch = true;
                if (!hasarch) f.push_back("-march=x86-64-v2");
            }
        }
        if (opts.shared && tc.style != "msvc" && TargetOs() != "windows") f.push_back("-fPIC");
        for (auto &c : tc.cflags) f.push_back(c);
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
             bool use_progress = true) const {
        if (opts.dryrun || opts.verbose) {
            if (use_progress) fprintf(msgs, "%s\n", CommandLineText(argv).c_str());
            else ProgressPrint(CommandLineText(argv));
        }
        if (opts.dryrun) return true;
        if (use_progress) fflush(msgs);
        ProcessResult r;
        if (use_progress) {
            ProgressStep step(what);
            r = RunProcess(argv, "", opts.verbose);
        } else {
            r = RunProcess(argv, "", opts.verbose);
        }
        if (!logfile.empty()) WriteFileMakingDirs(logfile, r.output);
        if (r.started && r.code == 0) return true;
        auto msg = cat(what, " failed", r.started ? cat(" (exit ", r.code, ")") : string(), ":\n    ",
                       CommandLineText(argv), "\n");
        if (!opts.verbose) msg += r.output;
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
        vector<string> argv = CcPrefix();
        for (auto &f : CFlags()) argv.push_back(f);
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
        return Run(argv, what, logfile, use_progress);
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

    // Compiles `src` and links it with `objects` and the response files
    // `rsps` into `exe`, with `builddir` taking the intermediates: an
    // executable, or with --shared a shared library, whose C holds the
    // runtime (a shared build is standalone) and whose package objects are
    // position independent already (native.h).
    bool Link(const string &src, const vector<string> &objects, const vector<string> &rsps,
              const string &exe, const string &builddir, const string &logfile) const {
        vector<string> argv = CcPrefix();
        for (auto &f : CFlags()) argv.push_back(f);
        auto append_objects = [&] {
            if (objects.size() > 32 && !opts.dryrun) {
                auto rsp = cat(builddir, "/objs.rsp");
                string list;
                for (auto &o : objects) {
                    list.push_back('"');
                    for (char ch : o) {
                        if (tc.style != "msvc" && (ch == '\\' || ch == '"')) list.push_back('\\');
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
            else argv.push_back("/F67108864");
            argv.push_back(cat("/Fe:", exe));
            argv.push_back(cat("/Fo:", builddir, "/"));
            if (opts.debug) argv.push_back(cat("/Fd:", builddir, "/", PathStem(exe), ".pdb"));
            if (!src.empty()) argv.push_back(src);
            append_objects();
            for (auto &r : rsps) argv.push_back(cat("@", r));
        } else {
            if (!tc.ldflag.empty()) argv.push_back(tc.ldflag);
            if (TargetOs() == "linux" && opts.fast) argv.push_back("-Wl,--no-eh-frame-hdr");
            if (opts.shared) {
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
                    } else {
                        auto probe = CcPrefix();
                        probe.push_back("-dumpmachine");
                        auto r = opts.dryrun ? ProcessResult {} : RunProcess(probe);
                        argv.push_back(r.output.find("msvc") != string::npos
                                           ? "-Wl,/STACK:67108864"
                                           : "-Wl,--stack,67108864");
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
        return Run(argv, cat("building ", exe), logfile);
    }
};

// The runtime object for this toolchain and configuration, compiled from
// `goose --emit-runtime`'s C on first use: GOOSE_HOME/build/runtime/<runtime
// hash>/<toolchain id>-<config>/goose_runtime.o. "" when it could not be
// built, after the builder said why.
inline string RuntimeObject(const Builder &b) {
    auto dir = cat(GooseHome(), "/build/runtime/", RuntimeVersion(), "/", b.tc.id, "-",
                   b.opts.debug ? "debug" : "release", b.opts.shared ? "-pic" : "");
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
            else exe = cat(DirOf(rootfile), "lib", stem, ".so");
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

// Declared in jit.h; compiles a C source string directly into a relocatable
// object file or Linux ELF executable via vendored libtcc (used by `goose build --fast`).
bool CompileJitObject(const string &source, const string &libpath, const string &objpath,
                      bool debuginfo, const string &incdir, string &err);
bool CompileJitExecutable(const string &source, const vector<string> &extra_objs,
                          const string &libpath, const string &exepath,
                          bool debuginfo, const string &incdir, string &err);

struct BuildTimings {
    double compile_ms = 0;
    double link_ms = 0;
};

// Odin-style sharded multi-TU build: content-addressed object cache under
// GOOSE_HOME/build/obj/ + parallel compilation of changed shards (or in-process
// TinyCC TCC_OUTPUT_OBJ under --fast), followed by a single fast link.
inline int BuildShardedExecutable(const string &rootfile, const ShardedProgram &sp,
                                  const string &builddir, const Toolchain &tc,
                                  const BuildOptions &opts, FILE *msgs,
                                  const vector<string> &nativersps, const string &output,
                                  const string &tcc_libpath, BuildTimings *timings = nullptr) {
    Builder b { tc, opts, msgs };
    auto rtobj = RuntimeObject(b);
    if (rtobj.empty()) return 1;

    auto objext = tc.style == "msvc" ? "obj" : "o";
    // TinyCC's TCC_OUTPUT_OBJ emits ELF objects, so use in-process libtcc object emission on
    // native ELF (Linux) hosts; on Windows/macOS/cross targets `--fast` uses -O0 + parallel shards.
    #if defined(__linux__)
        bool use_tcc_obj = opts.fast && !opts.shared && !opts.target.is_cross && opts.target.os == "linux";
    #else
        bool use_tcc_obj = false;
    #endif
    string cfgtag = use_tcc_obj
        ? cat("tcc-", opts.debug ? "debug" : "fast")
        : cat(tc.id, "-", opts.debug ? "debug" : (opts.fast ? "fast" : "release"),
              opts.shared ? "-pic" : "");
    auto cachebase = cat(GooseHome(), "/build/obj/", cfgtag);
    auto common_hash = Hex16(sp.common_h, cfgtag);

    // Write gs_shard_common.h only when its content changes (avoids gratuitous mtime churn
    // and never collides with a user header named common.h).
    auto common_path = cat(builddir, "/gs_shard_common.h");
    auto common_hash_path = cat(builddir, "/gs_shard_common.hash");
    if (!use_tcc_obj) {
        string prev;
        if (!LoadFile(common_hash_path, prev) || prev != common_hash) {
            if (!WriteFileAtomic(common_path, sp.common_h))
                throw CompileError { cat("cannot write ", common_path) };
            WriteFileAtomic(common_hash_path, common_hash);
        }
    }

    struct ShardJob {
        string stem;
        string_view body;
        bool is_main;
        string objpath;
    };
    vector<ShardJob> jobs;
    jobs.resize(sp.shards.size() + 1);
    jobs[0] = { "main_shard", sp.main_c, true, "" };
    for (size_t i = 0; i < sp.shards.size(); i++)
        jobs[i + 1] = { sp.shards[i].first, sp.shards[i].second, false, "" };

    vector<char> hit(jobs.size(), 0);
    auto hash_one = [&](size_t i) {
        auto key = Hex16(common_hash, jobs[i].body, jobs[i].is_main ? "M" : "S");
        jobs[i].objpath = cat(cachebase, "/", key.substr(0, 2), "/", key, ".", objext);
        hit[i] = PathExists(jobs[i].objpath) ? 1 : 0;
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

    vector<size_t> missing;
    for (size_t i = 0; i < jobs.size(); i++)
        if (!hit[i]) missing.push_back(i);

    if (opts.verbose)
        fprintf(msgs, "shards: %zu total, %zu cached, %zu to compile (%s)\n",
                jobs.size(), jobs.size() - missing.size(), missing.size(),
                use_tcc_obj ? "libtcc" : tc.name.c_str());

    // Unique per-invocation nonce so concurrent `goose build` processes never
    // clobber each other's temporary .tmp.o files under GOOSE_HOME/build/obj/.
    auto nonce = ((unsigned long long)std::random_device{}() << 32) | std::random_device{}();
    auto publish_obj = [](const string &tmp, const string &dst) -> bool {
        auto rec = RenamePath(tmp, dst);
        if (!rec) return true;
        std::error_code remec;
        filesystem::remove(filesystem::path(tmp), remec);
        return PathExists(dst);   // Another concurrent builder already published identical content.
    };

    string fast_bundle_obj;
    auto exe = ResolveExePath(rootfile, opts, output);
    auto t_comp0 = chrono::steady_clock::now();
    if (!missing.empty()) {
        std::error_code ec;
        filesystem::create_directories(filesystem::path(cachebase), ec);
        bool try_tcc_bundle = use_tcc_obj && !opts.shared && !opts.dryrun &&
            (missing.size() > 8
#ifdef __linux__
             || (missing.size() == jobs.size() && nativersps.empty() && !getenv("GOOSE_NO_TCC_EXE"))
#endif
            );
        if (try_tcc_bundle) {
            // V-compiler cold --fast steal: bundle all missing shards into ONE single
            // libtcc compile (parses sp.common_h once instead of N times).
            // When no external native package archives are needed on Linux, try in-process
            // TCC_OUTPUT_EXE directly (skips disk .o write and external linker fork!).
            bool has_main = false;
            size_t total_bytes = sp.common_h.size() + 64;
            for (auto idx : missing) {
                if (jobs[idx].is_main) has_main = true;
                total_bytes += jobs[idx].body.size() + 2;
            }
            string csrc;
            csrc.reserve(total_bytes);
            if (has_main) csrc += "#define GS_MAIN_TU 1\n";
            csrc += sp.common_h;
            csrc += "\n";
            const string inc = "#include \"gs_shard_common.h\"\n";
            const string maindef = "#define GS_MAIN_TU 1\n";
            for (auto idx : missing) {
                auto body = jobs[idx].body;
                if (jobs[idx].is_main) {
                    if (body.rfind(maindef, 0) == 0) body.remove_prefix(maindef.size());
                    auto p = body.find(inc);
                    if (p != string_view::npos) {
                        csrc.append(body.data(), p);
                        csrc.append(body.data() + p + inc.size(), body.size() - p - inc.size());
                    } else {
                        csrc.append(body.data(), body.size());
                    }
                } else {
                    csrc.append(body.data(), body.size());
                }
                csrc += "\n";
            }
            filesystem::create_directories(filesystem::path(builddir), ec);
            if (nativersps.empty() && !getenv("GOOSE_NO_TCC_EXE")) {
                auto exedirpath = filesystem::path(exe).parent_path();
                if (!exedirpath.empty()) filesystem::create_directories(exedirpath, ec);
                vector<string> extra_objs;
                for (size_t i = 0; i < jobs.size(); i++)
                    if (hit[i]) extra_objs.push_back(jobs[i].objpath);
                extra_objs.push_back(rtobj);
                string exe_err;
                bool linked_exe = false;
                {
                    ProgressStep step(cat("compiling ", missing.size(), " shards as 1 TU (libtcc)"));
                    linked_exe = CompileJitExecutable(csrc, extra_objs, tcc_libpath, exe, opts.debug, builddir, exe_err);
                }
                if (linked_exe) {
                    if (timings) timings->compile_ms = chrono::duration<double, milli>(chrono::steady_clock::now() - t_comp0).count();
                    fprintf(msgs, "built %s\n", exe.c_str());
                    return 0;
                }
                if (opts.verbose)
                    ProgressPrint(cat("libtcc direct link fallback (", exe_err, "); using ", tc.name));
            }
            ProgressStep step(cat("compiling ", missing.size(), " shards as 1 TU (libtcc)"));
            fast_bundle_obj = cat(builddir, "/fast_bundle.", objext);
            auto tmp = cat(fast_bundle_obj, ".", nonce, ".tmp.", objext);
            string err;
            if (!CompileJitObject(csrc, tcc_libpath, tmp, opts.debug, builddir, err)) {
                filesystem::remove(filesystem::path(tmp), ec);
                ProgressPrint(cat("compiling fast bundle failed:\n", err));
                return 1;
            }
            if (!publish_obj(tmp, fast_bundle_obj)) {
                ProgressPrint(cat("publishing ", fast_bundle_obj, " failed"));
                return 1;
            }
        } else if (use_tcc_obj) {
            // Warm incremental --fast: compile only the <= 8 changed shards in-process via libtcc.
            ProgressStep step(cat("compiling ", missing.size(), " shards (libtcc)"));
            for (size_t m = 0; m < missing.size(); m++) {
                auto &j = jobs[missing[m]];
                filesystem::create_directories(filesystem::path(j.objpath).parent_path(), ec);
                string csrc;
                if (j.is_main) {
                    auto inc = string("#include \"gs_shard_common.h\"\n");
                    auto p = j.body.find(inc);
                    if (p != string::npos)
                        csrc = cat(j.body.substr(0, p), sp.common_h, "\n",
                                   j.body.substr(p + inc.size()));
                    else
                        csrc = cat(sp.common_h, "\n", j.body);
                } else {
                    csrc = cat(sp.common_h, "\n", j.body);
                }
                auto tmp = cat(j.objpath, ".", nonce, ".", m, ".tmp.", objext);
                string err;
                if (!CompileJitObject(csrc, tcc_libpath, tmp, opts.debug, builddir, err)) {
                    filesystem::remove(filesystem::path(tmp), ec);
                    ProgressPrint(cat("compiling ", j.stem, " failed:\n", err));
                    return 1;
                }
                if (!publish_obj(tmp, j.objpath)) {
                    ProgressPrint(cat("publishing ", j.objpath, " failed"));
                    return 1;
                }
            }
        } else {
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
                            if (!b.CompileObject(cpath, tmp, cat("compiling ", j.stem), log, {},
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
    }
    if (timings) timings->compile_ms = chrono::duration<double, milli>(chrono::steady_clock::now() - t_comp0).count();

    vector<string> objects;
    if (!fast_bundle_obj.empty()) {
        objects.reserve(jobs.size() - missing.size() + 3);
        objects.push_back(fast_bundle_obj);
        for (size_t i = 0; i < jobs.size(); i++)
            if (hit[i]) objects.push_back(jobs[i].objpath);
    } else {
        objects.reserve(jobs.size() + 2);
        for (auto &j : jobs) objects.push_back(j.objpath);
    }
    objects.push_back(rtobj);

    if (!opts.dryrun) {
        std::error_code ec;
        auto exedirpath = filesystem::path(exe).parent_path();
        if (!exedirpath.empty()) filesystem::create_directories(exedirpath, ec);
    }
    auto t_link0 = chrono::steady_clock::now();
#ifdef __linux__
    if (use_tcc_obj && fast_bundle_obj.empty() && !opts.shared && !opts.dryrun &&
        nativersps.empty() && !getenv("GOOSE_NO_TCC_EXE")) {
        string exe_err;
        if (CompileJitExecutable("", objects, tcc_libpath, exe, opts.debug, builddir, exe_err)) {
            if (timings) timings->link_ms = chrono::duration<double, milli>(chrono::steady_clock::now() - t_link0).count();
            fprintf(msgs, "built %s\n", exe.c_str());
            return 0;
        }
        if (opts.verbose)
            ProgressPrint(cat("libtcc warm link fallback (", exe_err, "); using ", tc.name));
    }
#endif
    if (use_tcc_obj && tc.style != "msvc") {
        #ifdef _WIN32
            auto support = cat(tcc_libpath, "/lib/libtcc1.a");
            if (!PathExists(support)) support = cat(tcc_libpath, "/libtcc1.a");
        #else
            auto support = cat(tcc_libpath, "/libtcc1.a");
        #endif
        if (PathExists(support)) objects.push_back(support);
    }
    if (!b.Link("", objects, nativersps, exe, builddir, cat(builddir, "/cc.log"))) return 1;
    if (timings) timings->link_ms = chrono::duration<double, milli>(chrono::steady_clock::now() - t_link0).count();
    if (!opts.dryrun) fprintf(msgs, "built %s\n", exe.c_str());
    return 0;
}

// What `goose build` does once the compiler has written the program's C to
// `cfile` in `builddir`: finds the runtime object for the toolchain `tc`,
// which built the native parts whose response files are `nativersps`
// (native.h and builtin.h, found by the caller) in link order, a package's
// before the packages it requires and the program's own C first of all, and
// links the executable, or with --shared the shared library (lib<stem>.so,
// lib<stem>.dylib or <stem>.dll), named by -o, the program's sidecar
// (`output`) or the root file. The exit code.
inline int BuildExecutable(const string &rootfile, const string &cfile, const string &builddir,
                           const Toolchain &tc, const BuildOptions &opts, FILE *msgs,
                           const vector<string> &nativersps, const string &output) {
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
    if (!b.Link(cfile, objects, nativersps, exe, builddir, cat(builddir, "/cc.log"))) return 1;
    if (!opts.dryrun) fprintf(msgs, "built %s\n", exe.c_str());
    return 0;
}

}  // namespace goose
