// The in-process C backend: instead of writing the generated C out for
// another compiler to build, hand it to TinyCC, which compiles it into this
// process's memory and calls its main. That is what happens when no `-o` is
// given ("JIT mode"). TinyCC is vendored under third_party/tinycc and built
// into every compiler.

#pragma once

#include "libtcc.h"
#include "jit_runtime.h"
#include "build_paths.h"   // GOOSE_TCC_LIB_PATH, GOOSE_STDLIB_PATH
#include <filesystem>

namespace goose {

// Where TinyCC's own headers and its libtcc1 support archive were staged: an
// explicit override for a moved build tree, next to the compiler binary for an
// installed one, and otherwise the directory CMake wrote them to.
inline string JitLibPath(const string &exedir) {
    if (auto env = getenv("GOOSE_TCCLIB")) return env;
    #ifdef GOOSE_TCC_LIB_PATH
        auto staged = string(GOOSE_TCC_LIB_PATH);
    #else
        auto staged = string();
    #endif
    auto beside = cat(exedir, "tcclib");
    // Installed next to the binary wins, so a copied build tree keeps working
    // even though the configure-time path still exists on this machine.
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

// TinyCC reports through a callback rather than a return value, so its
// diagnostics are collected and raised as one CompileError.
inline void JitDiag(void *opaque, const char *msg) {
    Append(*(string *)opaque, msg, "\n");
}

// The Goose name of a function goose generated, from its C name, or "" for
// any other (the runtime's, a C function of the user's own). The C name is
// `leaf_g`, or `ns_leaf_g<n>` in a namespace whose name has n characters
// (CodeGen::Sanitize), then the instance numbers of overloads, generic
// instances and clones (`_<k>`), then `_er` for an element-run twin or
// `_simd1`/`_simd2` for a `simd fn`'s versions: `area_g`, `area_g_2` and
// `area_g_er` are `area`, `image_Pixel_g5` is `image::Pixel`.
inline string JitGooseName(string_view cname) {
    auto digits = [](string_view s) {
        if (s.empty()) return false;
        for (auto c : s) if (c < '0' || c > '9') return false;
        return true;
    };
    auto s = cname;
    for (string_view twin : { "_simd1", "_simd2", "_er" }) {
        if (s.size() > twin.size() && s.substr(s.size() - twin.size()) == twin) {
            s.remove_suffix(twin.size());
            break;
        }
    }
    for (auto u = s.rfind('_'); u != string_view::npos && digits(s.substr(u + 1)); u = s.rfind('_'))
        s = s.substr(0, u);
    auto u = s.rfind('_');
    if (u == string_view::npos || !u || u + 1 >= s.size() || s[u + 1] != 'g') return "";
    auto nsdigits = s.substr(u + 2);
    if (!nsdigits.empty() && !digits(nsdigits)) return "";
    auto base = s.substr(0, u);
    size_t n = nsdigits.empty() ? 0 : (size_t)atoi(string(nsdigits).c_str());
    if (!n) return string(base);
    if (n + 1 >= base.size() || base[n] != '_') return "";
    return cat(base.substr(0, n), "::", base.substr(n + 1));
}

// goose run -g's backtrace: TinyCC calls this with each frame from where
// the program crashed (its own signal handler, tccrun.c) or aborted
// (gs_jit_trace) outwards, the innermost with `msg`, and stops when it
// returns 0, or after 64 frames (-bt64). It prints the frames with a .goose
// line, and the innermost one whatever its file if it has a line (a C
// function of the user's own, from --include); the runtime's are left out,
// having no lines in this process (and gs_ names in the program's C). The
// walk ends at the C main that called the program's. TinyCC's message for
// a crash ("RUNTIME ERROR: invalid memory access") becomes a Goose one; an
// abort's is empty, as gs_fail printed it.
inline int JitFrame(void *, void *, const char *file, int line, const char *func,
                    const char *msg) {
    if (msg && *msg) {
        static const char tcc[] = "RUNTIME ERROR: ";
        if (!strncmp(msg, tcc, sizeof tcc - 1)) msg += sizeof tcc - 1;
        fprintf(stderr, "goose runtime error: %s\n", msg);
    }
    if (func && !strcmp(func, "main")) return 0;
    if (!func || !file) return 1;
    auto name = JitGooseName(func);
    if (name.empty()) {
        if (!strncmp(func, "gs_", 3)) return 1;
        name = func;
    }
    string_view path = file;
    auto goose = path.size() > 6 && path.substr(path.size() - 6) == ".goose";
    if (!goose && !msg) return 1;
    auto slash = path.find_last_of("/\\");
    if (slash != string_view::npos) path = path.substr(slash + 1);
    fprintf(stderr, "  at %s (%.*s:%d)\n", name.c_str(), (int)path.size(), path.data(), line);
    return 1;
}

// Compiles `csrc` into this process's memory, ready for RunJit. `symbols`
// holds the C functions of the packages' native parts the program reaches, by
// name (native.h, builtin.h): from the tables compiled in with builtin
// packages, or loaded from the libraries built for the others. `debug` adds
// line tables for the C's #line directives and the backtrace JitFrame prints
// on a crash or an abort.
// Fail-closed link-time `--comptime-pure` symbol allowlist:
// Only permits core runtime stack/panic/alloc/mem/fmt/scan/crc/utf8/math and comptime
// hooks (`gs_ct_*`). Explicitly omits `gs_os_*`, `gs_dl_bind`, `gs_stack_stats`,
// `gs_trim_memory`, `gs_slice_pool_trim`, threads/queues/mailboxes, PMU, and stdout/stderr.
// Unknown / future symbols default to `false` (fail-closed).
inline bool IsJitSymbolAllowedInPure(const char *name) {
    if (!name) return false;
    static const unordered_set<string_view> kAllow = {
        // Core runtime & panic/trap handlers
        "gs_panic", "gs_abort", "gs_abort_loc", "gs_abort_msg", "gs_exit", "gs_stack_overflow",
        "gs_cols_place", "gs_cols_mark", "gs_cols_note", "gs_cols_release",
        "gs_idxfail", "gs_idxfail_at", "gs_divfail", "gs_divovf", "gs_ovf", "gs_ovf_neg",
        "gs_asfail_i", "gs_asfail_u", "gs_asfail_f",
        "gs_raise_main_stack", "gs_rt_start", "gs_reserve_region",
        "gs_release_regions", "gs_rt_stop", "gs_tls_state",
        "gs_spans_alloc", "gs_spans_regrow", "gs_spans_free",
        "gs_slice_pool_place", "gs_slice_pool_free", "gs_slice_pool_regrow",
        // Pure formatting, byte scanning, CRC, UTF-8
        "gs_fmt_i64", "gs_fmt_u64", "gs_fmt_f64", "gs_fmt_f32", "gs_fmt_bool", "gs_fmt_quoted",
        "gs_f64_digits", "gs_scan_any", "gs_scan_pair", "gs_scan_mask64",
        "gs_crc32c_bytes", "gs_crc32_ieee_bytes", "gs_copy_nt_bytes", "gs_zero_nt_bytes",
        "gs_jit_match_byte16", "gs_jit_match_high_bit16", "gs_html_escape_scan",
        "gs_http_find_crlf", "gs_lut16", "gs_nibble_find16", "gs_valid_utf8",
        "gs_hw_caps_rt", "gs_avx2_count_byte", "gs_avx2_scan_delim_nl_64",
        "gs_avx2_json_scan_structural", "gs_avx2_teddy_find",
        "gs_avx2_fastscan32_lut4_acc", "gs_avx2_blake3_hash8",
        // Comptime compiler hooks
        "gs_ct_emit", "gs_ct_decls", "gs_ct_table", "gs_ct_check",
        "gs_ct_depth_fail", "gs_ct_progress", "gs_ct_fail",
        // Pure libc memory/alloc/exit
        "memcpy", "memmove", "memset", "memcmp", "memchr", "strlen",
        "malloc", "calloc", "realloc", "free", "posix_memalign", "aligned_alloc",
        "_aligned_malloc", "_aligned_free", "abs", "exit",
        // Pure libm (double + float)
        "sqrt", "sqrtf", "sin", "sinf", "cos", "cosf", "tan", "tanf",
        "asin", "asinf", "acos", "acosf", "atan", "atanf", "atan2", "atan2f",
        "exp", "expf", "log", "logf", "log2", "log2f", "log10", "log10f",
        "pow", "powf", "floor", "floorf", "ceil", "ceilf", "round", "roundf",
        "trunc", "truncf", "fabs", "fabsf", "fmod", "fmodf", "cbrt", "cbrtf",
        "hypot", "hypotf", "exp2", "exp2f", "expm1", "expm1f", "log1p", "log1pf",
        "sinh", "sinhf", "cosh", "coshf", "tanh", "tanhf", "copysign", "copysignf",
        "ldexp", "ldexpf", "frexp", "frexpf", "acosh", "acoshf", "asinh", "asinhf",
        "atanh", "atanhf", "erf", "erff", "erfc", "erfcf", "tgamma", "tgammaf",
        "lgamma", "lgammaf", "logb", "logbf", "rint", "rintf", "nearbyint", "nearbyintf",
        "fmin", "fminf", "fmax", "fmaxf", "fdim", "fdimf", "nextafter", "nextafterf",
        "remainder", "remainderf", "fma", "fmaf", "scalbn", "scalbnf",
        "scalbln", "scalblnf", "ilogb", "ilogbf", "lrint", "lrintf",
        "llrint", "llrintf", "lround", "lroundf", "llround", "llroundf",
        "modf", "modff", "remquo", "remquof", "nan", "nanf",
    };
    return kAllow.count(string_view(name)) > 0;
}

inline TCCState *CompileJit(const string &csrc, const string &libpath,
                            const vector<pair<string, const void *>> &symbols, bool debug,
                            bool pure_only = false) {
    string diags;
    auto s = tcc_new();
    if (!s) throw CompileError { "libtcc: out of memory" };
    tcc_set_error_func(s, &diags, JitDiag);
    // Both the header search path and the library search path are derived from
    // this, so it has to be set before the output type that reads them.
    tcc_set_lib_path(s, libpath.c_str());
    tcc_set_options(s, "-nostdinc -nostdlib -Wl,-nostdlib");
    // -bt: the line table kept in memory and TinyCC's crash handler, which
    // walks up to 64 frames; -g1dwarf: line information only, as DWARF, whose
    // lines are not limited to 16 bits as stabs' are.
    if (debug) {
        tcc_set_options(s, "-bt64 -g1dwarf");
        tcc_set_backtrace_func(s, nullptr, JitFrame);
    }
    tcc_add_sysinclude_path(s, cat(libpath, "/goose/include").c_str());
    tcc_add_sysinclude_path(s, cat(libpath, "/include").c_str());
    auto fail = [&](const char *what) {
        auto msg = cat("libtcc: ", what, "\n", diags);
        tcc_delete(s);
        throw CompileError { msg };
    };
    if (tcc_set_output_type(s, TCC_OUTPUT_MEMORY) < 0) fail("cannot target memory");
    // TinyCC's compiler helpers come only from this build's bundled archive.
    #ifdef _WIN32
        auto support = cat(libpath, "/lib/libtcc1.a");
    #else
        auto support = cat(libpath, "/libtcc1.a");
    #endif
    unordered_set<string_view> overridden;
    if (!pure_only) {
        for (auto &[name, _] : symbols) overridden.insert(name);
    }
    for (auto p = goose_jit_symbols(); p->name; ++p) {
        if (pure_only && !IsJitSymbolAllowedInPure(p->name)) continue;
        if (!pure_only && overridden.count(p->name)) continue;
        tcc_add_symbol(s, p->name, p->address);
    }
    if (!pure_only) {
        for (auto &[name, addr] : symbols) tcc_add_symbol(s, name.c_str(), addr);
    }
    if (tcc_compile_string(s, csrc.c_str()) < 0) fail("compiling the generated C failed");
    if (tcc_add_file(s, support.c_str()) < 0) fail("loading compiler support failed");
    if (tcc_relocate(s) < 0) fail("relocating the generated C failed");
    tcc_set_error_func(s, nullptr, nullptr);   // diags goes out of scope.
    return s;
}

// Compiles `csrc` directly to an object file (`objpath`) in-process via
// vendored TinyCC (`goose build --fast`). Returns true on success.
inline bool CompileJitObject(const string &csrc, const string &libpath, const string &objpath,
                             bool debug, const string &incdir, string &err,
                             bool use_goose_inc = true) {
    string diags;
    auto s = tcc_new();
    if (!s) { err = "libtcc: out of memory"; return false; }
    tcc_set_error_func(s, &diags, JitDiag);
    tcc_set_lib_path(s, libpath.c_str());
    tcc_set_options(s, "-nostdinc -nostdlib -Wl,-nostdlib");
    if (debug) tcc_set_options(s, "-g1dwarf");
    if (use_goose_inc) tcc_add_sysinclude_path(s, cat(libpath, "/goose/include").c_str());
    tcc_add_sysinclude_path(s, cat(libpath, "/include").c_str());
    #ifdef _WIN32
        tcc_add_sysinclude_path(s, cat(libpath, "/include/winapi").c_str());
    #endif
    if (!incdir.empty()) tcc_add_include_path(s, incdir.c_str());
    auto ok = tcc_set_output_type(s, TCC_OUTPUT_OBJ) == 0 &&
              tcc_compile_string(s, csrc.c_str()) == 0 &&
              tcc_output_file(s, objpath.c_str()) == 0;
    tcc_delete(s);
    if (!ok) err = diags.empty() ? "libtcc: object compile failed" : diags;
    return ok;
}

// Compiles `csrc` and links `extra_objs` directly into a native Linux ELF or
// Windows PE32+ executable in-process via vendored TinyCC (`TCC_OUTPUT_EXE`),
// avoiding an external linker fork. Returns false on any link incompatibility
// so the caller can fall back cleanly to the system toolchain.
inline bool CompileJitExecutable(const string &csrc, const vector<string> &extra_objs,
                                 const string &libpath, const string &exepath,
                                 bool debug, const string &incdir, string &err) {
    #if !defined(__linux__) && !defined(_WIN32)
        (void)csrc; (void)extra_objs; (void)libpath; (void)exepath; (void)debug; (void)incdir;
        err = "TCC_OUTPUT_EXE is only supported on Linux ELF and Windows PE hosts";
        return false;
    #elif defined(_WIN32)
        string diags;
        auto s = tcc_new();
        if (!s) { err = "libtcc: out of memory"; return false; }
        tcc_set_error_func(s, &diags, JitDiag);
        tcc_set_lib_path(s, libpath.c_str());
        tcc_set_options(s, "-nostdinc -Wl,-dynamicbase,-high-entropy-va,-nxcompat,-tsaware,-Ttext=0x140000000,-stack=67108864");
        if (debug) tcc_set_options(s, "-g1dwarf");
        tcc_add_sysinclude_path(s, cat(libpath, "/goose/include").c_str());
        tcc_add_sysinclude_path(s, cat(libpath, "/include").c_str());
        tcc_add_sysinclude_path(s, cat(libpath, "/include/winapi").c_str());
        if (!incdir.empty()) tcc_add_include_path(s, incdir.c_str());
        tcc_add_library_path(s, cat(libpath, "/lib").c_str());
        bool ok = tcc_set_output_type(s, TCC_OUTPUT_EXE) == 0;
        if (ok && !csrc.empty()) ok = tcc_compile_string(s, csrc.c_str()) == 0;
        if (ok) {
            for (auto &obj : extra_objs) {
                if (tcc_add_file(s, obj.c_str()) != 0) { ok = false; break; }
            }
        }
        if (ok) ok = tcc_add_library(s, "ws2_32") == 0 &&
                     tcc_add_library(s, "user32") == 0 &&
                     tcc_add_library(s, "gdi32") == 0;
        auto tmp = cat(exepath, ".tcc.", RandomHex16(), ".tmp.exe");
        if (ok) ok = tcc_output_file(s, tmp.c_str()) == 0;
        tcc_delete(s);
        if (ok) {
            if (RenamePath(tmp, exepath)) {
                std::error_code remec;
                filesystem::remove(filesystem::path(tmp), remec);
                ok = false;
                if (diags.empty()) diags = "libtcc: failed to publish executable";
            }
        } else {
            std::error_code remec;
            filesystem::remove(filesystem::path(tmp), remec);
        }
        if (!ok) err = diags.empty() ? "libtcc: Windows PE link failed" : diags;
        return ok;
    #else
        static const char *crt_dirs[] = {
            #if defined(__x86_64__)
                "/usr/lib/x86_64-linux-gnu",
            #elif defined(__aarch64__)
                "/usr/lib/aarch64-linux-gnu",
            #endif
            "/usr/lib64",
            "/usr/lib",
        };
        auto file_exists = [](const string &p) {
            std::error_code ec;
            return filesystem::exists(filesystem::path(p), ec);
        };
        string crtdir;
        for (auto d : crt_dirs) {
            if (file_exists(cat(d, "/crt1.o")) &&
                file_exists(cat(d, "/crti.o")) &&
                file_exists(cat(d, "/crtn.o"))) {
                crtdir = d;
                break;
            }
        }
        if (crtdir.empty()) { err = "libtcc: cannot locate Linux CRT objects"; return false; }
        string diags;
        auto s = tcc_new();
        if (!s) { err = "libtcc: out of memory"; return false; }
        tcc_set_error_func(s, &diags, JitDiag);
        tcc_set_lib_path(s, libpath.c_str());
        tcc_set_options(s, "-nostdinc -nostdlib");
        if (debug) tcc_set_options(s, "-g1dwarf");
        tcc_add_sysinclude_path(s, cat(libpath, "/goose/include").c_str());
        tcc_add_sysinclude_path(s, cat(libpath, "/include").c_str());
        if (!incdir.empty()) tcc_add_include_path(s, incdir.c_str());
        tcc_add_library_path(s, crtdir.c_str());
        tcc_add_library_path(s, "/usr/lib");
        tcc_add_library_path(s, "/lib");
        auto support = cat(libpath, "/libtcc1.a");
        bool ok = tcc_set_output_type(s, TCC_OUTPUT_EXE) == 0 &&
                  tcc_add_file(s, cat(crtdir, "/crt1.o").c_str()) == 0 &&
                  tcc_add_file(s, cat(crtdir, "/crti.o").c_str()) == 0;
        if (ok && !csrc.empty()) ok = tcc_compile_string(s, csrc.c_str()) == 0;
        if (ok) {
            for (auto &obj : extra_objs) {
                if (tcc_add_file(s, obj.c_str()) != 0) { ok = false; break; }
            }
        }
        if (ok && file_exists(support)) ok = tcc_add_file(s, support.c_str()) == 0;
        // GCC-compiled runtime.o may reference libgcc helpers (e.g. __popcountdi2).
        if (ok) {
            auto lgccs = cat(crtdir, "/libgcc_s.so.1");
            if (!file_exists(lgccs) && crtdir.rfind("/usr/", 0) == 0)
                lgccs = cat("/lib/", crtdir.substr(5), "/libgcc_s.so.1");
            if (file_exists(lgccs)) ok = tcc_add_file(s, lgccs.c_str()) == 0;
        }
        if (ok) ok = tcc_add_library(s, "m") == 0 &&
                     tcc_add_library(s, "pthread") == 0 &&
                     tcc_add_library(s, "dl") == 0 &&
                     tcc_add_library(s, "c") == 0 &&
                     tcc_add_file(s, cat(crtdir, "/crtn.o").c_str()) == 0;
        auto tmp = cat(exepath, ".tcc.", RandomHex16(), ".tmp");
        if (ok) ok = tcc_output_file(s, tmp.c_str()) == 0;
        tcc_delete(s);
        if (ok) {
            if (RenamePath(tmp, exepath)) {
                std::error_code remec;
                filesystem::remove(filesystem::path(tmp), remec);
                ok = false;
                if (diags.empty()) diags = "libtcc: failed to publish executable";
            }
        } else {
            std::error_code remec;
            filesystem::remove(filesystem::path(tmp), remec);
        }
        if (!ok) err = diags.empty() ? "libtcc: executable link failed" : diags;
        return ok;
    #endif
}

// Calls the main of a program CompileJit compiled, returning what it returned
// or exited with, and frees it. `progargs` become the program's argv after
// argv[0].
inline int RunJit(TCCState *s, const string &progname, const vector<string> &progargs) {
    auto fail = [&](const char *what) {
        tcc_delete(s);
        throw CompileError { cat("libtcc: ", what) };
    };
    auto entry = (int (*)(int, char **))tcc_get_symbol(s, "main");
    auto cleanup = (void (*)(void))tcc_get_symbol(s, "gs_jit_cleanup");
    if (!entry || !cleanup) fail("cannot find the program entry points");
    std::error_code patherror;
    auto root = filesystem::absolute(filesystem::path(progname), patherror).parent_path();
    if (patherror) fail("cannot locate the entry source directory");
    auto bytes = root.generic_u8string();
    string resource_dir((const char *)bytes.data(), bytes.size());
    if (resource_dir.empty() || resource_dir.back() != '/') resource_dir += '/';
    // The runtime hands these to the program's main, which takes them as C main
    // does: an array of writable pointers. Hence the mutable copies.
    auto name = progname;
    auto args = progargs;
    vector<char *> argv;
    argv.push_back(name.data());
    for (auto &a : args) argv.push_back(a.data());
    argv.push_back(nullptr);
    // Defined only under -g (CompileJit), for an abort's backtrace.
    auto walk = tcc_get_symbol(s, "_tcc_backtrace");
    int workers_alive = 0;
    auto code = goose_jit_run(entry, cleanup, (int)argv.size() - 1, argv.data(),
                              resource_dir.c_str(), walk, &workers_alive);
    if (!workers_alive) tcc_delete(s);
    return code;
}

}  // namespace goose
