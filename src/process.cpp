// Goose compiler — other processes (process.h), over subprocess.h. This is
// the one translation unit besides main.cpp, kept apart so that the platform
// headers it needs stay out of the compiler's.

#include "includes.h"
#include "utils.h"
#include "process.h"
#include "progress.h"

#ifdef _MSC_VER
    #pragma warning(push, 0)
#endif
#include "subprocess.h"
#ifdef _MSC_VER
    #pragma warning(pop)
#endif

#ifdef _WIN32
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <windows.h>
    #define PSAPI_VERSION 2
    #include <psapi.h>
    #include <io.h>
    #include <process.h>
#else
    #include <signal.h>
    #include <unistd.h>
    #include <dlfcn.h>
    #include <fcntl.h>
    #include <sys/file.h>
    #include <sys/resource.h>
    #include <sys/stat.h>
    #include <sys/wait.h>
    #ifdef __APPLE__
        #include <sys/sysctl.h>
    #endif
#endif

namespace goose {

ProcessResult RunProcess(const vector<string> &argv, const string &cwd, bool echo, bool progress) {
    ProcessResult r;
    if (argv.empty()) {
        r.output = "cannot start (nothing)";
        return r;
    }
    vector<const char *> args;
    for (auto &a : argv) args.push_back(a.c_str());
    args.push_back(nullptr);
    // Everything the program prints comes back through one pipe, in order,
    // which is also what keeps it from filling the other one while this
    // process reads the first. Async mode is what makes the output readable
    // as it comes rather than only after the exit.
    auto options = subprocess_option_combined_stdout_stderr | subprocess_option_inherit_environment |
                   subprocess_option_search_user_path | subprocess_option_enable_async |
                   subprocess_option_no_window;
    subprocess_s p;
    {
        // On platforms without pipe2(O_CLOEXEC), setting the pipe flags
        // and spawning must not overlap another spawn in this process.
        // Only serialize launch, not the compiler processes themselves.
        static mutex spawn_mutex;
        lock_guard lock(spawn_mutex);
        if (subprocess_create_ex(args.data(), options, nullptr, cwd.empty() ? nullptr : cwd.c_str(),
                                 &p)) {
            // subprocess.h leaves the reason in GetLastError on Windows, in
            // errno elsewhere. Read it before unlocking.
            #ifdef _WIN32
                auto error = (unsigned)GetLastError();
                r.output = cat("cannot start ", argv[0], " (Windows error ", error, ")");
            #else
                auto error = errno;
                r.output = cat("cannot start ", argv[0], ": ", strerror(error));
            #endif
            return r;
        }
    }
    r.started = true;
    // No input is sent. Give the child EOF before reading its output, since
    // it may wait for input before it prints anything or exits.
    fclose(p.stdin_file);
    p.stdin_file = nullptr;
    char buf[4096];
    for (;;) {
        #ifndef _WIN32
            errno = 0;
        #endif
        auto n = subprocess_read_stdout(&p, buf, sizeof buf);
        if (!n) {
            #ifndef _WIN32
                if (errno == EINTR) continue;
            #endif
            break;
        }
        r.output.append(buf, n);
        if (echo) fwrite(buf, 1, n, stderr);
        if (progress) ProgressOutput(buf, n);
    }
    int code = -1;
    if (subprocess_join(&p, &code)) code = -1;
    subprocess_destroy(&p);
    r.code = code;
    return r;
}

#ifdef _WIN32
static vector<string> WinQuoteArgv(const vector<string> &argv) {
    // Windows CRT _spawnv joins argv with spaces without quoting, so any
    // argument containing spaces splits into multiple argv slots unless quoted.
    vector<string> quoted;
    quoted.reserve(argv.size());
    for (auto &a : argv) {
        bool need = a.empty() || a.find_first_of(" \t\"") != string::npos;
        if (!need) { quoted.push_back(a); continue; }
        string q = "\"";
        size_t bs = 0;
        for (char c : a) {
            if (c == '\\') { bs++; }
            else if (c == '"') { q.append(bs * 2 + 1, '\\'); q += '"'; bs = 0; }
            else { q.append(bs, '\\'); q += c; bs = 0; }
        }
        q.append(bs * 2, '\\');
        q += '"';
        quoted.push_back(std::move(q));
    }
    return quoted;
}
#endif

int RunPassthrough(const vector<string> &argv) {
    if (argv.empty()) return -1;
    fflush(stdout);
    fflush(stderr);
    #ifdef _WIN32
        auto quoted = WinQuoteArgv(argv);
        vector<const char *> wargs;
        for (auto &q : quoted) wargs.push_back(q.c_str());
        wargs.push_back(nullptr);
        return (int)_spawnv(_P_WAIT, argv[0].c_str(), wargs.data());
    #else
        vector<char *> args;
        args.reserve(argv.size() + 1);
        for (auto &a : argv) args.push_back(const_cast<char *>(a.c_str()));
        args.push_back(nullptr);
        pid_t pid = fork();
        if (pid < 0) return -1;
        if (pid == 0) {
            execv(argv[0].c_str(), args.data());
            _exit(127);
        }
        int status = 0;
        while (waitpid(pid, &status, 0) < 0) {
            if (errno != EINTR) return -1;
        }
        if (WIFEXITED(status)) return WEXITSTATUS(status);
        if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
        return 1;
    #endif
}

intptr_t SpawnPassthrough(const vector<string> &argv) {
    if (argv.empty()) return 0;
    fflush(stdout);
    fflush(stderr);
    #ifdef _WIN32
        auto quoted = WinQuoteArgv(argv);
        vector<const char *> wargs;
        for (auto &q : quoted) wargs.push_back(q.c_str());
        wargs.push_back(nullptr);
        intptr_t h = _spawnv(_P_NOWAIT, argv[0].c_str(), wargs.data());
        return h == -1 ? 0 : h;
    #else
        vector<char *> args;
        args.reserve(argv.size() + 1);
        for (auto &a : argv) args.push_back(const_cast<char *>(a.c_str()));
        args.push_back(nullptr);
        pid_t pid = fork();
        if (pid < 0) return 0;
        if (pid == 0) {
            execv(argv[0].c_str(), args.data());
            _exit(127);
        }
        return (intptr_t)pid;
    #endif
}

int RunPassthroughBounded(const vector<string> &argv, double limit_sec, int64_t mem_mb,
                          bool &timed_out, bool &mem_exceeded, int64_t *peak_rss_mb) {
    timed_out = false;
    mem_exceeded = false;
    if (peak_rss_mb) *peak_rss_mb = 0;
    if (limit_sec <= 0 && mem_mb <= 0 && !peak_rss_mb) return RunPassthrough(argv);
    auto child = SpawnPassthrough(argv);
    if (!child) return -1;
    auto t0 = chrono::steady_clock::now();
    auto last_rss = t0;
    #ifdef _WIN32
        HANDLE h = (HANDLE)child;
        auto capture_peak = [&]() {
            if (!peak_rss_mb) return;
            PROCESS_MEMORY_COUNTERS pmc = {};
            pmc.cb = sizeof(pmc);
            if (K32GetProcessMemoryInfo(h, &pmc, sizeof(pmc)))
                *peak_rss_mb = (int64_t)((uint64_t)pmc.PeakWorkingSetSize / (1024ULL * 1024ULL));
        };
        for (;;) {
            DWORD w = WaitForSingleObject(h, 25);
            if (w == WAIT_OBJECT_0) {
                capture_peak();
                DWORD code = 0;
                GetExitCodeProcess(h, &code);
                CloseHandle(h);
                return (int)code;
            }
            auto now = chrono::steady_clock::now();
            if (limit_sec > 0 && chrono::duration<double>(now - t0).count() > limit_sec) {
                capture_peak();
                timed_out = true;
                StopChild(child);
                return 1;
            }
            if (mem_mb > 0 && chrono::duration<double>(now - last_rss).count() >= 0.25) {
                last_rss = now;
                PROCESS_MEMORY_COUNTERS pmc = {};
                pmc.cb = sizeof(pmc);
                if (K32GetProcessMemoryInfo(h, &pmc, sizeof(pmc))) {
                    int64_t rss_mb = (int64_t)((uint64_t)pmc.WorkingSetSize / (1024ULL * 1024ULL));
                    if (rss_mb > mem_mb) {
                        if (peak_rss_mb)
                            *peak_rss_mb = (int64_t)((uint64_t)pmc.PeakWorkingSetSize / (1024ULL * 1024ULL));
                        mem_exceeded = true;
                        StopChild(child);
                        return 1;
                    }
                }
            }
        }
    #else
        pid_t pid = (pid_t)child;
        int status = 0;
        struct rusage ru = {};
        for (;;) {
            pid_t r = wait4(pid, &status, WNOHANG, &ru);
            if (r > 0) {
                if (peak_rss_mb && ru.ru_maxrss > 0) {
                    #ifdef __APPLE__
                        int64_t m = (int64_t)((uint64_t)ru.ru_maxrss / (1024ULL * 1024ULL));
                    #else
                        int64_t m = (int64_t)((uint64_t)ru.ru_maxrss / 1024ULL);
                    #endif
                    if (m > *peak_rss_mb) *peak_rss_mb = m;
                }
                if (WIFEXITED(status)) return WEXITSTATUS(status);
                if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
                return 1;
            }
            if (r < 0 && errno != EINTR) return -1;
            auto now = chrono::steady_clock::now();
            if (limit_sec > 0 && chrono::duration<double>(now - t0).count() > limit_sec) {
                timed_out = true;
                StopChild(child);
                return 1;
            }
            #ifdef __linux__
                if (mem_mb > 0 && chrono::duration<double>(now - last_rss).count() >= 0.25) {
                    last_rss = now;
                    char pbuf[64];
                    snprintf(pbuf, sizeof(pbuf), "/proc/%ld/statm", (long)pid);
                    if (FILE *f = fopen(pbuf, "rb")) {
                        unsigned long long szp = 0, rssp = 0;
                        int n = fscanf(f, "%llu %llu", &szp, &rssp);
                        fclose(f);
                        static const long ps = sysconf(_SC_PAGESIZE);
                        if (n == 2 && ps > 0) {
                            int64_t rss_mb = (int64_t)(((uint64_t)rssp * (uint64_t)ps) / (1024ULL * 1024ULL));
                            if (peak_rss_mb && rss_mb > *peak_rss_mb) *peak_rss_mb = rss_mb;
                            if (rss_mb > mem_mb) {
                                mem_exceeded = true;
                                StopChild(child);
                                return 1;
                            }
                        }
                    }
                }
            #endif
            usleep(25000);
        }
    #endif
}

void StopChild(intptr_t child) {
    if (!child) return;
    #ifdef _WIN32
        HANDLE h = (HANDLE)child;
        TerminateProcess(h, 1);
        WaitForSingleObject(h, 2000);
        CloseHandle(h);
    #else
        pid_t pid = (pid_t)child;
        int status = 0;
        pid_t pre = waitpid(pid, &status, WNOHANG);
        if (pre > 0 || (pre < 0 && errno != EINTR)) return;
        kill(pid, SIGTERM);
        for (int i = 0; i < 400; i++) {
            pid_t r = waitpid(pid, &status, WNOHANG);
            if (r > 0 || (r < 0 && errno != EINTR)) return;
            usleep(1000);
        }
        kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    #endif
}

bool IsChildAlive(intptr_t child) {
    if (!child) return false;
    #ifdef _WIN32
        HANDLE h = (HANDLE)child;
        return WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
    #else
        siginfo_t si = {};
        int r;
        do {
            r = waitid(P_PID, (id_t)child, &si, WEXITED | WNOHANG | WNOWAIT);
        } while (r < 0 && errno == EINTR);
        return r == 0 && si.si_pid == 0;
    #endif
}

bool IsProgramFile(const string &path) {
    #ifdef _WIN32
        auto attr = GetFileAttributesA(path.c_str());
        return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
    #else
        // A directory one may search is X_OK too.
        struct stat st;
        return stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode) &&
               access(path.c_str(), X_OK) == 0;
    #endif
}

string FindOnPath(const string &name, const char *path) {
    if (name.find_first_of("/\\") != string::npos) return IsProgramFile(name) ? name : "";
    vector<string> exts = { "" };
    #ifdef _WIN32
        constexpr char sep = ';';
        if (name.find('.') == string::npos) {
            auto pathext = getenv("PATHEXT");
            string list = pathext ? pathext : ".COM;.EXE;.BAT;.CMD";
            for (size_t i = 0; i < list.size();) {
                auto end = list.find(';', i);
                if (end == string::npos) end = list.size();
                auto ext = list.substr(i, end - i);
                for (auto &c : ext) c = (char)tolower((unsigned char)c);
                if (!ext.empty()) exts.push_back(ext);
                i = end + 1;
            }
        }
    #else
        constexpr char sep = ':';
    #endif
    if (!path) path = getenv("PATH");
    if (!path) return "";
    string dirs = path;
    for (size_t i = 0; i <= dirs.size();) {
        auto end = dirs.find(sep, i);
        if (end == string::npos) end = dirs.size();
        auto dir = dirs.substr(i, end - i);
        i = end + 1;
        if (dir.empty()) continue;
        for (auto &ext : exts) {
            #ifdef _WIN32
                const char *slash = "\\";
            #else
                const char *slash = "/";
            #endif
            auto cand = cat(dir, dir.back() == '/' || dir.back() == '\\' ? "" : slash, name, ext);
            if (IsProgramFile(cand)) return cand;
        }
    }
    return "";
}

void SetEnvVar(const string &name, const string &value) {
    #ifdef _WIN32
        // Both the C runtime's copy, which getenv reads, and the process's
        // own block, which a started process inherits.
        _putenv_s(name.c_str(), value.c_str());
        SetEnvironmentVariableA(name.c_str(), value.c_str());
    #else
        setenv(name.c_str(), value.c_str(), 1);
    #endif
}

void UnsetEnvVar(const string &name) {
    #ifdef _WIN32
        _putenv_s(name.c_str(), "");
        SetEnvironmentVariableA(name.c_str(), nullptr);
    #else
        unsetenv(name.c_str());
    #endif
}

FileLock::FileLock(const string &path, const string &waiting) {
    ProgressStep step(waiting);
    #ifdef _WIN32
        auto h = CreateFileA(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
        auto error = h == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
        if (h != INVALID_HANDLE_VALUE) {
            OVERLAPPED offset = {};
            if (LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &offset)) {
                handle = reinterpret_cast<intptr_t>(h);
                return;
            }
            error = GetLastError();
            CloseHandle(h);
        }
        throw CompileError { cat("cannot lock ", path, " (Windows error ", (unsigned)error, ")") };
    #else
        auto fd = open(path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0666);
        if (fd >= 0) {
            int result;
            do { result = flock(fd, LOCK_EX); } while (result < 0 && errno == EINTR);
            if (result == 0) {
                handle = fd;
                return;
            }
            auto error = errno;
            close(fd);
            errno = error;
        }
        throw CompileError { cat("cannot lock ", path, ": ", strerror(errno)) };
    #endif
}

FileLock::~FileLock() {
    #ifdef _WIN32
        CloseHandle(reinterpret_cast<HANDLE>(handle));
    #else
        close((int)handle);
    #endif
}

// The table's entry, as native.h's goose_symbols.c lays it out.
struct GooseSymbolEntry {
    const char *name;
    const void *addr;
};

bool LoadSharedSymbols(const string &path, vector<pair<string, const void *>> &out, string &err) {
    typedef const GooseSymbolEntry *(*TableFn)(void);
    TableFn table = nullptr;
    #ifdef _WIN32
        auto wide = MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, nullptr, 0);
        vector<wchar_t> wpath((size_t)wide + 1);
        MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, wpath.data(), wide);
        auto h = LoadLibraryW(wpath.data());
        if (!h) {
            err = cat("cannot load ", path, " (Windows error ", (unsigned)GetLastError(), ")");
            return false;
        }
        table = (TableFn)GetProcAddress(h, "goose_symbols");
    #else
        auto h = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
        if (!h) {
            auto why = dlerror();
            err = cat("cannot load ", path, ": ", why ? why : "unknown error");
            return false;
        }
        table = (TableFn)dlsym(h, "goose_symbols");
    #endif
    if (!table) {
        err = cat(path, " has no goose_symbols table");
        return false;
    }
    for (auto e = table(); e->name; e++) out.emplace_back(e->name, e->addr);
    return true;
}

string MacSdkPath() {
    string sdk;
    #ifdef __APPLE__
        // As TinyCC finds the SDK's libraries (tccmacho.c's
        // tcc_add_macos_sdkpath): the SDK xcode-select made active, which
        // libxcselect knows without running xcrun.
        if (auto xcs = dlopen("libxcselect.dylib", RTLD_GLOBAL | RTLD_LAZY)) {
            auto f = (int (*)(unsigned, char **))dlsym(xcs, "xcselect_host_sdk_path");
            char *path = nullptr;
            if (f) f(1, &path);
            if (path) {
                sdk = path;
                free(path);
            }
        }
    #endif
    return sdk;
}

string CommandLineText(const vector<string> &argv) {
    string s;
    for (auto &a : argv) {
        if (!s.empty()) s += ' ';
        if (!a.empty() && a.find_first_of(" \t\"'&|<>^();$`\\*?[") == string::npos) {
            s += a;
            continue;
        }
        // Backslashes stand unless they precede a quote (including the closing
        // one), where both Windows and POSIX command-line rules escape them.
        s += '"';
        size_t bs = 0;
        for (auto c : a) {
            if (c == '\\') {
                bs++;
                continue;
            }
            if (c == '"') s.append(bs * 2 + 1, '\\');
            else s.append(bs, '\\');
            bs = 0;
            s += c;
        }
        s.append(bs * 2, '\\');
        s += '"';
    }
    return s;
}

size_t ProcessPeakRssBytes() {
    #ifdef _WIN32
        PROCESS_MEMORY_COUNTERS pmc = {};
        pmc.cb = sizeof(pmc);
        if (K32GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc)))
            return (size_t)pmc.PeakWorkingSetSize;
        return 0;
    #else
        struct rusage ru = {};
        if (getrusage(RUSAGE_SELF, &ru) == 0 && ru.ru_maxrss > 0) {
            #ifdef __APPLE__
                return (size_t)ru.ru_maxrss;
            #else
                return (size_t)ru.ru_maxrss * 1024ULL;
            #endif
        }
        return 0;
    #endif
}

size_t ProcessCurrentRssBytes() {
    #ifdef _WIN32
        PROCESS_MEMORY_COUNTERS pmc = {};
        pmc.cb = sizeof(pmc);
        if (K32GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc)))
            return (size_t)pmc.WorkingSetSize;
        return 0;
    #elif defined(__linux__)
        if (FILE *f = fopen("/proc/self/statm", "rb")) {
            unsigned long long size_pages = 0, rss_pages = 0;
            int n = fscanf(f, "%llu %llu", &size_pages, &rss_pages);
            fclose(f);
            static const long ps = sysconf(_SC_PAGESIZE);
            if (n == 2 && ps > 0) return (size_t)((uint64_t)rss_pages * (uint64_t)ps);
        }
        return ProcessPeakRssBytes();
    #else
        return ProcessPeakRssBytes();
    #endif
}

size_t HostTotalRamBytes() {
    #ifdef _WIN32
        MEMORYSTATUSEX ms = {};
        ms.dwLength = sizeof(ms);
        if (GlobalMemoryStatusEx(&ms)) {
            uint64_t tot = (uint64_t)ms.ullTotalPhys;
            return tot > (uint64_t)SIZE_MAX ? SIZE_MAX : (size_t)tot;
        }
        return 0;
    #elif defined(__APPLE__)
        uint64_t mem = 0;
        size_t len = sizeof(mem);
        int mib[2] = { CTL_HW, HW_MEMSIZE };
        if (sysctl(mib, 2, &mem, &len, nullptr, 0) == 0 && mem > 0)
            return mem > (uint64_t)SIZE_MAX ? SIZE_MAX : (size_t)mem;
        return 0;
    #elif defined(_SC_PHYS_PAGES) && defined(_SC_PAGESIZE)
        long pages = sysconf(_SC_PHYS_PAGES);
        long ps = sysconf(_SC_PAGESIZE);
        if (pages > 0 && ps > 0) {
            uint64_t tot = (uint64_t)pages * (uint64_t)ps;
            return tot > (uint64_t)SIZE_MAX ? SIZE_MAX : (size_t)tot;
        }
        return 0;
    #else
        return 0;
    #endif
}

}  // namespace goose
