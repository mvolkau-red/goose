// Goose compiler — project-wide utilities.
#pragma once

#include <random>
#include <stdexcept>

namespace goose {

// String building: small variadic append/cat helpers, no iostreams.
inline void CatOne(string &s, string_view v)   { s += v; }
inline void CatOne(string &s, const char *v)   { s += v; }
inline void CatOne(string &s, const string &v) { s += v; }
inline void CatOne(string &s, char v)          { s += v; }
inline void CatOne(string &s, bool v)          { s += v ? "true" : "false"; }
// Every other integer, whatever it is spelled as here: size_t is unsigned long
// on the LP64 systems and unsigned long long on Windows, so a fixed set of
// overloads leaves it ambiguous on one platform or the other.
template<typename T> requires (is_integral_v<T> && !is_same_v<T, char> && !is_same_v<T, bool>)
void CatOne(string &s, T v)                    { s += to_string(v); }
template<typename T> requires is_floating_point_v<T>
inline void CatFloat(string &s, T v) {
    // The spellings Goose programs print (§3.7), whatever the C library's.
    if (v != v) { s += "nan"; return; }
    if (std::isinf(v)) { s += v > 0 ? "inf" : "-inf"; return; }
    // The runtime's text (gs_fmt_f64 / gs_fmt_f32): the fewest significant digits
    // that read back as v and the nearest of those, which to_chars finds as well,
    // laid out as %g lays them out at a precision of max(15, digits): in
    // exponent form below 1e-4 or from that power of ten up, else
    // positionally, with .0 on a whole number.
    char buf[32];
    *to_chars(buf, buf + sizeof buf - 1, v, chars_format::scientific).ptr = 0;
    auto e = strchr(buf, 'e');
    string dig;
    for (auto p = buf; p != e; p++)
        if (*p != '-' && *p != '.') dig += *p;
    int n = (int)dig.size(), x = atoi(e + 1);
    if (x < -4 || x >= max(n, 15)) { s += buf; return; }
    if (buf[0] == '-') s += '-';
    if (x < 0) {
        s += "0.";
        s.append(-x - 1, '0');
        s += dig;
        return;
    }
    s += dig.substr(0, x + 1);
    if (n < x + 1) s.append(x + 1 - n, '0');
    s += '.';
    s += n > x + 1 ? dig.substr(x + 1) : "0";
}
inline void CatOne(string &s, double v) { CatFloat(s, v); }

template<typename... Ts> void Append(string &s, const Ts &...args) {
    (CatOne(s, args), ...);
}

template<typename... Ts> string cat(const Ts &...args) {
    string s;
    Append(s, args...);
    return s;
}

// The well-formed UTF-8 sequence at p, of the bytes before e, where they
// make one: shortest form, no surrogate, nothing past U+10FFFF. Empty for a
// byte that begins none.
inline string_view Utf8CharAt(const char *p, const char *e) {
    if (p >= e || !*p) return {};
    auto c = (uint8_t)*p;
    if (c < 0x80) return string_view(p, 1);
    size_t len = c >= 0xC2 && c < 0xE0 ? 2 : c >= 0xE0 && c < 0xF0 ? 3 : c >= 0xF0 && c < 0xF5 ? 4 : 0;
    if (!len || (size_t)(e - p) < len) return {};
    // The second byte's range is narrower after E0 and F0 (overlong forms),
    // ED (surrogates) and F4 (past U+10FFFF).
    auto lo = c == 0xE0 ? 0xA0 : c == 0xF0 ? 0x90 : 0x80;
    auto hi = c == 0xED ? 0x9F : c == 0xF4 ? 0x8F : 0xBF;
    if ((uint8_t)p[1] < lo || (uint8_t)p[1] > hi) return {};
    for (size_t i = 2; i < len; i++)
        if (((uint8_t)p[i] & 0xC0) != 0x80) return {};
    return string_view(p, len);
}

// Where a diagnostic is: a file of the program (an index in Ast::sources), the
// 1-based line and byte column it starts at, and where it ends, one past its
// last byte. A column of 0 is a line alone; an end on line 0 is unknown.
struct DiagLoc {
    int fileidx = -1;
    int line = 0, col = 0;
    int endline = 0, endcol = 0;
};

// A compile error or warning as data: what the text the compiler prints is
// made of (RenderDiagnostic), and what `--diagnostics json` prints instead.
struct Diagnostic {
    bool warning = false;
    DiagLoc where;
    string message;
    // The lines after the message, innermost first: the instantiation chain
    // and the const for expansions an error was reached through, each with
    // the place it names where it names one.
    struct Related { DiagLoc where; string message; };
    vector<Related> related;
    string text;                // As the terminal shows it.
};

// The text the terminal shows for d: `file:line: error: message` (the message
// alone where it has no file), the source line it is on where the file's
// text is given, under that a caret at its column, extended with `~` to its
// end where that is on the same line, and each related line indented after.
// The caret's indent has a byte per source byte, tabs kept, which is how
// the editor extension reads its column back.
inline string RenderDiagnostic(const Diagnostic &d, string_view filename, string_view source) {
    string s;
    auto &w = d.where;
    if (!filename.empty()) Append(s, filename, ":", w.line, ": ");
    Append(s, d.warning ? "warning: " : "error: ", d.message);
    if (!filename.empty() && w.line > 0 && source.data()) {
        auto p = source.data(), e = p + source.size();
        auto ln = 1;
        for (; p < e && ln < w.line; p++) if (*p == '\n') ln++;
        if (ln == w.line) {
            auto end = p;
            while (end < e && *end != '\n' && *end != '\r') end++;
            Append(s, "\n", string_view(p, (size_t)(end - p)));
            if (w.col > 0 && w.col - 1 <= end - p) {
                s += '\n';
                for (auto q = p; q < p + w.col - 1; q++) s += *q == '\t' ? '\t' : ' ';
                s += '^';
                if (w.endline == w.line && w.endcol > w.col + 1) {
                    auto rend = p + std::min<ptrdiff_t>(w.endcol - 1, end - p);
                    for (auto q = p + w.col; q < rend; q++)
                        if ((*q & 0xC0) != 0x80) s += '~';
                }
            }
        }
    }
    for (auto &r : d.related) Append(s, "\n  ", r.message);
    return s;
}

// Whether diagnostics printed on stderr are colored (StderrColor, --color).
inline bool stderrcolor = false;

// Diagnostic text as a terminal shows it in color: on each line that starts
// with a place and `error:` or `warning:`, the place in bold, the word in
// red or magenta and the message in bold; a caret line in green.
inline string ColorDiagnostics(string_view text) {
    const char *bold = "\x1b[1m", *red = "\x1b[1;31m", *magenta = "\x1b[1;35m",
               *green = "\x1b[1;32m", *reset = "\x1b[0m";
    string s;
    for (size_t pos = 0; pos <= text.size();) {
        auto e = text.find('\n', pos);
        if (e == string_view::npos) e = text.size();
        auto line = text.substr(pos, e - pos);
        auto kind = string_view();
        size_t at = string_view::npos;
        for (auto k : { string_view("error: "), string_view("warning: ") }) {
            auto p = line.find(k);
            // At the start, or after the place's `: `.
            if (p != string_view::npos && (p == 0 || (p >= 2 && line.substr(p - 2, 2) == ": ")) &&
                p < at) {
                at = p;
                kind = k;
            }
        }
        auto caret = line.find_first_not_of(" \t");
        if (at != string_view::npos) {
            if (at) Append(s, bold, line.substr(0, at), reset);
            Append(s, kind[0] == 'e' ? red : magenta, kind, reset, bold, line.substr(at + kind.size()), reset);
        } else if (caret != string_view::npos && line[caret] == '^' &&
                   line.find_first_not_of("^~", caret) == string_view::npos) {
            Append(s, line.substr(0, caret), green, line.substr(caret), reset);
        } else {
            s += line;
        }
        if (e < text.size()) s += '\n';
        pos = e + 1;
    }
    return s;
}

// Prints diagnostic text on stderr, with a line break, colored where it is
// to be.
inline void PrintDiagnosticText(string_view text) {
    auto s = stderrcolor ? ColorDiagnostics(text) : string(text);
    fprintf(stderr, "%s\n", s.c_str());
}

// Thrown by the parser and the checker where Ast::cancel is set: the analysis
// a language server abandons for a newer one. Not a CompileError, so no
// tentative parse or recovery takes it for an error of the program.
struct Cancelled {};

// Thrown by the checker where a check cannot go on and has nothing to report
// that was not reported already: the rest of a body the parser lost a
// statement of (Block::brokenat, Dot::incomplete), or a call that would reuse
// a specialization whose check failed (FnSpec::failed). The body or root
// being checked ends there as it does on a CompileError, with no diagnostic.
struct Abandoned {};

// Compile errors (in the program being compiled) throw their text, caught in
// main, with the same as data where the error has a place in the program
// (bounds-check-free functions report every check kept at once; a driver's
// error, such as a file that cannot be opened, has none). The parser and the
// checker go on past errors where they can (Ast::Report); what is thrown
// ended the compile.
struct CompileError {
    string msg;
    vector<Diagnostic> diags;
};

// The native stack. The typechecker recurses once per function on the
// compile-time call path, which is as long as the program makes it, so the
// driver runs the passes on a thread with a stack of known size
// (RunOnCompilerStack in main.cpp) and sets this floor some headroom above its
// end: below it, a check reports the program as too deep rather than let the
// stack overflow. Zero on any other thread, which nothing checks.
inline thread_local uintptr_t stackfloor = 0;

inline uintptr_t StackPointer() {
    // The frame's address rather than a local's, which a sanitizer may move
    // to a stack of its own.
    #ifdef _MSC_VER
        return (uintptr_t)_AddressOfReturnAddress();
    #else
        return (uintptr_t)__builtin_frame_address(0);
    #endif
}

inline bool StackLow() { return StackPointer() < stackfloor; }

// Reads a whole file; the returned string's c_str() gives the lexer its 0 terminator.
// It reads to the end rather than the length a seek reports: a directory
// opens on POSIX systems, with no such length, and fails to read (EISDIR).
inline bool LoadFile(const string &path, string &dest) {
    auto f = fopen(path.c_str(), "rb");
    if (!f) return false;
    dest.clear();
    for (size_t got = 0;;) {
        dest.resize(std::max<size_t>(got * 2, 1 << 16));
        got += fread(dest.data() + got, 1, dest.size() - got, f);
        if (got < dest.size()) {
            dest.resize(got);
            break;
        }
    }
    auto ok = !ferror(f);
    fclose(f);
    return ok;
}

// A path's file name without its directory and extension.
inline string PathStem(const string &path) {
    auto base = path.substr(path.find_last_of("/\\") + 1);
    auto dot = base.find_last_of('.');
    return dot == string::npos ? base : base.substr(0, dot);
}

// A Goose source file, without the UTF-8 byte-order mark many Windows
// editors write at its start (spec §2).
inline void StripBom(string &s) {
    if (s.compare(0, 3, "\xEF\xBB\xBF") == 0) s.erase(0, 3);
}
inline bool LoadSource(const string &path, string &dest) {
    if (!LoadFile(path, dest)) return false;
    StripBom(dest);
    return true;
}

// Where a file's text comes from before the disk: the text for the path, or
// null for the disk's. The dump `--roundtrip` parses again is served this
// way, as an editor's unsaved buffers would be.
// Renames `from` to `to`. On Windows an antivirus or indexing pass can briefly
// hold a file just written, so access/sharing errors are retried.
inline std::error_code RenamePath(const string &from, const string &to) {
    std::error_code ec;
    #ifdef _WIN32
        for (int wait = 1;; wait *= 2) {
            filesystem::rename(filesystem::path(from), filesystem::path(to), ec);
            auto held = ec.category() == std::system_category() &&
                        (ec.value() == 5 || ec.value() == 32);
            if (held && wait <= 1024) {
                std::this_thread::sleep_for(std::chrono::milliseconds(wait));
                continue;
            }
            return ec;
        }
    #else
        filesystem::rename(filesystem::path(from), filesystem::path(to), ec);
        return ec;
    #endif
}

// A buffered write may fail only when the file is closed.
inline bool WriteFileChecked(const string &path, const string &text) {
    auto f = fopen(path.c_str(), "wb");
    if (!f) return false;
    auto ok = fwrite(text.data(), 1, text.size(), f) == text.size();
    return fclose(f) == 0 && ok;   // A full disk is a failure, not a short file.
}

// Writes `text` to `path`, creating parent directories as needed. False on failure.
inline bool WriteFileMakingDirs(const string &path, const string &text) {
    std::error_code ec;
    filesystem::create_directories(filesystem::path(path).parent_path(), ec);
    return WriteFileChecked(path, text);
}

inline string Hex64(uint64_t v) {
    char buf[17];
    snprintf(buf, sizeof buf, "%016llx", (unsigned long long)v);
    return buf;
}

inline string RandomHex16() {
    return Hex64((uint64_t)std::random_device{}() << 32 | std::random_device{}());
}

// Writes `text` to `path` whole or not at all through a random sibling temp + atomic rename.
inline bool WriteFileAtomic(const string &path, const string &text) {
    auto tmp = cat(path, ".", RandomHex16(), ".tmp");
    if (WriteFileMakingDirs(tmp, text) && !RenamePath(tmp, path)) return true;
    std::error_code ec;
    filesystem::remove(filesystem::path(tmp), ec);
    return false;
}

// 128-bit FNV-1a-style content hash (two independent 64-bit lanes) for cache keys.
inline string Hex16(string_view a, string_view b = "", string_view c = "") {
    auto mix = [](uint64_t h, string_view s) {
        for (auto ch : s) h = (h ^ (uint8_t)ch) * 1099511628211ull;
        return (h ^ 0xFFull) * 1099511628211ull;
    };
    uint64_t h1 = mix(mix(mix(14695981039346656037ull, a), b), c);
    uint64_t h2 = mix(mix(mix(1099511628211ull ^ 0x9e3779b97f4a7c15ull, c), a), b);
    char buf[33];
    snprintf(buf, sizeof buf, "%016llx%016llx", (unsigned long long)h1, (unsigned long long)h2);
    return buf;
}

// Shared Z3 cache root directory (`GOOSE_HOME/build/z3cache`, `~/.goose/build/z3cache`).
inline string Z3CacheBaseDir() {
    if (auto no = getenv("GOOSE_NO_Z3_CACHE"); no && *no && string_view(no) != "0") return "";
    if (auto h = getenv("GOOSE_HOME"); h && *h) return cat(h, "/build/z3cache");
    if (auto h = getenv("HOME"); h && *h) return cat(h, "/.goose/build/z3cache");
    if (auto h = getenv("USERPROFILE"); h && *h) return cat(h, "/.goose/build/z3cache");
    return "";
}

// Per-source-file cached verdict badge path shared between z3prove.h (writer) and lsp_features.h (reader).
inline string Z3VerdictCachePath(const string &filepath) {
    auto base = Z3CacheBaseDir();
    if (base.empty() || filepath.empty()) return "";
    std::error_code ec;
    auto norm = filesystem::weakly_canonical(filesystem::path(filepath), ec).generic_string();
    if (ec || norm.empty()) norm = filesystem::path(filepath).lexically_normal().generic_string();
#ifdef _WIN32
    for (auto &ch : norm) ch = (char)tolower((unsigned char)ch);
#endif
    return cat(base, "/verdicts/", Hex16(norm), ".txt");
}

// Sanitizes a badge label (no control bytes / tabs / newlines / DEL) and appends it deduplicated.
inline void MergeVerdictBadge(map<int, string> &lines, int ln, string_view raw) {
    string clean;
    clean.reserve(raw.size());
    for (unsigned char c : raw) clean.push_back((c < 0x20 || c == 0x7F) ? ' ' : (char)c);
    while (!clean.empty() && clean.back() == ' ') clean.pop_back();
    size_t lead = 0;
    while (lead < clean.size() && clean[lead] == ' ') lead++;
    if (lead > 0) clean.erase(0, lead);
    if (clean.empty()) return;
    auto &slot = lines[ln];
    if (slot.empty()) slot = std::move(clean);
    else if (slot.find(clean) == string::npos) Append(slot, " · ", clean);
}

inline void WriteVerdictBadgeFile(const string &src_path, const string &src_text,
                                  const map<int, string> &lines) {
    auto path = Z3VerdictCachePath(src_path);
    if (path.empty()) return;
    if (lines.empty()) {
        std::error_code ec;
        filesystem::remove(filesystem::path(path), ec);
        return;
    }
    string body = cat("#hash ", Hex16(src_text), "\n");
    for (auto &[ln, badge] : lines) Append(body, ln, "\t", badge, "\n");
    WriteFileAtomic(path, body);
}

using SourceProvider = function<const string *(const string &path)>;

// 8-byte lazily-allocated vector for cold AST fields (saves 16B/field vs std::vector).
template<typename T> struct LazyVec {
    vector<T> *p = nullptr;
    LazyVec() = default;
    ~LazyVec() { delete p; }
    LazyVec(const LazyVec &o) : p(o.p && !o.p->empty() ? new vector<T>(*o.p) : nullptr) {}
    LazyVec &operator=(const LazyVec &o) {
        if (this == &o) return *this;
        if (!o.p || o.p->empty()) { delete p; p = nullptr; }
        else if (p) *p = *o.p;
        else p = new vector<T>(*o.p);
        return *this;
    }
    LazyVec(LazyVec &&o) noexcept : p(o.p) { o.p = nullptr; }
    LazyVec &operator=(LazyVec &&o) noexcept { std::swap(p, o.p); return *this; }
    LazyVec &operator=(vector<T> &&o) {
        if (&o == p) return *this;
        if (o.empty()) { delete p; p = nullptr; }
        else if (p) *p = std::move(o);
        else p = new vector<T>(std::move(o));
        return *this;
    }
    LazyVec &operator=(const vector<T> &o) {
        if (&o == p) return *this;
        if (o.empty()) { delete p; p = nullptr; }
        else if (p) *p = o;
        else p = new vector<T>(o);
        return *this;
    }
    bool empty() const { return !p || p->empty(); }
    size_t size() const { return p ? p->size() : 0; }
    void clear() { if (p) p->clear(); }
    void push_back(const T &v) { if (!p) p = new vector<T>(); p->push_back(v); }
    void push_back(T &&v) { if (!p) p = new vector<T>(); p->push_back(std::move(v)); }
    const T *begin() const { return p ? p->data() : nullptr; }
    const T *end() const { return p ? p->data() + p->size() : nullptr; }
    T *begin() { return p ? p->data() : nullptr; }
    T *end() { return p ? p->data() + p->size() : nullptr; }
    const T &operator[](size_t i) const { return (*p)[i]; }
    T &operator[](size_t i) { return (*p)[i]; }
    const T &at(size_t i) const { if (!p) throw std::out_of_range("LazyVec::at"); return p->at(i); }
    T &at(size_t i) { if (!p) throw std::out_of_range("LazyVec::at"); return p->at(i); }
    static const vector<T> &EmptyVec() { static const vector<T> e; return e; }
    operator const vector<T> &() const { return p ? *p : EmptyVec(); }
};

}  // namespace goose
