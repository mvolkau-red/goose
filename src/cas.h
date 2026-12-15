// Goose compiler — unified atomic BLAKE3-256 Content-Addressed Storage (CAS).
// Unifies shard objects, Z3 proofs & LSP verdict badges, comptime/#check/#const_check/
// @expect outputs & native checker binaries, GPU PTX/GLSL/SPIR-V kernels, --audit digests,
// TLA+ caches, dev outputs, and cached scripts under `$GOOSE_HOME/cas/<aa>/<blake3>[.ext]`.
// Zero daemon/lock crashes; immutable atomic rename on NTFS & POSIX; HTTP/S3/GHA ready.
#pragma once

namespace goose::cas {

inline string NormalizeBase(string p) {
    for (auto &c : p) if (c == '\\') c = '/';
    while (p.size() > 1 && p.back() == '/') p.pop_back();
    return p;
}

inline string BaseDir() {
    if (auto c = getenv("GOOSE_CAS_DIR"); c && *c) return NormalizeBase(c);
    if (auto h = getenv("GOOSE_HOME"); h && *h) return cat(NormalizeBase(h), "/cas");
#ifdef _WIN32
    if (auto h = getenv("USERPROFILE"); h && *h) return cat(NormalizeBase(h), "/.goose/cas");
    if (auto h = getenv("HOME"); h && *h) return cat(NormalizeBase(h), "/.goose/cas");
#else
    if (auto h = getenv("HOME"); h && *h) return cat(NormalizeBase(h), "/.goose/cas");
    if (auto h = getenv("USERPROFILE"); h && *h) return cat(NormalizeBase(h), "/.goose/cas");
#endif
    return "./.goose/cas";
}

inline void FeedLenPrefixed(Blake3 &b3, string_view s) {
    uint64_t n = (uint64_t)s.size();
    uint8_t le[8];
    for (int i = 0; i < 8; i++) le[i] = (uint8_t)((n >> (i * 8)) & 0xFFu);
    b3.Update(le, 8);
    b3.Update(s);
}

inline string KeyHex(string_view domain, string_view payload) {
    Blake3 b3;
    b3.Update("cas.v2");
    FeedLenPrefixed(b3, domain);
    FeedLenPrefixed(b3, payload);
    return b3.Hex();
}

inline string KeyHex2(string_view domain, string_view a, string_view b) {
    Blake3 b3;
    b3.Update("cas.v2");
    FeedLenPrefixed(b3, domain);
    FeedLenPrefixed(b3, a);
    FeedLenPrefixed(b3, b);
    return b3.Hex();
}

inline string KeyHex3(string_view domain, string_view a, string_view b, string_view c) {
    Blake3 b3;
    b3.Update("cas.v2");
    FeedLenPrefixed(b3, domain);
    FeedLenPrefixed(b3, a);
    FeedLenPrefixed(b3, b);
    FeedLenPrefixed(b3, c);
    return b3.Hex();
}

inline string ObjectPath(string_view hex, string_view ext = "", string_view base_override = "") {
    string base = base_override.empty() ? BaseDir() : NormalizeBase(string(base_override));
    if (base.empty() || hex.size() < 2) return "";
    string p = cat(base, "/", hex.substr(0, 2), "/", hex);
    if (!ext.empty()) Append(p, ".", ext);
    return p;
}

inline string SubDir(string_view sub, string_view base_override = "") {
    string base = base_override.empty() ? BaseDir() : NormalizeBase(string(base_override));
    if (base.empty()) return "";
    return cat(base, "/", sub);
}

inline string CheckpointDir(string_view hex, string_view base_override = "") {
    string base = base_override.empty() ? BaseDir() : NormalizeBase(string(base_override));
    if (base.empty() || hex.size() < 2) return "";
    return cat(base, "/ckpt/", hex.substr(0, 2), "/", hex);
}

inline bool CasPathExists(const string &p) {
    std::error_code ec;
    return !p.empty() && filesystem::exists(filesystem::path(p), ec);
}

inline string TempPathFor(const string &dst, string_view suffix = ".tmp") {
    auto p = filesystem::path(dst);
    auto dir = p.parent_path().generic_string();
    auto stem = p.filename().generic_string();
    if (dir.empty()) dir = ".";
    return cat(dir, "/.", stem, ".", RandomHex16(), suffix);
}

// Atomically publishes `tmp` (in the same directory as `dst`) to immutable `dst`.
// Fast-paths concurrent identical-content publication on Windows (0 ms exit when `dst`
// already exists), and uses a 1..1024 ms AV retry budget when `dst` is brand new.
inline bool PublishFile(const string &tmp, const string &dst) {
    if (dst.empty()) return false;
    std::error_code ec;
    auto parent = filesystem::path(dst).parent_path();
    if (!parent.empty()) filesystem::create_directories(parent, ec);
    ec.clear();
#ifdef _WIN32
    for (int wait = 1;; wait *= 2) {
        filesystem::rename(filesystem::path(tmp), filesystem::path(dst), ec);
        if (!ec) return true;
        if (CasPathExists(dst)) {
            std::error_code remec;
            filesystem::remove(filesystem::path(tmp), remec);
            return true;
        }
        bool held = ec.category() == std::system_category() &&
                    (ec.value() == 5 || ec.value() == 32);
        if (held && wait <= 1024) {
            std::this_thread::sleep_for(std::chrono::milliseconds(wait));
            continue;
        }
        std::error_code remec;
        filesystem::remove(filesystem::path(tmp), remec);
        return false;
    }
#else
    filesystem::rename(filesystem::path(tmp), filesystem::path(dst), ec);
    if (!ec) return true;
    std::error_code remec;
    filesystem::remove(filesystem::path(tmp), remec);
    return CasPathExists(dst);
#endif
}

inline bool Exists(string_view hex, string_view ext = "", string_view base_override = "") {
    auto p = ObjectPath(hex, ext, base_override);
    return CasPathExists(p);
}

inline bool Get(string_view hex, string &out, string_view ext = "", string_view base_override = "") {
    auto p = ObjectPath(hex, ext, base_override);
    return !p.empty() && LoadFile(p, out);
}

inline bool Put(string_view hex, string_view bytes, string_view ext = "", string_view base_override = "") {
    auto dst = ObjectPath(hex, ext, base_override);
    if (dst.empty()) return false;
    if (CasPathExists(dst)) return true;   // Immutable CAS blob already present.
    std::error_code ec;
    auto parent = filesystem::path(dst).parent_path();
    if (!parent.empty()) filesystem::create_directories(parent, ec);
    auto tmp = TempPathFor(dst);
    auto f = fopen(tmp.c_str(), "wb");
    if (!f) return false;
    bool ok = bytes.empty() || fwrite(bytes.data(), 1, bytes.size(), f) == bytes.size();
    if (fclose(f) != 0 || !ok) {
        std::error_code remec;
        filesystem::remove(filesystem::path(tmp), remec);
        return false;
    }
    return PublishFile(tmp, dst);
}

// Writes mutable content atomically (always replaces existing file, e.g. merged verdict badges).
inline bool PutMutable(string_view hex, string_view bytes, string_view ext = "", string_view base_override = "") {
    auto dst = ObjectPath(hex, ext, base_override);
    if (dst.empty()) return false;
    std::error_code ec;
    auto parent = filesystem::path(dst).parent_path();
    if (!parent.empty()) filesystem::create_directories(parent, ec);
    auto tmp = TempPathFor(dst);
    auto f = fopen(tmp.c_str(), "wb");
    if (!f) return false;
    bool ok = bytes.empty() || fwrite(bytes.data(), 1, bytes.size(), f) == bytes.size();
    if (fclose(f) != 0 || !ok) {
        std::error_code remec;
        filesystem::remove(filesystem::path(tmp), remec);
        return false;
    }
    if (!RenamePath(tmp, dst)) return true;
    std::error_code remec;
    filesystem::remove(filesystem::path(tmp), remec);
    return false;
}

inline bool Z3CacheEnabled() {
    auto no = getenv("GOOSE_NO_Z3_CACHE");
    return !(no && *no && string_view(no) != "0");
}

// Serializes `<int_key>\t<badge>\n` verdict badge maps into CAS (with optional `#span <N>` header).
inline string SerializeBadgeMap(const map<int, string> &lines, int span = -1) {
    string body;
    if (span >= 0) Append(body, "#span ", span, "\n");
    for (auto &[ln, badge] : lines) Append(body, ln, "\t", badge, "\n");
    return body;
}

inline bool ParseStrictInt(string_view s, int &out) {
    if (s.empty() || s.size() > 11) return false;
    char buf[16];
    memcpy(buf, s.data(), s.size());
    buf[s.size()] = 0;
    char *endp = nullptr;
    long v = strtol(buf, &endp, 10);
    if (!endp || *endp != 0 || v < 0 || v > INT32_MAX) return false;
    out = (int)v;
    return true;
}

inline bool ParseBadgeMap(string_view text, map<int, string> &out, int *out_span = nullptr) {
    out.clear();
    if (out_span) *out_span = -1;
    size_t pos = 0;
    while (pos < text.size()) {
        auto eol = text.find('\n', pos);
        auto line_sv = text.substr(pos, (eol == string_view::npos ? text.size() : eol) - pos);
        while (!line_sv.empty() && line_sv.back() == '\r') line_sv.remove_suffix(1);
        if (line_sv.rfind("#span ", 0) == 0) {
            int sp = -1;
            if (ParseStrictInt(line_sv.substr(6), sp) && out_span) *out_span = sp;
        } else {
            auto tab = line_sv.find('\t');
            int ln = -1;
            if (tab != string_view::npos && tab > 0 && ParseStrictInt(line_sv.substr(0, tab), ln)) {
                string badge(line_sv.substr(tab + 1));
                while (!badge.empty() && badge.back() == ' ') badge.pop_back();
                if (!badge.empty()) MergeVerdictBadge(out, ln, badge);
            }
        }
        if (eol == string_view::npos) break;
        pos = eol + 1;
    }
    return !out.empty();
}

}  // namespace goose::cas
