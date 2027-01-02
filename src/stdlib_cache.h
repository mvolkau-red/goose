// Goose compiler — Stage 36A Immutable Stdlib Bytes + BLAKE3 + Token Cache.
// NEVER shares mutable `Ast::BumpArena` across compiles or `#run` invocations;
// caches only immutable `(shared_ptr<const string> bytes, blake3_hex, CachedToken[])`
// validated by `(mtime, size)` so cold `#run` skips stdlib disk reads, BOM stripping,
// BLAKE3 hashing, and character-by-character re-lexing!
#pragma once

namespace goose {

struct CachedStdlibFile {
    shared_ptr<const string> bytes;
    string blake3_hex;
    shared_ptr<const vector<CachedToken>> tokens;
    shared_ptr<const vector<string>> svals;
    int64_t mtime_ns = 0;
    uint64_t fsize = 0;
};

class StdlibFileCache {
    struct EntrySlot {
        shared_ptr<const CachedStdlibFile> file;
        uint32_t uses = 0;
    };
    mutex mu;
    unordered_map<string, EntrySlot> entries;

    static bool StatFile(const string &path, int64_t &mtime_ns, uint64_t &fsize) {
        std::error_code ec;
        auto p = filesystem::path(path);
        auto sz = filesystem::file_size(p, ec);
        if (ec) return false;
        auto mt = filesystem::last_write_time(p, ec);
        if (ec) return false;
        fsize = (uint64_t)sz;
        mtime_ns = (int64_t)mt.time_since_epoch().count();
        return true;
    }

    static void PopulateTokens(const string &path, CachedStdlibFile &entry) {
        auto &raw = entry.bytes;
        if (!raw || raw->size() >= (size_t)UINT32_MAX) return;
        auto toks = make_shared<vector<CachedToken>>();
        auto svals = make_shared<vector<string>>();
        toks->reserve(raw->size() / 4 + 16);
        try {
            const char *base = raw->c_str();
            const char *end = base + raw->size();
            Lexer lx(path, base, 0, end);
            for (;;) {
                CachedToken ct {};
                ct.tok = lx.tok;
                ct.attr_off = lx.attr.data() ? (uint32_t)(lx.attr.data() - base) : 0;
                ct.attr_len = (uint32_t)lx.attr.size();
                ct.doc_off = lx.doc.data() ? (uint32_t)(lx.doc.data() - base) : 0;
                ct.doc_len = (uint32_t)lx.doc.size();
                ct.p_off = (uint32_t)(lx.p - base);
                ct.linestart_off = (uint32_t)(lx.linestart - base);
                ct.toklinestart_off = lx.toklinestart ? (uint32_t)(lx.toklinestart - base) : 0;
                ct.prevend_off = lx.prevend ? (uint32_t)(lx.prevend - base) : 0;
                ct.prevendlinestart_off = lx.prevendlinestart ? (uint32_t)(lx.prevendlinestart - base) : 0;
                ct.prevtokstart_off = lx.prevtokstart ? (uint32_t)(lx.prevtokstart - base) : 0;
                ct.stag_off = lx.stag.data() ? (uint32_t)(lx.stag.data() - base) : 0;
                ct.stag_len = (uint32_t)lx.stag.size();
                ct.line = lx.line;
                ct.tokline = lx.tokline;
                ct.prevendline = lx.prevendline;
                ct.curlies = lx.curlies;
                ct.ival = lx.ival;
                ct.fval = lx.fval;
                ct.flags = (lx.iuns ? 1 : 0) | (lx.smultiline ? 2 : 0);
                if (lx.tok == T_STRLIT || lx.tok == T_TAGSTR) {
                    ct.sval_idx = (int32_t)svals->size();
                    svals->push_back(lx.sval);
                } else {
                    ct.sval_idx = -1;
                }
                toks->push_back(ct);
                if (lx.tok == T_EOF) break;
                lx.Next();
            }
            entry.tokens = toks;
            entry.svals = svals;
        } catch (...) {
            entry.tokens.reset();
            entry.svals.reset();
        }
    }

public:
    static StdlibFileCache &Instance() {
        static StdlibFileCache inst;
        return inst;
    }

    // Lazy-only immutable token cache (`53B-COMP-PERF`): single-shot CLI parses read raw UTF-8
    // directly (avoiding ~38 MB of 96-byte `CachedToken` allocations); token arrays are populated
    // lazily on the 2nd+ parse (`#run`, LSP, `dev`, `--multi-test`). `uses` lives in `EntrySlot`
    // under `mu` so `CachedStdlibFile` stays 100% immutable across parallel parse threads.
    shared_ptr<const CachedStdlibFile> Get(const string &path, bool want_tokens = false) {
        int64_t mt = 0;
        uint64_t sz = 0;
        if (!StatFile(path, mt, sz)) return nullptr;
        shared_ptr<const CachedStdlibFile> hit;
        bool need_upgrade = false;
        {
            lock_guard<mutex> lk(mu);
            auto it = entries.find(path);
            if (it != entries.end() && it->second.file->mtime_ns == mt && it->second.file->fsize == sz) {
                hit = it->second.file;
                it->second.uses++;
                if (want_tokens && !hit->tokens && it->second.uses >= 2) need_upgrade = true;
            }
        }
        if (hit) {
            if (!need_upgrade) return hit;
            auto upgraded = make_shared<CachedStdlibFile>(*hit);
            PopulateTokens(path, *upgraded);
            lock_guard<mutex> lk(mu);
            auto &slot = entries[path];
            if (!slot.file || (slot.file->mtime_ns == mt && slot.file->fsize == sz && !slot.file->tokens))
                slot.file = upgraded;
            return slot.file;
        }
        auto raw = make_shared<string>();
        if (!LoadSource(path, *raw)) return nullptr;
        auto entry = make_shared<CachedStdlibFile>();
        entry->bytes = raw;
        entry->blake3_hex = Blake3::HashHex(*raw);
        entry->mtime_ns = mt;
        entry->fsize = sz;
        lock_guard<mutex> lk(mu);
        entries[path] = EntrySlot { entry, 1 };
        return entry;
    }
};

}  // namespace goose
