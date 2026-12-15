// Compact, self-contained C++ BLAKE3-256 (v1.0) for Goose comptime content addressing.
// Zero external dependencies; matches official BLAKE3-256 test vectors bit-for-bit.
#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace goose {

struct Blake3 {
    static constexpr uint32_t IV[8] = {
        0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
        0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u,
    };
    static constexpr uint8_t MSG_PERM[16] = { 2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8 };
    static constexpr uint32_t CHUNK_START = 1u << 0;
    static constexpr uint32_t CHUNK_END   = 1u << 1;
    static constexpr uint32_t PARENT      = 1u << 2;
    static constexpr uint32_t ROOT        = 1u << 3;

    static inline uint32_t RotR(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

    static inline uint32_t Load32(const uint8_t *p) {
        return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    }

    static inline void Store32(uint8_t *p, uint32_t v) {
        p[0] = (uint8_t)(v & 0xFFu);
        p[1] = (uint8_t)((v >> 8) & 0xFFu);
        p[2] = (uint8_t)((v >> 16) & 0xFFu);
        p[3] = (uint8_t)((v >> 24) & 0xFFu);
    }

    static inline void G(uint32_t s[16], int a, int b, int c, int d, uint32_t mx, uint32_t my) {
        s[a] = s[a] + s[b] + mx;
        s[d] = RotR(s[d] ^ s[a], 16);
        s[c] = s[c] + s[d];
        s[b] = RotR(s[b] ^ s[c], 12);
        s[a] = s[a] + s[b] + my;
        s[d] = RotR(s[d] ^ s[a], 8);
        s[c] = s[c] + s[d];
        s[b] = RotR(s[b] ^ s[c], 7);
    }

    static inline void Compress(const uint32_t cv[8], const uint8_t block[64],
                                uint32_t block_len, uint64_t counter, uint32_t flags,
                                uint32_t out[16]) {
        uint32_t m[16];
        for (int i = 0; i < 16; i++) m[i] = Load32(block + i * 4);
        uint32_t s[16] = {
            cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
            IV[0], IV[1], IV[2], IV[3],
            (uint32_t)counter, (uint32_t)(counter >> 32), block_len, flags
        };
        for (int r = 0; r < 7; r++) {
            G(s, 0, 4, 8, 12, m[0], m[1]);
            G(s, 1, 5, 9, 13, m[2], m[3]);
            G(s, 2, 6, 10, 14, m[4], m[5]);
            G(s, 3, 7, 11, 15, m[6], m[7]);
            G(s, 0, 5, 10, 15, m[8], m[9]);
            G(s, 1, 6, 11, 12, m[10], m[11]);
            G(s, 2, 7, 8, 13, m[12], m[13]);
            G(s, 3, 4, 9, 14, m[14], m[15]);
            if (r < 6) {
                uint32_t pm[16];
                for (int i = 0; i < 16; i++) pm[i] = m[MSG_PERM[i]];
                memcpy(m, pm, sizeof(m));
            }
        }
        for (int i = 0; i < 8; i++) {
            out[i] = s[i] ^ s[i + 8];
            out[i + 8] = s[i + 8] ^ cv[i];
        }
    }

    struct Output {
        uint32_t input_cv[8];
        uint8_t block[64];
        uint32_t block_len = 0;
        uint64_t counter = 0;
        uint32_t flags = 0;

        void ChainingValue(uint32_t out_cv[8]) const {
            uint32_t words[16];
            Compress(input_cv, block, block_len, counter, flags, words);
            memcpy(out_cv, words, 32);
        }
        void RootDigest(uint8_t out[32]) const {
            uint32_t words[16];
            Compress(input_cv, block, block_len, 0, flags | ROOT, words);
            for (int i = 0; i < 8; i++) Store32(out + i * 4, words[i]);
        }
    };

    uint32_t cv[8];
    uint64_t chunk_counter = 0;
    uint8_t buf[64];
    uint8_t buf_len = 0;
    uint8_t blocks_compressed = 0;
    uint32_t cv_stack[54][8];
    uint8_t cv_stack_len = 0;

    Blake3() { Reset(); }

    void Reset() {
        memcpy(cv, IV, sizeof(cv));
        chunk_counter = 0;
        memset(buf, 0, sizeof(buf));
        buf_len = 0;
        blocks_compressed = 0;
        cv_stack_len = 0;
    }

    static Output ParentOutput(const uint32_t left[8], const uint32_t right[8]) {
        Output o {};
        memcpy(o.input_cv, IV, 32);
        for (int i = 0; i < 8; i++) {
            Store32(o.block + i * 4, left[i]);
            Store32(o.block + 32 + i * 4, right[i]);
        }
        o.block_len = 64;
        o.counter = 0;
        o.flags = PARENT;
        return o;
    }

    Output ChunkOutput() const {
        Output o {};
        memcpy(o.input_cv, cv, 32);
        memcpy(o.block, buf, 64);
        if (buf_len < 64) memset(o.block + buf_len, 0, 64 - buf_len);
        o.block_len = buf_len;
        o.counter = chunk_counter;
        o.flags = (blocks_compressed == 0 ? CHUNK_START : 0u) | CHUNK_END;
        return o;
    }

    void PushChunkCV(uint32_t new_cv[8], uint64_t total_chunks) {
        while ((total_chunks & 1u) == 0 && cv_stack_len > 0) {
            auto po = ParentOutput(cv_stack[--cv_stack_len], new_cv);
            po.ChainingValue(new_cv);
            total_chunks >>= 1;
        }
        memcpy(cv_stack[cv_stack_len++], new_cv, 32);
    }

    void Update(const void *data, size_t len) {
        const uint8_t *p = (const uint8_t *)data;
        while (len > 0) {
            if ((size_t)blocks_compressed * 64 + buf_len == 1024) {
                uint32_t chunk_cv[8];
                ChunkOutput().ChainingValue(chunk_cv);
                uint64_t total_chunks = chunk_counter + 1;
                PushChunkCV(chunk_cv, total_chunks);
                memcpy(cv, IV, sizeof(cv));
                chunk_counter = total_chunks;
                buf_len = 0;
                blocks_compressed = 0;
            }
            if (buf_len == 64) {
                uint32_t words[16];
                uint32_t fl = blocks_compressed == 0 ? CHUNK_START : 0u;
                Compress(cv, buf, 64, chunk_counter, fl, words);
                memcpy(cv, words, 32);
                blocks_compressed++;
                buf_len = 0;
            }
            size_t want = 64 - buf_len;
            size_t take = len < want ? len : want;
            memcpy(buf + buf_len, p, take);
            buf_len = (uint8_t)(buf_len + take);
            p += take;
            len -= take;
        }
    }

    void Update(std::string_view sv) { Update(sv.data(), sv.size()); }
    void UpdateByte(uint8_t b) { Update(&b, 1); }
    void UpdateSep(std::string_view sv) { UpdateByte(0); Update(sv); }

    void Finalize(uint8_t out[32]) const {
        Output o = ChunkOutput();
        int remaining = cv_stack_len;
        while (remaining > 0) {
            uint32_t right[8];
            o.ChainingValue(right);
            o = ParentOutput(cv_stack[--remaining], right);
        }
        o.RootDigest(out);
    }

    std::string Hex() const {
        uint8_t dig[32];
        Finalize(dig);
        static const char hex[] = "0123456789abcdef";
        std::string s(64, '0');
        for (int i = 0; i < 32; i++) {
            s[i * 2] = hex[dig[i] >> 4];
            s[i * 2 + 1] = hex[dig[i] & 0xF];
        }
        return s;
    }

    static std::string HashHex(std::string_view sv) {
        Blake3 b;
        b.Update(sv);
        return b.Hex();
    }
};

}  // namespace goose
