// Compact, self-contained C++ BLAKE3-256 (v1.0) for Goose comptime content addressing.
// Zero external dependencies; matches official BLAKE3-256 test vectors bit-for-bit.
#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#if (defined(__x86_64__) || defined(_M_X64)) && !defined(_M_ARM64EC)
#include <immintrin.h>
#ifdef _MSC_VER
#include <intrin.h>
#endif
#define GS_BLAKE3_X86_AVX2 1
#else
#define GS_BLAKE3_X86_AVX2 0
#endif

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

#if GS_BLAKE3_X86_AVX2
    static inline bool HasAvx2() {
        static const bool cached = []() -> bool {
#if defined(__AVX2__)
            return true;
#elif defined(_MSC_VER)
            int regs[4] = { 0, 0, 0, 0 };
            __cpuidex(regs, 0, 0);
            if (regs[0] < 7) return false;
            __cpuidex(regs, 1, 0);
            // Require OSXSAVE (ECX bit 27) + AVX (ECX bit 28) and OS-enabled XMM/YMM state (XCR0[2:1] == 0b11).
            if ((regs[2] & ((1 << 27) | (1 << 28))) != ((1 << 27) | (1 << 28))) return false;
            if ((_xgetbv(0) & 0x6) != 0x6) return false;
            __cpuidex(regs, 7, 0);
            return (regs[1] & (1 << 5)) != 0;
#elif defined(__GNUC__) || defined(__clang__)
            return __builtin_cpu_supports("avx2") != 0;
#else
            return false;
#endif
        }();
        return cached;
    }

#if defined(__GNUC__) || defined(__clang__)
    __attribute__((target("avx2")))
#endif
    static inline __m256i RotR8x(__m256i x, int n) {
        return _mm256_or_si256(_mm256_srli_epi32(x, n), _mm256_slli_epi32(x, 32 - n));
    }

#if defined(__GNUC__) || defined(__clang__)
    __attribute__((target("avx2")))
#endif
    static inline void G8x(__m256i &a, __m256i &b, __m256i &c, __m256i &d, __m256i mx, __m256i my) {
        a = _mm256_add_epi32(_mm256_add_epi32(a, b), mx);
        d = RotR8x(_mm256_xor_si256(d, a), 16);
        c = _mm256_add_epi32(c, d);
        b = RotR8x(_mm256_xor_si256(b, c), 12);
        a = _mm256_add_epi32(_mm256_add_epi32(a, b), my);
        d = RotR8x(_mm256_xor_si256(d, a), 8);
        c = _mm256_add_epi32(c, d);
        b = RotR8x(_mm256_xor_si256(b, c), 7);
    }

#if defined(_MSC_VER) && !defined(__clang__)
    __declspec(noinline)
#elif defined(__GNUC__) || defined(__clang__)
    __attribute__((noinline, target("avx2")))
#endif
    static void Hash8ChunksAvx2(const uint8_t *p, uint64_t base_counter, uint32_t out_cvs[8][8]) {
        __m256i cvv[8];
        for (int i = 0; i < 8; i++) cvv[i] = _mm256_set1_epi32((int)IV[i]);
        uint32_t tlo[8], thi[8];
        for (int l = 0; l < 8; l++) {
            uint64_t c = base_counter + (uint64_t)l;
            tlo[l] = (uint32_t)c;
            thi[l] = (uint32_t)(c >> 32);
        }
        __m256i vtlo = _mm256_loadu_si256((const __m256i *)tlo);
        __m256i vthi = _mm256_loadu_si256((const __m256i *)thi);
        __m256i vlen = _mm256_set1_epi32(64);
        __m256i iv0 = _mm256_set1_epi32((int)IV[0]);
        __m256i iv1 = _mm256_set1_epi32((int)IV[1]);
        __m256i iv2 = _mm256_set1_epi32((int)IV[2]);
        __m256i iv3 = _mm256_set1_epi32((int)IV[3]);
        static constexpr uint8_t kSched[7][16] = {
            { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
            { 2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8 },
            { 3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1 },
            { 10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6 },
            { 12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4 },
            { 9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7 },
            { 11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13 },
        };
        for (int blk = 0; blk < 16; blk++) {
            uint32_t mw[16][8];
            const size_t boff = (size_t)blk * 64;
            for (int l = 0; l < 8; l++) {
                const uint8_t *bp = p + (size_t)l * 1024 + boff;
                for (int w = 0; w < 16; w++) mw[w][l] = Load32(bp + (size_t)w * 4);
            }
            __m256i m[16];
            for (int w = 0; w < 16; w++) m[w] = _mm256_loadu_si256((const __m256i *)mw[w]);
            __m256i s[16] = {
                cvv[0], cvv[1], cvv[2], cvv[3], cvv[4], cvv[5], cvv[6], cvv[7],
                iv0, iv1, iv2, iv3, vtlo, vthi, vlen,
                _mm256_set1_epi32((int)((blk == 0 ? CHUNK_START : 0u) | (blk == 15 ? CHUNK_END : 0u)))
            };
            for (int r = 0; r < 7; r++) {
                const uint8_t *sc = kSched[r];
                G8x(s[0], s[4], s[8],  s[12], m[sc[0]],  m[sc[1]]);
                G8x(s[1], s[5], s[9],  s[13], m[sc[2]],  m[sc[3]]);
                G8x(s[2], s[6], s[10], s[14], m[sc[4]],  m[sc[5]]);
                G8x(s[3], s[7], s[11], s[15], m[sc[6]],  m[sc[7]]);
                G8x(s[0], s[5], s[10], s[15], m[sc[8]],  m[sc[9]]);
                G8x(s[1], s[6], s[11], s[12], m[sc[10]], m[sc[11]]);
                G8x(s[2], s[7], s[8],  s[13], m[sc[12]], m[sc[13]]);
                G8x(s[3], s[4], s[9],  s[14], m[sc[14]], m[sc[15]]);
            }
            for (int i = 0; i < 8; i++) cvv[i] = _mm256_xor_si256(s[i], s[i + 8]);
        }
        uint32_t tmp[8][8];
        for (int i = 0; i < 8; i++) _mm256_storeu_si256((__m256i *)tmp[i], cvv[i]);
        _mm256_zeroupper();
        for (int l = 0; l < 8; l++)
            for (int w = 0; w < 8; w++) out_cvs[l][w] = tmp[w][l];
    }
#endif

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
            if (buf_len == 0 && blocks_compressed == 0 && len >= 8192) {
#if GS_BLAKE3_X86_AVX2
                if (HasAvx2()) {
                    uint32_t cvs[8][8];
                    Hash8ChunksAvx2(p, chunk_counter, cvs);
                    int n_push = (len > 8192) ? 8 : 7;
                    for (int l = 0; l < n_push; l++) {
                        uint64_t total_chunks = chunk_counter + 1;
                        PushChunkCV(cvs[l], total_chunks);
                        chunk_counter = total_chunks;
                    }
                    size_t adv = (size_t)n_push * 1024;
                    p += adv;
                    len -= adv;
                    continue;
                }
#endif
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
