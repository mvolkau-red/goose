// Lemire-technique baselines for docs/design/research_lemire.md, against
// lemire_bench.goose (same data files, same xorshift/splitmix streams).
// Usage: lemire_bench gen DIR      writes ints.txt floats.txt prices.txt ascii.txt mixed.txt
//        lemire_bench run DIR      ns per item (rand, parse) or GB/s (utf8), best of 5
// g++ -O2 -std=c++20 lemire_bench.cpp -o lemire_bench_cpp
// libstdc++ (gcc >= 12) implements from_chars(double) with fast_float's algorithm.
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

static uint64_t xs(uint64_t x) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; return x; }
static double cpu() { return clock() * 1000.0 / CLOCKS_PER_SEC; }  // ms

struct rng { uint64_t s; };
static uint64_t rand_u64(rng &r) {  // splitmix64, as std.goose
    r.s += 11400714819323198485ull;
    uint64_t z = r.s;
    z = (z ^ (z >> 30)) * 13787848793156543929ull;
    z = (z ^ (z >> 27)) * 10723151780598845931ull;
    return z ^ (z >> 31);
}
static uint64_t rand_mod(rng &r, uint64_t m) {  // std.goose rand_int today
    uint64_t x = rand_u64(r);
    if (x < m) { uint64_t t = (0 - m) % m; while (x < t) x = rand_u64(r); }
    return x % m;
}
static uint64_t rand_lemire(rng &r, uint64_t n) {  // nearly divisionless, 64-bit
    unsigned __int128 m = (unsigned __int128)rand_u64(r) * n;
    uint64_t l = (uint64_t)m;
    if (l < n) {
        uint64_t t = (0 - n) % n;
        while (l < t) { m = (unsigned __int128)rand_u64(r) * n; l = (uint64_t)m; }
    }
    return (uint64_t)(m >> 64);
}

static std::string slurp(const std::string &p) {
    FILE *f = fopen(p.c_str(), "rb"); if (!f) { perror(p.c_str()); exit(1); }
    std::string s; char buf[1 << 16]; size_t k;
    while ((k = fread(buf, 1, sizeof buf, f)) > 0) s.append(buf, k);
    fclose(f); return s;
}
static void spit(const std::string &p, const std::string &s) {
    FILE *f = fopen(p.c_str(), "wb"); fwrite(s.data(), 1, s.size(), f); fclose(f);
}

// Validating UTF-8 scan: 16 ASCII bytes per step by word tests, else one
// sequence by Unicode Table 3-7 (same as lemire_bench.goose valid_utf8).
static bool valid_utf8(const uint8_t *s, size_t n) {
    size_t i = 0;
    for (;;) {
        while (i + 16 <= n) {
            uint64_t a, b; memcpy(&a, s + i, 8); memcpy(&b, s + i + 8, 8);
            if ((a | b) & 0x8080808080808080ull) break;
            i += 16;
        }
        if (i >= n) return true;
        uint8_t c = s[i];
        if (c < 0x80) { i++; continue; }
        int k; uint8_t lo = 0x80, hi = 0xBF;
        if (c >= 0xC2 && c <= 0xDF) k = 2;
        else if (c >= 0xE0 && c <= 0xEF) { k = 3; if (c == 0xE0) lo = 0xA0; else if (c == 0xED) hi = 0x9F; }
        else if (c >= 0xF0 && c <= 0xF4) { k = 4; if (c == 0xF0) lo = 0x90; else if (c == 0xF4) hi = 0x8F; }
        else return false;
        if (i + k > n) return false;
        if (s[i + 1] < lo || s[i + 1] > hi) return false;
        for (int j = 2; j < k; j++) if (s[i + j] < 0x80 || s[i + j] > 0xBF) return false;
        i += k;
    }
}

// With -DLEMIRE_LIB there is no main: lemire_bench.goose links these C
// baselines and times both sides in one process, interleaved (under a loaded
// WSL VM steal time counts as CPU time, and separate runs drift 2x).
typedef struct { uint8_t *data; int64_t len; } sl_u8;  // Goose's u8[:]
extern "C" int64_t cpp_from_chars_i64(sl_u8 s) {
    int64_t v = 0; std::from_chars((const char *)s.data, (const char *)s.data + s.len, v); return v;
}
extern "C" double cpp_from_chars_f64(sl_u8 s) {
    double v = 0; std::from_chars((const char *)s.data, (const char *)s.data + s.len, v); return v;
}
extern "C" double cpp_strtod(sl_u8 s) { return strtod((const char *)s.data, nullptr); }  // stops at '\n'
extern "C" bool cpp_valid_utf8(sl_u8 s) { return valid_utf8(s.data, (size_t)s.len); }
extern "C" uint64_t cpp_rand_mod_sum(uint64_t n, int64_t k) { rng r{42}; uint64_t c = 0; while (k-- > 0) c += rand_mod(r, n); return c; }
extern "C" uint64_t cpp_rand_lemire_sum(uint64_t n, int64_t k) { rng r{42}; uint64_t c = 0; while (k-- > 0) c += rand_lemire(r, n); return c; }

#ifndef LEMIRE_LIB
int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: lemire_bench gen|run DIR\n"); return 2; }
    std::string mode = argv[1], dir = std::string(argv[2]) + "/";
    const int N = 1000000;
    if (mode == "gen") {
        uint64_t s = 0x9E3779B97F4A7C15ull;
        std::string ints, floats, prices, ascii, mixed;
        char b[64];
        for (int i = 0; i < N; i++) {
            s = xs(s);
            int64_t v = (int64_t)(s >> (s % 62));             // 1..19 digits
            if (s & 1) v = -v;
            ints.append(b, std::to_chars(b, b + 64, v).ptr - b); ints += '\n';
            double d = (double)(xs(s) >> 11) * 0x1p-53 * 1e6;  // shortest form, ~16-17 digits
            floats.append(b, std::to_chars(b, b + 64, d).ptr - b); floats += '\n';
            snprintf(b, sizeof b, "%llu.%02llu", (unsigned long long)(s % 100000), (unsigned long long)((s >> 20) % 100));
            prices += b; prices += '\n';
        }
        const char *words[] = {"lorem ", "ipsum ", "dolor ", "sit ", "amet, ", "consectetur ", "adipiscing ", "elit.\n"};
        const char *uw[] = {"caf\xC3\xA9 ", "\xE2\x82\xAC" "12 ", "na\xC3\xAFve ", "\xD0\xBF\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82 ", "\xF0\x9F\x99\x82 ", "plain ", "text ", "\xE6\x97\xA5\xE6\x9C\xAC\n"};
        while (ascii.size() < (16u << 20)) { s = xs(s); ascii += words[s & 7]; mixed += uw[s & 7]; }
        spit(dir + "ints.txt", ints); spit(dir + "floats.txt", floats); spit(dir + "prices.txt", prices);
        spit(dir + "ascii.txt", ascii); spit(dir + "mixed.txt", mixed);
        return 0;
    }
    uint64_t check = 0;
    auto best = [&](const char *label, double per, auto &&body) {
        double b = 1e18;
        for (int rep = 0; rep < 5; rep++) { double t = cpu(); body(); double ms = cpu() - t; if (ms < b) b = ms; }
        printf("%-28s %8.2f\n", label, b * 1e6 / per);
    };
    // rand: 10M draws per range size
    const int R = 10000000;
    uint64_t sizes[] = {6, 1000, 1000003, 3000000000000000000ull};
    for (uint64_t n : sizes) {
        char l[64];
        snprintf(l, sizeof l, "rand %% n=%llu ns", (unsigned long long)n);
        best(l, R, [&] { rng r{42}; for (int i = 0; i < R; i++) check += rand_mod(r, n); });
        snprintf(l, sizeof l, "rand lemire n=%llu ns", (unsigned long long)n);
        best(l, R, [&] { rng r{42}; for (int i = 0; i < R; i++) check += rand_lemire(r, n); });
    }
    // parse: one value per line
    auto lines = [](const std::string &t) {
        std::vector<std::pair<const char *, const char *>> v; size_t p = 0;
        while (p < t.size()) { size_t e = t.find('\n', p); v.push_back({t.data() + p, t.data() + e}); p = e + 1; }
        return v;
    };
    std::string ti = slurp(dir + "ints.txt"), tf = slurp(dir + "floats.txt"), tp = slurp(dir + "prices.txt");
    auto li = lines(ti), lf = lines(tf), lp = lines(tp);
    best("int from_chars ns", N, [&] { for (auto [a, e] : li) { int64_t v; std::from_chars(a, e, v); check += v; } });
    best("int strtoll ns", N, [&] { for (auto [a, e] : li) check += strtoll(a, nullptr, 10); });
    best("float from_chars ns", N, [&] { for (auto [a, e] : lf) { double v; std::from_chars(a, e, v); check += (uint64_t)v; } });
    best("float strtod ns", N, [&] { for (auto [a, e] : lf) check += (uint64_t)strtod(a, nullptr); });
    best("price from_chars ns", N, [&] { for (auto [a, e] : lp) { double v; std::from_chars(a, e, v); check += (uint64_t)v; } });
    best("price strtod ns", N, [&] { for (auto [a, e] : lp) check += (uint64_t)strtod(a, nullptr); });
    // utf8 validation, ns per KB (1 ns/KB ~ 1 TB/s; 100 ns/KB = 10 GB/s)
    std::string ta = slurp(dir + "ascii.txt"), tm = slurp(dir + "mixed.txt");
    best("utf8 swar ascii ns/KB", ta.size() / 1024.0, [&] { check += valid_utf8((const uint8_t *)ta.data(), ta.size()); });
    best("utf8 swar mixed ns/KB", tm.size() / 1024.0, [&] { check += valid_utf8((const uint8_t *)tm.data(), tm.size()); });
    fprintf(stderr, "check %llu\n", (unsigned long long)check);
}
#endif
