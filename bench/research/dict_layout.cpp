// The Goose dictionary's algorithm (stdlib/dictionary.goose: linear probing,
// 31-bit tag with bit 31 set, 2/3 load, doubling) in two layouts, to measure
// the layout alone: AoS = slot {key, val, tag} as today; SoA = u32 tags[] beside
// {key, val} slots[]. u64 keys, std.goose hash_mix. Usage: dict_layout N
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <ctime>
#include <vector>

static double now() { return clock() * 1000.0 / CLOCKS_PER_SEC; }
static uint64_t xs(uint64_t x) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; return x; }
static uint64_t mix(uint64_t x) { uint64_t h = x * 11400714819323198485ull; return h ^ (h >> 32); }
static uint32_t tag_of(uint64_t h) { return (uint32_t)h | 0x80000000u; }

struct Aos {
  struct S { uint64_t k, v; uint32_t t; };
  std::vector<S> s; int64_t n = 0;
  uint32_t tag(int64_t i) const { return s[i].t; }
  void grow(int64_t cap) {
    std::vector<S> o; o.swap(s); s.assign(cap, S{0, 0, 0}); int64_t m = cap - 1;
    for (auto& e : o) if (e.t) { int64_t q = e.t & m; while (s[q].t) q = (q + 1) & m; s[q] = e; }
  }
  void insert(uint64_t k, uint64_t v) {
    if (s.empty()) grow(8); else if ((n + 1) * 3 > (int64_t)s.size() * 2) grow(s.size() * 2);
    uint64_t h = mix(k); uint32_t t = tag_of(h); int64_t m = s.size() - 1, i = h & m;
    for (;; i = (i + 1) & m) { if (s[i].t == t && s[i].k == k) { s[i].v = v; return; } if (!s[i].t) break; }
    s[i] = S{k, v, t}; n++;
  }
  const uint64_t* get(uint64_t k) const {
    uint64_t h = mix(k); uint32_t t = tag_of(h); int64_t m = s.size() - 1, i = h & m;
    for (;; i = (i + 1) & m) { if (s[i].t == t && s[i].k == k) return &s[i].v; if (!s[i].t) return nullptr; }
  }
};

struct Soa {
  struct S { uint64_t k, v; };
  std::vector<uint32_t> t; std::vector<S> s; int64_t n = 0;
  void grow(int64_t cap) {
    std::vector<uint32_t> ot; std::vector<S> os; ot.swap(t); os.swap(s);
    t.assign(cap, 0); s.assign(cap, S{0, 0}); int64_t m = cap - 1;
    for (size_t j = 0; j < ot.size(); j++) if (ot[j]) { int64_t q = ot[j] & m; while (t[q]) q = (q + 1) & m; t[q] = ot[j]; s[q] = os[j]; }
  }
  void insert(uint64_t k, uint64_t v) {
    if (t.empty()) grow(8); else if ((n + 1) * 3 > (int64_t)t.size() * 2) grow(t.size() * 2);
    uint64_t h = mix(k); uint32_t g = tag_of(h); int64_t m = t.size() - 1, i = h & m;
    for (;; i = (i + 1) & m) { if (t[i] == g && s[i].k == k) { s[i].v = v; return; } if (!t[i]) break; }
    t[i] = g; s[i] = S{k, v}; n++;
  }
  const uint64_t* get(uint64_t k) const {
    uint64_t h = mix(k); uint32_t g = tag_of(h); int64_t m = t.size() - 1, i = h & m;
    for (;; i = (i + 1) & m) { if (t[i] == g && s[i].k == k) return &s[i].v; if (!t[i]) return nullptr; }
  }
};

template <class M> static void run(const char* name, int n, const std::vector<uint64_t>& hit, const std::vector<uint64_t>& miss) {
  double b[3] = {1e18, 1e18, 1e18}; uint64_t check = 0;
  for (int r = 0; r < 5; r++) {
    M d; double t = now();
    for (int i = 0; i < n; i++) d.insert(hit[i], i);
    double ms = now() - t; if (ms < b[0]) b[0] = ms;
    t = now(); for (int i = 0; i < n; i++) if (auto p = d.get(hit[i])) check += *p;
    ms = now() - t; if (ms < b[1]) b[1] = ms;
    t = now(); for (int i = 0; i < n; i++) check += d.get(miss[i]) != nullptr;
    ms = now() - t; if (ms < b[2]) b[2] = ms;
  }
  printf("%s insert ns/op=%.1f hit ns/op=%.1f miss ns/op=%.1f check=%llu\n", name, b[0] * 1e6 / n, b[1] * 1e6 / n, b[2] * 1e6 / n,
         (unsigned long long)(check % 1000));
}

int main(int argc, char** argv) {
  int n = atoi(argv[1]);
  std::vector<uint64_t> hit, miss; uint64_t s = 0x9E3779B97F4A7C15ull;
  for (int i = 0; i < n; i++) { s = xs(s); hit.push_back(s); s = xs(s); miss.push_back(s); }
  run<Aos>("aos", n, hit, miss);
  run<Soa>("soa", n, hit, miss);
}
