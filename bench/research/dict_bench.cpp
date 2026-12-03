// C++ side of dict_bench.goose: std::unordered_map and ankerl::unordered_dense
// (single header, MIT, fetched next to the build: -I<dir of unordered_dense.h>).
// Same xorshift64 data and string keys. Usage: dict_bench_cpp N
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <ctime>
#include <string>
#include <string_view>
#include <vector>
#include <unordered_map>
#include "unordered_dense.h"

static double now() { return clock() * 1000.0 / CLOCKS_PER_SEC; }
static uint64_t xs(uint64_t x) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; return x; }
// The Goose integer hash (std.goose hash_mix), so tables differ only in layout and probing.
struct Mix { using is_avalanching = void; size_t operator()(uint64_t x) const { uint64_t h = x * 11400714819323198485ull; return h ^ (h >> 32); } };

static uint64_t check = 0;
static void rep(const char* l, int n, double ms) { printf("%s ns/op=%.1f\n", l, ms * 1e6 / n); }

template <class M, class S>
static void run(const char* name, int n, const std::vector<uint64_t>& hit, const std::vector<uint64_t>& miss,
                const std::vector<std::string_view>& sk) {
  double b[13]; for (double& x : b) x = 1e18;
  for (int r = 0; r < 5; r++) {
    M d; double t = now();
    for (int i = 0; i < n; i++) d[hit[i]] = i;
    double ms = now() - t; if (ms < b[0]) b[0] = ms;
    t = now(); for (int i = 0; i < n; i++) { auto it = d.find(hit[i]); if (it != d.end()) check += it->second; }
    ms = now() - t; if (ms < b[1]) b[1] = ms;
    t = now(); for (int i = 0; i < n; i++) check += d.count(miss[i]);
    ms = now() - t; if (ms < b[2]) b[2] = ms;
    t = now(); for (int i = 0; i < n; i++) { d.erase(hit[i]); d[miss[i]] = 1; }
    ms = now() - t; if (ms < b[3]) b[3] = ms;
    t = now(); for (int k = 0; k < 10; k++) for (auto& [a, v] : d) check += a ^ v;
    ms = (now() - t) / 10; if (ms < b[4]) b[4] = ms;
    M dr; t = now(); dr.reserve(n); for (int i = 0; i < n; i++) dr[hit[i]] = i;
    ms = now() - t; if (ms < b[5]) b[5] = ms;
    S sd; t = now();
    for (int i = 0; i < n; i++) sd[sk[i]] = i;
    ms = now() - t; if (ms < b[8]) b[8] = ms;
    t = now(); for (int i = 0; i < n; i++) { auto it = sd.find(sk[i]); if (it != sd.end()) check += it->second; }
    ms = now() - t; if (ms < b[9]) b[9] = ms;
    t = now(); for (int i = 0; i < n; i++) check += sd.count(sk[n + i]);
    ms = now() - t; if (ms < b[10]) b[10] = ms;
    t = now(); for (int i = 0; i < n; i++) { sd.erase(sk[i]); sd[sk[n + i]] = 1; }
    ms = now() - t; if (ms < b[11]) b[11] = ms;
    t = now(); for (int k = 0; k < 10; k++) for (auto& [a, v] : sd) check += v + a.size();
    ms = (now() - t) / 10; if (ms < b[12]) b[12] = ms;
  }
  printf("== %s\n", name);
  rep("u64 insert", n, b[0]); rep("u64 insert(reserved)", n, b[5]); rep("u64 hit", n, b[1]); rep("u64 miss", n, b[2]);
  rep("u64 churn(del+ins)", n, b[3]); rep("u64 iterate", n, b[4]);
  rep("str insert", n, b[8]); rep("str hit", n, b[9]); rep("str miss", n, b[10]); rep("str churn(del+ins)", n, b[11]); rep("str iterate", n, b[12]);
}

int main(int argc, char** argv) {
  int n = atoi(argv[1]);
  const char* which = argc > 2 ? argv[2] : "all";
  std::vector<uint64_t> hit, miss; uint64_t s = 0x9E3779B97F4A7C15ull;
  for (int i = 0; i < n; i++) { s = xs(s); hit.push_back(s); s = xs(s); miss.push_back(s); }
  std::string text; std::vector<size_t> offs;
  for (int i = 0; i < 2 * n; i++) {
    s = xs(s); offs.push_back(text.size()); text.push_back('k');
    int len = 7 + (int)(s % 9); uint64_t r = s;
    for (int j = 0; j < len; j++) { text.push_back('a' + r % 26); r /= 26; if (r == 0) r = xs(s + j); }
  }
  offs.push_back(text.size());
  std::vector<std::string_view> sk;
  for (int i = 0; i < 2 * n; i++) sk.emplace_back(text.data() + offs[i], offs[i + 1] - offs[i]);
  std::string w = which;
  if (w == "all" || w == "std")
    run<std::unordered_map<uint64_t, uint64_t, Mix>, std::unordered_map<std::string_view, uint64_t>>("std::unordered_map", n, hit, miss, sk);
  if (w == "all" || w == "ankerl")
    run<ankerl::unordered_dense::map<uint64_t, uint64_t, Mix>, ankerl::unordered_dense::map<std::string_view, uint64_t>>("ankerl::unordered_dense", n, hit, miss, sk);
  if (w == "all" || w == "ankerl_def")
    run<ankerl::unordered_dense::map<uint64_t, uint64_t>, ankerl::unordered_dense::map<std::string_view, uint64_t>>("ankerl default hash", n, hit, miss, sk);
  printf("check=%llu\n", (unsigned long long)(check % 1000));
}
