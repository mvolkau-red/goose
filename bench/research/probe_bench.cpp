// C++ side of probe_bench.goose: wyhash-style hash (ankerl), memchr split,
// std::to_chars for i64 and shortest f64, std::string push_back.
// Build: g++ -O2 -std=c++20 -I<dir of unordered_dense.h>. Usage: probe_bench_cpp N
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <string>
#include <string_view>
#include <vector>
#include "unordered_dense.h"

static double now() { return clock() * 1000.0 / CLOCKS_PER_SEC; }
static uint64_t xs(uint64_t x) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; return x; }
static void rep(const char* l, int n, double ms) { printf("%s ns/op=%.2f\n", l, ms * 1e6 / n); }

int main(int argc, char** argv) {
  int n = atoi(argv[1]);
  uint64_t s = 0x9E3779B97F4A7C15ull;
  std::string text; std::vector<size_t> offs;
  for (int i = 0; i < n; i++) {
    s = xs(s); offs.push_back(text.size()); text.push_back('k');
    int len = 7 + (int)(s % 9); uint64_t r = s;
    for (int j = 0; j < len; j++) { text.push_back('a' + r % 26); r /= 26; if (r == 0) r = xs(s + j); }
    text.push_back(' ');
  }
  offs.push_back(text.size());
  double b[5]; for (double& x : b) x = 1e18;
  uint64_t check = 0;
  ankerl::unordered_dense::hash<std::string_view> wy;
  for (int r = 0; r < 5; r++) {
    double t = now();
    for (int i = 0; i < n; i++) check += wy(std::string_view(text.data() + offs[i], offs[i + 1] - offs[i] - 1));
    double ms = now() - t; if (ms < b[0]) b[0] = ms;
    t = now();
    { const char* p = text.data(); const char* e = p + text.size(); const char* st = p;
      while (const char* q = (const char*)memchr(p, ' ', e - p)) { check += q - st; p = q + 1; st = p; }
      check += e - st; }
    ms = now() - t; if (ms < b[1]) b[1] = ms;
    std::string o; char buf[32];
    t = now();
    for (int i = 0; i < n; i++) { auto [pe, ec] = std::to_chars(buf, buf + 32, (int64_t)(xs(i + 1) >> 1)); o.append(buf, pe); o.push_back(' '); }
    ms = now() - t; if (ms < b[2]) b[2] = ms;
    check += o.size(); o.clear();
    t = now();
    for (int i = 0; i < n; i++) { auto [pe, ec] = std::to_chars(buf, buf + 32, (double)(xs(i + 1) >> 11) * 1.1102230246251565e-16); o.append(buf, pe); o.push_back(' '); }
    ms = now() - t; if (ms < b[3]) b[3] = ms;
    check += o.size(); o.clear();
    t = now();
    for (char c : text) o.push_back(c != ' ' ? c : ',');
    ms = now() - t; if (ms < b[4]) b[4] = ms;
    check += o.size();
  }
  rep("hash short str", n, b[0]); rep("each_split ' ' per word", n, b[1]); rep("format i64", n, b[2]);
  rep("format f64 shortest", n, b[3]); rep("push byte (per word ~12B)", n, b[4]);
  printf("check=%llu\n", (unsigned long long)(check % 1000));
}
