#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <ctime>
#include <vector>
struct Rec { int64_t key, a, b; };
static void fill(std::vector<int64_t>& xs, int pat) {
  uint64_t s = 0x9E3779B97F4A7C15ull; int64_t n = xs.size();
  for (int64_t i = 0; i < n; i++) {
    s ^= s << 13; s ^= s >> 7; s ^= s << 17;
    int64_t v = (int64_t)(s >> 1);
    if (pat == 1) v = i; if (pat == 2) v = n - i; if (pat == 3) v = v % 16;
    xs[i] = v;
  }
}
static int cmp64(const void* a, const void* b) { int64_t x = *(const int64_t*)a, y = *(const int64_t*)b; return (x > y) - (x < y); }
static int cmprec(const void* a, const void* b) { int64_t x = ((const Rec*)a)->key, y = ((const Rec*)b)->key; return (x > y) - (x < y); }
// CPU time of the process, as sb.goose measures: wall time swings 2-3x on the shared laptop.
static double now() { return clock() * 1000.0 / CLOCKS_PER_SEC; }
template <class F> double best(std::vector<int64_t>& xs, int pat, F f) {
  double b = 1e18; for (int r = 0; r < 5; r++) { fill(xs, pat); double t = now(); f(); double d = now() - t; if (d < b) b = d; }
  for (size_t i = 1; i < xs.size(); i++) if (xs[i] < xs[i-1]) { puts("BAD"); break; }
  return b;
}
int main(int argc, char** argv) {
  int64_t n = atoll(argv[1]); std::vector<int64_t> xs(n);
  for (int pat = 0; pat < 4; pat++) {
    printf("qsort pat=%d n=%lld ms=%.1f\n", pat, (long long)n, best(xs, pat, [&]{ qsort(xs.data(), n, 8, cmp64); }));
    printf("std_sort pat=%d n=%lld ms=%.1f\n", pat, (long long)n, best(xs, pat, [&]{ std::sort(xs.begin(), xs.end()); }));
    printf("std_stable pat=%d n=%lld ms=%.1f\n", pat, (long long)n, best(xs, pat, [&]{ std::stable_sort(xs.begin(), xs.end()); }));
  }
  std::vector<Rec> rs(n); double bq = 1e18, bs = 1e18, bt = 1e18;
  for (int r = 0; r < 5; r++) {
    fill(xs, 0); for (int64_t i = 0; i < n; i++) rs[i] = {xs[i], i, 0};
    double t = now(); qsort(rs.data(), n, sizeof(Rec), cmprec); double d = now() - t; if (d < bq) bq = d;
    for (int64_t i = 0; i < n; i++) rs[i] = {xs[i], i, 0};
    t = now(); std::sort(rs.begin(), rs.end(), [](const Rec& x, const Rec& y){ return x.key < y.key; }); d = now() - t; if (d < bs) bs = d;
    for (int64_t i = 0; i < n; i++) rs[i] = {xs[i], i, 0};
    t = now(); std::stable_sort(rs.begin(), rs.end(), [](const Rec& x, const Rec& y){ return x.key < y.key; }); d = now() - t; if (d < bt) bt = d;
  }
  printf("qsort_struct pat=0 n=%lld ms=%.1f\n", (long long)n, bq);
  printf("std_sort_struct pat=0 n=%lld ms=%.1f\n", (long long)n, bs);
  printf("std_stable_struct pat=0 n=%lld ms=%.1f\n", (long long)n, bt);
}
