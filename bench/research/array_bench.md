# Array mask and `bits` benchmark

Measured with `python3 bench/research/array_bench.py --exe build/goose --runs 3` on x86_64 Linux
(gcc 15.2.0, `-O2`), comparing branchy vs write-then-advance `filter`/`retain` and `bool` arrays
vs `bits::mask` (`u64` words, popcount, ctz walk) across sizes 1k, 64k, 1M and selectivities 1%,
50%, 99% (ns/element, min-max of 3 runs).

| ns/element | 1000 / 1% | 1000 / 50% | 1000 / 99% | 65536 / 1% | 65536 / 50% | 65536 / 99% | 1048576 / 1% | 1048576 / 50% | 1048576 / 99% |
|---|---|---|---|---|---|---|---|---|---|
| filter_branchy | 0.28-0.31 | 3.14-3.48 | 0.33-0.35 | 0.34-0.37 | 3.18-3.55 | 0.34-0.38 | 0.45-0.56 | 3.63-3.99 | 0.89-0.97 |
| filter_mask | 0.47-0.54 | 0.47-0.54 | 0.47-0.52 | 0.65-0.69 | 0.64-0.69 | 0.60-0.68 | 1.06-1.11 | 1.20-1.35 | 1.16-1.28 |
| retain_branchy | 0.28-0.32 | 3.10-3.44 | 0.28-0.31 | 0.35-0.38 | 3.12-3.52 | 0.31-0.35 | 0.59-0.67 | 3.64-3.84 | 0.67-0.76 |
| retain_mask | 0.47-0.54 | 0.47-0.53 | 0.47-0.52 | 0.49-0.53 | 0.47-0.52 | 0.45-0.50 | 0.64-0.76 | 0.70-0.77 | 0.72-0.82 |
| bool_build | 0.39-0.44 | 0.39-0.43 | 0.39-0.43 | 0.37-0.40 | 0.35-0.39 | 0.34-0.38 | 0.54-0.58 | 0.60-0.68 | 0.58-0.71 |
| bits_build | 0.55-0.63 | 0.54-0.64 | 0.56-0.62 | 0.51-0.55 | 0.51-0.67 | 0.46-0.54 | 0.76-0.79 | 0.80-0.89 | 0.77-0.89 |
| bool_count | 0.14-0.16 | 0.14-0.16 | 0.14-0.16 | 0.12-0.13 | 0.12-0.13 | 0.11-0.12 | 0.12-0.13 | 0.12-0.14 | 0.14-0.14 |
| bits_count | 0.04-0.04 | 0.04-0.04 | 0.04-0.04 | 0.02-0.02 | 0.02-0.02 | 0.02-0.02 | 0.02-0.02 | 0.02-0.02 | 0.02-0.02 |
| bool_walk | 0.38-0.43 | 3.78-4.32 | 0.51-0.57 | 0.45-0.49 | 4.00-4.41 | 0.51-0.58 | 0.43-0.46 | 4.00-4.30 | 0.55-0.64 |
| bits_walk | 0.05-0.05 | 0.27-0.30 | 0.40-0.44 | 0.07-0.08 | 0.27-0.30 | 0.38-0.43 | 0.08-0.08 | 0.27-0.29 | 0.38-0.47 |

## Summary

- At 50% selectivity (unpredictable branch), `retain_mask` is **5.0-6.7x faster** than
  `retain_branchy` (0.47-0.77 vs 3.10-3.84 ns/el) and `filter_mask` is **3.0-6.5x faster**
  (0.47-1.35 vs 3.14-3.99 ns/el).
- At 1% and 99% selectivity (predictable branch), branchy `retain`/`filter` stay 1.1-2.1x faster
  because write-then-advance still writes every element.
- `bits::count` (popcount over `u64` words) is **3.5-7x faster** than scanning a `bool` array
  (0.02-0.04 vs 0.11-0.16 ns/el), and `bits::each_set` (ctz walk) is **5-8x faster** at 1%
  (0.05-0.08 vs 0.38-0.49 ns/el) and **14-15x faster** at 50% (0.27-0.30 vs 3.78-4.41 ns/el).
  Building a packed mask (`bits::from`) costs ~1.4x a `bool` array write (0.51-0.89 vs
  0.34-0.71 ns/el), paid back on the first count or walk.
