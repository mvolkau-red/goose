// Phase 33C: GPU-Parallel Multi-Seed VOPR Campaign Driver (`stdlib/gpu_vopr.goose`).
//
// Runs 1,024-16,384+ deterministic VOPR seeds in parallel on GPU via `#gpu::kernel`,
// compacting failing seeds with 1 global atomic per warp (`gpu::warp_alloc_u32`),
// then allowing bit-exact single-seed CPU replay + delta shrinking (`stdlib/sim.goose`).
namespace gpu_vopr;

import std, gpu;

struct GpuVoprCfg {
    base_seed:      u64 = 1,
    num_seeds:      u32 = 4096,
    steps_per_seed: u32 = 256,
    max_failures:   u32 = 256,
    block_x:        u32 = 256,
}

root struct GpuVoprReport {
    ok:           bool      = true,
    truncated:    bool      = false,
    seeds_run:    u32       = 0,
    failed_count: u32       = 0,
    kernel_ms:    f64       = 0.0,
    total_ms:     f64       = 0.0,
    seeds_per_s:  f64       = 0.0,
    fail_seeds:   u64[>..]  = [],
    fail_steps:   u32[>..]  = [],
    err:          u8[>..]   = [],
}

// Shared SplitMix64 mixer usable verbatim in BOTH `#gpu::kernel` (PTX 64-bit) and CPU replay.
pure fn mix64(x: u64) -> u64 {
    var z = x + 0x9e3779b97f4a7c15;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
    return z ^ (z >> 31);
}

// `53C-EXTERNAL-TUNE` (MatrixSearch #3c): Prime-stride non-winner CPU parity audit seed selection.
const AUDIT_PRIME_STRIDE: u64 = 104729;

pure fn audit_seed_index(seed: u64, wave: u64, n_seeds: u32) -> u32 {
    if n_seeds == 0 { return 0; }
    return ((seed + AUDIT_PRIME_STRIDE * wave) % n_seeds) as! u32;
}

pure fn audit_seed_for_wave(cfg: GpuVoprCfg, wave: u64) -> u64 {
    return cfg.base_seed + audit_seed_index(cfg.base_seed, wave, cfg.num_seeds);
}

// `53C-EXTERNAL-TUNE` (Stage-A 0-GPU/0-lease preflight validator): validates `GpuVoprCfg` before GPU lease.
fn preflight_cfg(cfg: GpuVoprCfg, max_threads: i64, err: u8[>..]&) -> bool {
    err.clear();
    let bsz: u32 = if cfg.block_x == 0 { 256 } else { cfg.block_x };
    let max_bx: u32 = if max_threads > 0 && max_threads < 1024 { max_threads as u32 } else { 1024 };
    if (bsz % 32) != 0 || bsz > max_bx {
        format(err, "block_x (", bsz, ") must be a multiple of 32 in 32..", max_bx);
        return false;
    }
    if cfg.num_seeds == 0 { return true; }
    let gx = gpu::grid_1d(cfg.num_seeds, bsz);
    if (gx as u64) * bsz > 0x100000000 {
        err.append("num_seeds overflows 32-bit GPU gid_x grid range");
        return false;
    }
    return true;
}

// Kernel signature contract for `k`:
//   #gpu::kernel(256)
//   fn vopr_step(base_seed: u64, num_seeds: u32, steps: u32,
//                meta: u32[:], fail_seeds: u64[:], fail_steps: u32[:])
//
// Each GPU thread `tid = gpu::gid_x()` runs seed `base_seed + tid` for `steps` iterations,
// using `let slot = gpu::warp_alloc_u32(meta, 0, failed)` to compact failing seeds with at most
// 1 global atomic per 32-thread warp into `fail_seeds[slot]` / `fail_steps[slot]`.
fn run_seeds(ctx: const gpu::DeviceContext&, k: const gpu::Kernel&,
             cfg: GpuVoprCfg, rep: GpuVoprReport&) {
    let t0 = clock();
    rep.ok = true;
    rep.truncated = false;
    rep.seeds_run = 0;
    rep.failed_count = 0;
    rep.kernel_ms = 0.0;
    rep.total_ms = 0.0;
    rep.seeds_per_s = 0.0;
    rep.fail_seeds.clear();
    rep.fail_steps.clear();
    rep.err.clear();

    if cfg.num_seeds == 0 { return; }
    if !preflight_cfg(cfg, ctx.max_threads, rep.err) {
        rep.ok = false;
        return;
    }
    let bsz: u32 = if cfg.block_x == 0 { 256 } else { cfg.block_x };
    let gx = gpu::grid_1d(cfg.num_seeds, bsz);
    let fcap: i64 = if cfg.max_failures == 0 { 64 } else { cfg.max_failures };
    let d_meta, ok_m = gpu::alloc<u32>(ctx, 4);
    let d_fseeds, ok_s = gpu::alloc<u64>(ctx, fcap);
    let d_fsteps, ok_t = gpu::alloc<u32>(ctx, fcap);
    if !ok_m || !ok_s || !ok_t {
        gpu::free<u32>(d_meta);
        gpu::free<u64>(d_fseeds);
        gpu::free<u32>(d_fsteps);
        rep.ok = false;
        rep.err.append("VRAM allocation failed: ");
        rep.err.append(gpu::last_error()[..]);
        return;
    }

    gpu::memset_u32<u32>(ctx, d_meta, 0);
    gpu::memset_u32<u64>(ctx, d_fseeds, 0);
    gpu::memset_u32<u32>(ctx, d_fsteps, 0);

    let args: u64[9] = [
        cfg.base_seed,
        gpu::arg_u32(cfg.num_seeds),
        gpu::arg_u32(cfg.steps_per_seed),
        gpu::buf_ptr<u32>(d_meta), gpu::arg_u32(4),
        gpu::buf_ptr<u64>(d_fseeds), gpu::arg_u32(fcap as u32),
        gpu::buf_ptr<u32>(d_fsteps), gpu::arg_u32(fcap as u32),
    ];
    var pass = gpu::begin_compute(ctx);
    gpu::dispatch(pass, k, gx, 1, 1, bsz, 1, 1, 0, args[..]);
    let _, kms = gpu::end_compute(pass);
    rep.kernel_ms = kms;
    rep.seeds_run = cfg.num_seeds;

    var h_meta: u32[4] = [0, 0, 0, 0];
    gpu::readback_u32s(ctx, d_meta, h_meta[..]);
    rep.failed_count = h_meta[0];
    rep.truncated = h_meta[0] > fcap;
    let n_read: i64 = if rep.truncated { fcap } else { h_meta[0] };
    if n_read > 0 {
        rep.fail_seeds.resize(n_read, 0);
        rep.fail_steps.resize(n_read, 0);
        gpu::readback_u64s(ctx, d_fseeds, rep.fail_seeds[..]);
        gpu::readback_u32s(ctx, d_fsteps, rep.fail_steps[..]);
    }

    gpu::free<u32>(d_meta);
    gpu::free<u64>(d_fseeds);
    gpu::free<u32>(d_fsteps);

    rep.total_ms = (clock() - t0) * 1000.0;
    if rep.kernel_ms > 0.0 {
        rep.seeds_per_s = rep.seeds_run / (rep.kernel_ms / 1000.0);
    }
}
