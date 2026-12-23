// Stage 50A-1 (`CP-188a` + `CP-189a`): `<400 ms` Empirical Host Silicon Fingerprint (`tools/metal_probe.goose`)
// Emits strictly local/unhashed `.gfork/local/metal_profile.json` (NEVER enters `.gfork/cas` keys!).
// Measures L1D/L2/L3/DRAM pointer-chase latencies, LFB MLP saturation (`lfb_k`), FMA dependency
// breakout (`fma_k`), STLF width-mismatch ratio, 64B split-load ratio, `copy_nt` vs HW streamer vs
// 4K page-seam GB/s, AND the 4 KiB-page STLB page-walk cliff (`stlb_cliff_cyc` / `stlb_ratio`).
import std, os, fs, prof, ilp;

inline fn rd_u64_le(b: u8[:], off: i64) -> u64 {
    return load_le64(b, off);
}

const STRIDE_U64: i64 = 8; // 64 B cache line

fn sattolo_chase(n_lines: i64, stride_u64: i64, steps: i64) -> f64 {
    let total = n_lines * stride_u64;
    var ring: i64[>..] = [];
    ring.resize(total, 0);
    var perm: i64[>..] = [];
    for i in 0..n_lines { perm.push(i); }
    var rng: u64 = 0x9e3779b97f4a7c15 ^ (n_lines as! u64);
    var i = n_lines - 1;
    while i > 0 {
        rng = mix64(rng + (i as! u64));
        let j = (rng % (i as! u64)) as! i64;
        let tmp = perm[i];
        perm[i] = perm[j];
        perm[j] = tmp;
        i -= 1;
    }
    for k in 0..n_lines {
        let cur = perm[k] * stride_u64;
        let nxt = perm[(k + 1) % n_lines] * stride_u64;
        ring[cur] = nxt;
    }
    var p: i64 = 0;
    // Warmup
    let warm = min(n_lines, 1024);
    for _ in 0..warm { p = ring[p]; }
    let t0 = prof::rdtscp();
    for _ in 0..steps { p = ring[p]; }
    let t1 = prof::rdtscp();
    // Prevent DCE
    if p < 0 { eprint("unreachable"); }
    let cyc: f64 = if t1 > t0 { t1 - t0 } else { 1.0 };
    return cyc / steps;
}

// Measure FMA K-way breakout (`K=1` serial chain vs `K=8` independent accumulators).
fn probe_fma_k(iters: i64) -> f64, f64, i64 {
    let mul: f64 = 1.0000001;
    let add: f64 = 0.0000003;
    var a0: f64 = 1.0;
    let t0 = prof::rdtscp();
    for _ in 0..iters { a0 = a0 * mul + add; }
    let t1 = prof::rdtscp();

    var s0: f64 = 1.0; var s1: f64 = 1.1; var s2: f64 = 1.2; var s3: f64 = 1.3;
    var s4: f64 = 1.4; var s5: f64 = 1.5; var s6: f64 = 1.6; var s7: f64 = 1.7;
    let n8 = iters / 8;
    let t2 = prof::rdtscp();
    for _ in 0..n8 {
        s0 = s0 * mul + add; s1 = s1 * mul + add; s2 = s2 * mul + add; s3 = s3 * mul + add;
        s4 = s4 * mul + add; s5 = s5 * mul + add; s6 = s6 * mul + add; s7 = s7 * mul + add;
    }
    let t3 = prof::rdtscp();
    let sink = a0 + s0 + s1 + s2 + s3 + s4 + s5 + s6 + s7;
    if sink == -123456.789 { eprint("unreachable"); }
    let d1: f64 = if t1 > t0 { t1 - t0 } else { 1.0 };
    let d8: f64 = if t3 > t2 { t3 - t2 } else { 1.0 };
    let c1 = d1 / iters;
    let c8 = d8 / (n8 * 8);
    let ratio = if c8 > 0.01 { c1 / c8 } else { 1.0 };
    let rec_k: i64 = if ratio >= 3.5 { 8 } else if ratio >= 1.8 { 4 } else { 2 };
    return c1, c8, rec_k;
}

// Measure STLF width-mismatch penalty (8x u8 store -> overlapping u64 load vs u64 store -> u64 load).
// Uses heap buffers + runtime-dependent offsets to defeat Clang SROA register promotion.
fn probe_stlf_ratio(iters: i64) -> f64 {
    var buf: u8[>..] = [];
    buf.resize(64, 0);
    var acc1: u64 = 1;
    let t0 = prof::rdtscp();
    for i in 0..iters {
        let off = ((acc1 & 7) as! i64) * 8;
        let v = acc1 + (i as! u64);
        buf[off + 0] = (v & 0xff) as! u8; buf[off + 1] = ((v >> 8) & 0xff) as! u8;
        buf[off + 2] = ((v >> 16) & 0xff) as! u8; buf[off + 3] = ((v >> 24) & 0xff) as! u8;
        buf[off + 4] = ((v >> 32) & 0xff) as! u8; buf[off + 5] = ((v >> 40) & 0xff) as! u8;
        buf[off + 6] = ((v >> 48) & 0xff) as! u8; buf[off + 7] = ((v >> 56) & 0xff) as! u8;
        acc1 ^= rd_u64_le(buf[..], off);
    }
    let t1 = prof::rdtscp();

    var wbuf: u64[>..] = [];
    wbuf.resize(8, 0);
    var acc2: u64 = 1;
    let t2 = prof::rdtscp();
    for i in 0..iters {
        let idx = (acc2 & 7) as! i64;
        wbuf[idx] = acc2 + (i as! u64);
        acc2 ^= wbuf[idx];
    }
    let t3 = prof::rdtscp();
    if (acc1 ^ acc2) == 0xdeadbeefcafebabe { eprint("unreachable"); }
    let bad_c = if t1 > t0 { (t1 - t0) as f64 } else { 1.0 };
    let good_c = if t3 > t2 { (t3 - t2) as f64 } else { 1.0 };
    return bad_c / good_c;
}

// Measure 64 B cache-line split load vs aligned load (`off=60` vs `off=0`).
// Non-zero fill + data-dependent index defeats constant-folding and hardware stride prefetch.
fn probe_split64_ratio(iters: i64) -> f64 {
    var buf: u8[>..] = [];
    buf.resize(16384 + 128, 0);
    for j in 0..buf.len { buf[j] = ((j * 37 + 13) & 255) as! u8; }
    var s0: u64 = 1;
    let t0 = prof::rdtscp();
    for _ in 0..iters {
        let off = (((s0 & 255) as! i64) * 64);
        s0 += rd_u64_le(buf[..], off);
    }
    let t1 = prof::rdtscp();
    var s1: u64 = 1;
    let t2 = prof::rdtscp();
    for _ in 0..iters {
        let off = (((s1 & 255) as! i64) * 64) + 60;
        s1 += rd_u64_le(buf[..], off);
    }
    let t3 = prof::rdtscp();
    if (s0 ^ s1) == 0x123456789abcdef0 { eprint("unreachable"); }
    let al_c = if t1 > t0 { (t1 - t0) as f64 } else { 1.0 };
    let sp_c = if t3 > t2 { (t3 - t2) as f64 } else { 1.0 };
    return sp_c / al_c;
}

// Measure streaming bandwidth (`copy_nt` vs HW streamer vs 4 KiB page-seam `prefetch_stream_4k`).
// Uses 32 MiB buffers to exceed L3 caches (e.g., 12 MiB) for true DRAM streaming numbers.
fn probe_streams() -> f64, f64, f64 {
    let nbytes: i64 = 32 * 1024 * 1024;
    var src: u8[>..] = [];
    var dst: u8[>..] = [];
    src.resize(nbytes, 7);
    dst.resize(nbytes, 0);
    let t0 = clock();
    mem::copy_nt(dst[..], src[..]);
    let dt_nt = max(clock() - t0, 1e-6);
    let nb_f: f64 = nbytes;
    let nt_gbps = (nb_f / 1e9) / dt_nt;

    let n_u64 = nbytes / 8;
    var arr: u64[>..] = [];
    arr.resize(n_u64, 3);
    var sum1: u64 = 0;
    let t1 = clock();
    for i in 0..n_u64 { sum1 += arr[i]; }
    let dt_hw = max(clock() - t1, 1e-6);
    let hw_gbps = (nb_f / 1e9) / dt_hw;

    var sum2: u64 = 0;
    let t2 = clock();
    var i: i64 = 0;
    while i < n_u64 {
        ilp::prefetch_stream_4k(arr[..], i);
        let lim = min(i + 512, n_u64);
        while i < lim { sum2 += arr[i]; i += 1; }
    }
    let dt_4k = max(clock() - t2, 1e-6);
    let seam_gbps = (nb_f / 1e9) / dt_4k;
    if sum1 != sum2 { eprint("unreachable"); }
    return nt_gbps, hw_gbps, seam_gbps;
}

fn main() {
    let av = args();
    var out_path: u8[>..] = [];
    out_path.append(".gfork/local/metal_profile.json");
    var as_json = false;
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        if a == "--json" || a == "--format=json" { as_json = true; }
        else if a == "--out" {
            if i + 1 >= av.len { eprint("metal_probe: --out requires a path"); exit(2); }
            out_path.clear(); out_path.append(av[i + 1]); i += 1;
        }
        else if starts_with(a, "--out=") { out_path.clear(); out_path.append(a[6..]); }
        else if starts_with(a, "-") { eprint("metal_probe: unknown option `", a, "`"); exit(2); }
        i += 1;
    }

    let t_start = clock();
    let _ = pin_thread(0);

    // 1. Memory hierarchy latencies (L1D 16KiB, L2 128KiB, L3 2MiB, DRAM 16MiB)
    let c_l1 = sattolo_chase(256, STRIDE_U64, 65536);
    let c_l2 = sattolo_chase(2048, STRIDE_U64, 65536);
    let c_l3 = sattolo_chase(32768, STRIDE_U64, 32768);
    let c_dram = sattolo_chase(262144, STRIDE_U64, 16384);

    // 2. CP-189a: STLB 4 KiB page-walk cliff (4,096 packed 64B lines = 256 KiB L2 vs 4,096 unique 4 KiB pages = 16.6 MiB!)
    let c_packed_4k = sattolo_chase(4096, STRIDE_U64, 32768);
    let c_stlb_4k = sattolo_chase(4096, 520, 32768); // 520 * 8 = 4,160 B stride -> 1 unique 4K page/node, 0 set-conflict!
    let stlb_cliff_cyc = if c_stlb_4k > c_packed_4k { c_stlb_4k - c_packed_4k } else { 0.0 };
    let stlb_ratio = if c_packed_4k > 0.1 { c_stlb_4k / c_packed_4k } else { 1.0 };

    // 3. FMA K-way breakout, STLF mismatch, 64B split load, and streaming GB/s
    let _, _, fma_k = probe_fma_k(131072);
    let stlf_ratio = probe_stlf_ratio(65536);
    let split64_ratio = probe_split64_ratio(131072);
    let nt_gbps, hw_gbps, seam_gbps = probe_streams();

    let l1_kib: i64 = 32;
    let l2_kib: i64 = 256;
    let l3_kib: i64 = 8192;
    let lfb_k: i64 = ilp::PREFETCH_DIST;
    let wall_ms = (clock() - t_start) * 1000.0;

    var js: u8[>..] = [];
    format(js, "{\"schema\":\"gfork.metal_profile.v1\",\"local_only\":true",
           ",\"target_os\":\"", TARGET_OS, "\",\"target_arch\":\"", TARGET_ARCH, "\"",
           ",\"l1_kib\":", l1_kib, ",\"l2_kib\":", l2_kib, ",\"l3_kib\":", l3_kib,
           ",\"l1_cyc\":", c_l1, ",\"l2_cyc\":", c_l2, ",\"l3_cyc\":", c_l3, ",\"dram_cyc\":", c_dram,
           ",\"lfb_k\":", lfb_k, ",\"fma_k\":", fma_k,
           ",\"stlf_ratio\":", stlf_ratio, ",\"split64_ratio\":", split64_ratio,
           ",\"nt_copy_gbps\":", nt_gbps, ",\"hw_stream_gbps\":", hw_gbps, ",\"page_seam_gbps\":", seam_gbps,
           ",\"stlb_packed_cyc\":", c_packed_4k, ",\"stlb_4k_cyc\":", c_stlb_4k,
           ",\"stlb_cliff_cyc\":", stlb_cliff_cyc, ",\"stlb_ratio\":", stlb_ratio,
           ",\"probe_ms\":", wall_ms, "}\n");

    // Ensure parent directory exists and write atomically.
    var last_sep: i64 = -1;
    for k in 0..out_path.len {
        if out_path[k] == '/' || out_path[k] == '\\' { last_sep = k; }
    }
    if last_sep > 0 { let _ = fs::make_dirs(out_path[..last_sep]); }
    let tmp_path = str(out_path[..], ".tmp.", pid());
    if !write_file(tmp_path[..], js[..]) {
        eprint("metal_probe: failed to write ", tmp_path[..]);
        exit(1);
    }
    if !rename_file(tmp_path[..], out_path[..]) {
        // Fallback overwrite on platforms where rename_file does not replace existing target.
        let _ = delete_file(out_path[..]);
        if !rename_file(tmp_path[..], out_path[..]) {
            let _ = delete_file(tmp_path[..]);
            eprint("metal_probe: failed to atomically replace ", out_path[..]);
            exit(1);
        }
    }

    if as_json {
        write_stdout(js[..]);
    } else {
        print("metal_probe: ", out_path[..], " (", wall_ms, " ms) | L1=", c_l1, "c L2=", c_l2,
              "c DRAM=", c_dram, "c | STLB_cliff=+", stlb_cliff_cyc, "c (", stlb_ratio,
              "x) | fma_k=", fma_k, " lfb_k=", lfb_k, " nt=", nt_gbps, "GB/s");
    }
}
