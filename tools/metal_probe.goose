// Stage 50A-1 / 50C (`CP-188a` + `CP-189a` + `CP-199` + `CP-200`):
// `<400 ms` Empirical Host Silicon Fingerprint (`tools/metal_probe.goose`, `gfork.metal_profile.v2`)
// Emits strictly local/unhashed `.gfork/local/metal_profile.json` (NEVER enters `.gfork/cas` keys!).
// Measures: L1D/L2/L3/DRAM (64 MiB past 16 MiB Zen 2 L3!) latencies, LFB MLP (`lfb_k`), FMA peak ridge
// (`fma_k`, `simd_peak_gflops`), STLF width-mismatch, 64B split-load, `copy_nt`/1c/allcore DRAM Roofline,
// 4 KiB STLB page-walk cliff, `pext_u64` Zen 1/2 microcode-cliff latency (`pext_cyc`), `par_fork_us`,
// and host metadata (`vcpus`, `cpu_vendor`, real `/sys` L1/L2/L3, `thp_mode`, `rlimit_nofile`, `perf_event_paranoid`).
import std, os, fs, time, json, prof, ilp, vsimd, cas, cli;

inline fn rd_u64_le(b: u8[:], off: i64) -> u64 {
    return load_le64(b, off);
}

const STRIDE_U64: i64 = 8; // 64 B cache line

fn build_sattolo_ring(n_lines: i64, stride_u64: i64, seed_salt: u64,
                      ring: i64[>..]&, perm: i64[>..]&) {
    ring.clear();
    ring.resize(n_lines * stride_u64, 0);
    perm.clear();
    for i in 0..n_lines { perm.push(i); }
    var rng: u64 = seed_salt ^ (n_lines as! u64);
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
        ring[perm[k] * stride_u64] = perm[(k + 1) % n_lines] * stride_u64;
    }
}

fn sattolo_chase(n_lines: i64, stride_u64: i64, steps: i64) -> f64 {
    var ring: i64[>..] = [];
    var perm: i64[>..] = [];
    build_sattolo_ring(n_lines, stride_u64, 0x9e3779b97f4a7c15, ring, perm);
    var p: i64 = 0;
    let warm = min(n_lines, 1024);
    for _ in 0..warm { p = ring[p]; }
    let t0 = prof::rdtscp();
    for _ in 0..steps { p = ring[p]; }
    let t1 = prof::rdtscp();
    if p < 0 { eprint("unreachable"); }
    let cyc: f64 = if t1 > t0 { t1 - t0 } else { 1.0 };
    return cyc / steps;
}

// Measure FMA K-way breakout (`K=1` serial chain vs `K=8` independent accumulators) & honest AVX2 f64x4 SIMD GFLOP/s ridge.
fn probe_fma_k(iters: i64) -> f64, f64, i64, f64 {
    let mul: f64 = 1.0000001;
    let add: f64 = 0.0000003;
    var a0: f64 = 1.0;
    let t0 = prof::rdtscp();
    for _ in 0..iters { a0 = a0 * mul + add; }
    let t1 = prof::rdtscp();

    var s0: f64 = 1.0; var s1: f64 = 1.1; var s2: f64 = 1.2; var s3: f64 = 1.3;
    var s4: f64 = 1.4; var s5: f64 = 1.5; var s6: f64 = 1.6; var s7: f64 = 1.7;
    let n8 = max(1, iters / 8);
    let t2 = prof::rdtscp();
    for _ in 0..n8 {
        s0 = s0 * mul + add; s1 = s1 * mul + add; s2 = s2 * mul + add; s3 = s3 * mul + add;
        s4 = s4 * mul + add; s5 = s5 * mul + add; s6 = s6 * mul + add; s7 = s7 * mul + add;
    }
    let t3 = prof::rdtscp();

    // Honest AVX2/SIMD `f64` vector FMA kernel (`simd for` over 256-lane L1-resident f64 buffer, 2 FLOPs/lane).
    var vbuf: f64[256] = [1.0; 256];
    for i in 0..256 { vbuf[i] = 1.0 + i * 0.001; }
    let v_reps = max(16, iters / 64);
    let wc0 = clock();
    for _ in 0..v_reps {
        simd for i in 0..256 {
            vbuf[i] = vbuf[i] * mul + add;
        }
    }
    let wc_dt = max(clock() - wc0, 1e-6);
    var vsink: f64 = a0 + s0 + s1 + s2 + s3 + s4 + s5 + s6 + s7;
    for i in 0..256 { vsink += vbuf[i]; }
    if vsink == -123456.789 { eprint("unreachable"); }
    let d1: f64 = if t1 > t0 { t1 - t0 } else { 1.0 };
    let d8: f64 = if t3 > t2 { t3 - t2 } else { 1.0 };
    let c1 = d1 / iters;
    let c8 = d8 / (n8 * 8);
    let ratio = if c8 > 0.01 { c1 / c8 } else { 1.0 };
    let rec_k: i64 = if ratio >= 3.5 { 8 } else if ratio >= 1.8 { 4 } else { 2 };
    let total_flops: f64 = v_reps * 256.0 * 2.0;
    let peak_gflops = (total_flops / 1e9) / wc_dt;
    return c1, c8, rec_k, peak_gflops;
}

// Empirical Line Fill Buffer (LFB) MLP probe: compares 1 serial vs 8 parallel L3/DRAM pointer-chase streams.
fn probe_lfb_k(n_lines: i64 = 16384, steps: i64 = 4096) -> i64 {
    var ring: i64[>..] = [];
    var perm: i64[>..] = [];
    build_sattolo_ring(n_lines, STRIDE_U64, 0x517cc1b727220a95, ring, perm);
    // Warm TLB/pages symmetrically before timing K=1 so K=1 does not pay cold demand-paging faults vs K=8!
    var p0: i64 = 0;
    let warm = min(n_lines, 1024);
    for _ in 0..warm { p0 = ring[p0]; }
    let t0 = prof::rdtscp();
    for _ in 0..steps { p0 = ring[p0]; }
    let t1 = prof::rdtscp();

    let st8 = max(64, steps / 8);
    var q0: i64 = perm[0] * STRIDE_U64;
    var q1: i64 = perm[n_lines / 8] * STRIDE_U64;
    var q2: i64 = perm[(2 * n_lines) / 8] * STRIDE_U64;
    var q3: i64 = perm[(3 * n_lines) / 8] * STRIDE_U64;
    var q4: i64 = perm[(4 * n_lines) / 8] * STRIDE_U64;
    var q5: i64 = perm[(5 * n_lines) / 8] * STRIDE_U64;
    var q6: i64 = perm[(6 * n_lines) / 8] * STRIDE_U64;
    var q7: i64 = perm[(7 * n_lines) / 8] * STRIDE_U64;
    let t2 = prof::rdtscp();
    for _ in 0..st8 {
        q0 = ring[q0]; q1 = ring[q1]; q2 = ring[q2]; q3 = ring[q3];
        q4 = ring[q4]; q5 = ring[q5]; q6 = ring[q6]; q7 = ring[q7];
    }
    let t3 = prof::rdtscp();
    if p0 + q0 + q1 + q2 + q3 + q4 + q5 + q6 + q7 < -1000000 { eprint("unreachable"); }
    let d1: f64 = if t1 > t0 { t1 - t0 } else { 1.0 };
    let d8: f64 = if t3 > t2 { t3 - t2 } else { 1.0 };
    let c1: f64 = d1 / steps;
    let c8: f64 = d8 / (st8 * 8);
    let mlp = if c8 > 0.01 { c1 / c8 } else { 1.0 };
    if !is_finite(mlp) || mlp <= 2.0 { return 2; }
    if mlp >= 16.0 { return 16; }
    return (mlp + 0.5) as! i64;
}

// CP-200 (`S1c`): Measure dependent `vsimd::pext_u64` cycle latency to auto-detect AMD Zen 1/2 `106.7 cyc/op` microcode cliff!
fn probe_pext_cyc(iters: i64) -> f64 {
    var acc: u64 = 0x123456789ABCDEF1;
    let mask: u64 = 0x5555555555555555;
    let t0 = prof::rdtscp();
    for i in 0..iters {
        acc = vsimd::pext_u64(acc ^ (i as! u64), mask) ^ (acc << 1) ^ 0x9E3779B97F4A7C15;
    }
    let t1 = prof::rdtscp();
    if acc == 0xdeadbeefcafebabe { eprint("unreachable"); }
    let cyc: f64 = if t1 > t0 { t1 - t0 } else { 1.0 };
    return cyc / iters;
}

// CP-199: Measure empirical `par for` fork/join overhead (`par_fork_us`) to calibrate minimum parallel grain!
fn probe_par_fork_us(reps: i64) -> f64 {
    var scratch: u64[64] = [0; 64];
    let t0 = clock();
    for r in 0..reps {
        let base = r as! u64;
        par for k in 0..64 {
            scratch[k] = (k as! u64) + base;
        }
    }
    let dt = max(clock() - t0, 1e-6);
    var sink: u64 = 0;
    for k in 0..64 { sink += scratch[k]; }
    if sink == 0xdeadbeefcafebabe { eprint("unreachable"); }
    return (dt * 1e6) / reps;
}

// Measure STLF width-mismatch penalty (8x u8 store -> overlapping u64 load vs u64 store -> u64 load).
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

// Measure streaming bandwidth (`copy_nt`, 1-core HW streamer, 4K seam, and all-core Roofline `par for`).
fn probe_streams() -> f64, f64, f64, f64 {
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

    // All-core Roofline streaming read via 8-chunk `par for`.
    var chunk_sums: u64[8] = [0; 8];
    let csz = n_u64 / 8;
    let t3 = clock();
    par for ci in 0..8 {
        let lo = ci * csz;
        let hi = lo + csz;
        var ls: u64 = 0;
        for j in lo..hi { ls += arr[j]; }
        chunk_sums[ci] = ls;
    }
    let dt_all = max(clock() - t3, 1e-6);
    var sum3: u64 = 0;
    for ci in 0..8 { sum3 += chunk_sums[ci]; }
    let allcore_gbps = (nb_f / 1e9) / dt_all;
    if sum1 != sum2 || sum1 != sum3 { eprint("unreachable"); }
    return nt_gbps, hw_gbps, seam_gbps, allcore_gbps;
}

fn parse_sys_kib(path: const u8[:], fallback: i64) -> i64 {
    var b: u8[>..] = [];
    if !read_file(path, b) || b.len == 0 { return fallback; }
    var e: i64 = 0;
    while e < b.len && b[e] >= '0' && b[e] <= '9' { e += 1; }
    if e == 0 { return fallback; }
    let v, ok = parse_int(b[..e]);
    if !ok || v <= 0 { return fallback; }
    if e < b.len && (b[e] == 'M' || b[e] == 'm') { return v * 1024; }
    return v;
}

extern fn c2c_cas_u64(p: u8&, expected: u64, desired: u64) -> u64 = "gs_atomic_cas_u64";
extern fn c2c_store_u64(p: u8&, val: u64) = "gs_atomic_store_u64";
extern fn c2c_load_u64(p: u8&) -> u64 = "gs_atomic_load_u64";

trusted fn c2c_spin_step(addr: u64, rounds: i64, expect_bit: u64, next_bit: u64, deadline_ns: i64) -> i64 {
    var owner: u64 = addr;
    let sl = __raw_slice_mut(owner, addr, 64);
    var completed: i64 = 0;
    for _ in 0..rounds {
        var spins: i64 = 0;
        loop {
            let cur = c2c_load_u64(sl[0]); // TTAS: read-only spin avoids stealing M-state line before peer releases!
            if cur == 2 { return completed; }
            if cur == expect_bit && c2c_cas_u64(sl[0], expect_bit, next_bit) == expect_bit { break; }
            spins += 1;
            if (spins & 1023) == 0 && clock_ns() >= deadline_ns {
                c2c_store_u64(sl[0], 2); // abort sentinel so peer exits cleanly
                return completed;
            }
        }
        completed += 1;
    }
    return completed;
}

thread_fn c2c_worker(addr: u64, total_rounds: i64, deadline_ns: i64, pin_core: i64) {
    let _ = pin_thread(pin_core);
    let _ = c2c_spin_step(addr, total_rounds, 1, 0, deadline_ns);
}

// `<25 ms` core-to-core TTAS+CAS ping-pong probe (`53C-BENCH-REAVAL-RIVALS`, EXP-AP4):
// runs unmeasured 64-round ready handshake (excludes thread-spawn + pin_thread latency!), then measures
// one-way cache-line handoff across two distinct cores (returns 0.0 if aborted early).
fn probe_c2c_ns(vcpus: i64, rounds: i64 = 16384) -> f64 {
    if vcpus < 2 || rounds <= 0 { return 0.0; }
    let pbuf, ok_a = page_alloc<u64>(64);
    defer page_free(pbuf);
    if !ok_a { return 0.0; }
    let addr = page_ptr(pbuf);
    let _ = pin_thread(0);
    let peer_core = if vcpus >= 4 { vcpus - 1 } else { 1 };
    let warmup: i64 = 64;
    let deadline_ns = clock_ns() + 20000000; // hard 20 ms cap so probe can never hang
    let wid = thread_spawn(c2c_worker, addr, warmup + rounds, deadline_ns, peer_core);
    let w_done = c2c_spin_step(addr, warmup, 0, 1, deadline_ns);
    let t0 = clock_ns();
    let done = if w_done == warmup { c2c_spin_step(addr, rounds, 0, 1, deadline_ns) } else { 0 };
    let dt = clock_ns() - t0;
    thread_wait(wid);
    if w_done < warmup || done < max(1, rounds / 4) || dt <= 0 { return 0.0; }
    return (dt as f64) / (done * 2); // 2 one-way cacheline transfers per round-trip
}

fn detect_host_sys(vcpus_out: i64&, l1_out: i64&, l2_out: i64&, l3_out: i64&,
                   vendor_out: u8[>..]&, thp_out: u8[>..]&, thp_defrag_out: u8[>..]&,
                   anon_huge_kib_out: i64&, nofile_out: i64&, paranoid_out: i64&) {
    vcpus_out = 1;
    l1_out = 32; l2_out = 256; l3_out = 8192;
    vendor_out.clear(); vendor_out.append("unknown");
    thp_out.clear(); thp_out.append("unknown");
    thp_defrag_out.clear(); thp_defrag_out.append("unknown");
    anon_huge_kib_out = 0;
    nofile_out = 0;
    paranoid_out = 2;

    if TARGET_OS == "linux" {
        l1_out = parse_sys_kib("/sys/devices/system/cpu/cpu0/cache/index0/size", 32);
        l2_out = parse_sys_kib("/sys/devices/system/cpu/cpu0/cache/index2/size", 256);
        l3_out = parse_sys_kib("/sys/devices/system/cpu/cpu0/cache/index3/size", 8192);
        var ci: u8[>..] = [];
        if read_file("/proc/cpuinfo", ci) {
            var n_proc: i64 = 0;
            var pos: i64 = 0;
            while pos < ci.len {
                let f = find_bytes(ci[pos..], "processor\t:");
                if f < 0 { break; }
                n_proc += 1;
                pos += f + 11;
            }
            if n_proc > 0 { vcpus_out = n_proc; }
            let vp = find_bytes(ci[..], "vendor_id");
            if vp >= 0 {
                let col = find_byte(ci[vp..], ':');
                if col >= 0 {
                    var s = vp + col + 1;
                    while s < ci.len && (ci[s] == ' ' || ci[s] == '\t') { s += 1; }
                    var e = s;
                    while e < ci.len && ci[e] != '\n' && ci[e] != '\r' { e += 1; }
                    if e > s { vendor_out.clear(); vendor_out.append(ci[s..e]); }
                }
            }
        }
        var thp: u8[>..] = [];
        if read_file("/sys/kernel/mm/transparent_hugepage/enabled", thp) {
            let lb = find_byte(thp[..], '[');
            let rb = if lb >= 0 { find_byte(thp[lb..], ']') } else { -1 };
            if lb >= 0 && rb > 1 { thp_out.clear(); thp_out.append(thp[lb + 1..lb + rb]); }
        }
        thp.clear();
        if read_file("/sys/kernel/mm/transparent_hugepage/defrag", thp) {
            let lb = find_byte(thp[..], '[');
            let rb = if lb >= 0 { find_byte(thp[lb..], ']') } else { -1 };
            if lb >= 0 && rb > 1 { thp_defrag_out.clear(); thp_defrag_out.append(thp[lb + 1..lb + rb]); }
        }
        var mi: u8[>..] = [];
        if read_file("/proc/meminfo", mi) {
            let ap = find_bytes(mi[..], "AnonHugePages:");
            if ap >= 0 {
                var p = ap + 14;
                while p < mi.len && (mi[p] == ' ' || mi[p] == '\t') { p += 1; }
                var e = p;
                while e < mi.len && mi[e] >= '0' && mi[e] <= '9' { e += 1; }
                if e > p {
                    let v, ok = parse_int(mi[p..e]);
                    if ok && v >= 0 { anon_huge_kib_out = v; }
                }
            }
        }
        var lims: u8[>..] = [];
        if read_file("/proc/self/limits", lims) {
            let fp = find_bytes(lims[..], "Max open files");
            if fp >= 0 {
                var p = fp + 14;
                while p < lims.len && (lims[p] == ' ' || lims[p] == '\t') { p += 1; }
                var e = p;
                while e < lims.len && lims[e] >= '0' && lims[e] <= '9' { e += 1; }
                if e > p {
                    let v, ok = parse_int(lims[p..e]);
                    if ok { nofile_out = v; }
                }
            }
        }
        var pp: u8[>..] = [];
        if read_file("/proc/sys/kernel/perf_event_paranoid", pp) {
            var e: i64 = 0;
            if e < pp.len && pp[e] == '-' { e += 1; }
            while e < pp.len && pp[e] >= '0' && pp[e] <= '9' { e += 1; }
            if e > 0 {
                let v, ok = parse_int(pp[..e]);
                if ok { paranoid_out = v; }
            }
        }
    } else {
        let np_s, ok_np = env("NUMBER_OF_PROCESSORS");
        if ok_np {
            let v, ok_i = parse_int(np_s[..]);
            if ok_i && v > 0 { vcpus_out = v; }
        }
        let pi_s, ok_pi = env("PROCESSOR_IDENTIFIER");
        if ok_pi {
            if find_bytes(pi_s[..], "GenuineIntel") >= 0 { vendor_out.clear(); vendor_out.append("GenuineIntel"); }
            else if find_bytes(pi_s[..], "AuthenticAMD") >= 0 { vendor_out.clear(); vendor_out.append("AuthenticAMD"); }
        }
    }
}

fn main() {
    let av = args();
    var out_path: u8[>..] = [];
    out_path.append(".gfork/local/metal_profile.json");
    var as_json = false;
    var self_test = false;
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        let cf = cli::parse_common_flag(a);
        if cf == cli::CommonFlag.Help {
            print("Usage: metal_probe [--out <path>] [--self-test] [--format=text|json|agent|--json]\n");
            return;
        }
        else if cf == cli::CommonFlag.FormatJson || cf == cli::CommonFlag.FormatAgent { as_json = true; }
        else if cf == cli::CommonFlag.FormatText { as_json = false; }
        else if cf == cli::CommonFlag.SelfTest { self_test = true; }
        else if a == "--out" {
            if i + 1 >= av.len { eprint("metal_probe: --out requires a path"); exit(2); }
            out_path.clear(); out_path.append(av[i + 1]); i += 1;
        }
        else if starts_with(a, "--out=") { out_path.clear(); out_path.append(a[6..]); }
        else if starts_with(a, "-") { eprint("metal_probe: unknown option `", a, "`"); exit(2); }
        i += 1;
    }

    let t_start = clock();
    if self_test {
        let c_sm = sattolo_chase(32, STRIDE_U64, 512);
        let _, _, st_fk, st_gf = probe_fma_k(4096);
        let st_lfb = probe_lfb_k(2048, 512);
        let st_c2c = probe_c2c_ns(2, 1024);
        assert(is_finite(c_sm) && c_sm > 0.0);
        assert(st_fk >= 2 && st_fk <= 8 && is_finite(st_gf) && st_gf > 0.0);
        assert(st_lfb >= 2 && st_lfb <= 16);
        assert(is_finite(st_c2c) && st_c2c >= 0.0);
        let st_pay = "{\"schema\":\"gfork.metal_profile.v2\",\"local_only\":true,\"self_test\":true,\"ok\":true}";
        var td_st: u8[>..] = [];
        var st_rcpt_dir: u8[>..] = [];
        let has_td = temp_dir(td_st) && td_st.len > 0;
        if has_td {
            fs::join(st_rcpt_dir, td_st[..], str("gfork_metal_st_", pid(), "_", time_ns())[..]);
        } else {
            st_rcpt_dir.append(".gfork/local/receipts");
        }
        defer { if has_td { let _ = fs::remove_tree(st_rcpt_dir[..]); } }
        var skey: u8[>..] = [];
        cas::key_hex("metal_probe_st1", st_pay, skey);
        // Strictly local receipt store outside `.gfork/cas`!
        let _ = cas::put_receipt(skey[..], "metal_probe", true, st_pay, st_rcpt_dir[..]);
        if as_json { print(st_pay); }
        else { print("metal_probe --self-test: PASS (sattolo_32=", c_sm, " cyc, fma_k=", st_fk, ", simd_gf=", st_gf, ", lfb_k=", st_lfb, ")"); }
        return;
    }
    if !pin_thread(1) { let _ = pin_thread(0); }

    var vcpus: i64 = 1;
    var l1_kib: i64 = 32;
    var l2_kib: i64 = 256;
    var l3_kib: i64 = 8192;
    var cpu_vendor: u8[>..] = [];
    var thp_mode: u8[>..] = [];
    var thp_defrag: u8[>..] = [];
    var anon_huge_kib: i64 = 0;
    var rlimit_nofile: i64 = 0;
    var perf_paranoid: i64 = 2;
    detect_host_sys(vcpus, l1_kib, l2_kib, l3_kib, cpu_vendor, thp_mode, thp_defrag, anon_huge_kib, rlimit_nofile, perf_paranoid);

    // 1. Memory hierarchy latencies (L1D 16KiB, L2 128KiB, L3 2MiB, DRAM 64MiB past 16MiB Zen 2 L3!)
    let c_l1 = sattolo_chase(256, STRIDE_U64, 65536);
    let c_l2 = sattolo_chase(2048, STRIDE_U64, 65536);
    let c_l3 = sattolo_chase(32768, STRIDE_U64, 32768);
    let c_dram = sattolo_chase(1048576, STRIDE_U64, 16384);

    // 2. CP-189a: STLB 4 KiB page-walk cliff
    let c_packed_4k = sattolo_chase(4096, STRIDE_U64, 32768);
    let c_stlb_4k = sattolo_chase(4096, 520, 32768);
    let stlb_cliff_cyc = if c_stlb_4k > c_packed_4k { c_stlb_4k - c_packed_4k } else { 0.0 };
    let stlb_ratio = if c_packed_4k > 0.1 { c_stlb_4k / c_packed_4k } else { 1.0 };

    // 3. FMA breakout, pext Zen 1/2 cliff, STLF, 64B split, streams (1c + allcore), & par fork overhead
    let _, _, fma_k, simd_peak_gflops = probe_fma_k(131072);
    let pext_cyc = probe_pext_cyc(16384);
    let stlf_ratio = probe_stlf_ratio(65536);
    let split64_ratio = probe_split64_ratio(131072);
    let nt_gbps, hw_gbps, seam_gbps, allcore_gbps = probe_streams();
    let par_fork_us = probe_par_fork_us(32);
    let c2c_ns = probe_c2c_ns(vcpus, 16384);

    let lfb_k: i64 = probe_lfb_k();
    let wall_ms = (clock() - t_start) * 1000.0;

    var js: u8[>..] = [];
    format(js, "{\"schema\":\"gfork.metal_profile.v2\",\"local_only\":true",
           ",\"target_os\":\"", TARGET_OS, "\",\"target_arch\":\"", TARGET_ARCH, "\"",
           ",\"vcpus\":", vcpus, ",\"cpu_vendor\":");
    json::format_string(js, cpu_vendor[..]);
    js.append(",\"thp_mode\":");
    json::format_string(js, thp_mode[..]);
    js.append(",\"thp_defrag\":");
    json::format_string(js, thp_defrag[..]);
    format(js, ",\"anon_huge_kib\":", anon_huge_kib,
           ",\"rlimit_nofile\":", rlimit_nofile,
           ",\"perf_event_paranoid\":", perf_paranoid,
           ",\"l1_kib\":", l1_kib, ",\"l2_kib\":", l2_kib, ",\"l3_kib\":", l3_kib,
           ",\"l1_cyc\":", c_l1, ",\"l2_cyc\":", c_l2, ",\"l3_cyc\":", c_l3, ",\"dram_cyc\":", c_dram,
           ",\"lfb_k\":", lfb_k, ",\"fma_k\":", fma_k,
           ",\"simd_peak_gflops\":", simd_peak_gflops, ",\"pext_cyc\":", pext_cyc,
           ",\"pext_fast\":", if pext_cyc <= 10.0 { "true" } else { "false" },
           ",\"par_fork_us\":", par_fork_us, ",\"c2c_ns\":", c2c_ns,
           ",\"stlf_ratio\":", stlf_ratio, ",\"split64_ratio\":", split64_ratio,
           ",\"nt_copy_gbps\":", nt_gbps, ",\"hw_stream_gbps\":", hw_gbps,
           ",\"page_seam_gbps\":", seam_gbps, ",\"allcore_dram_gbps\":", allcore_gbps,
           ",\"stlb_packed_cyc\":", c_packed_4k, ",\"stlb_4k_cyc\":", c_stlb_4k,
           ",\"stlb_cliff_cyc\":", stlb_cliff_cyc, ",\"stlb_ratio\":", stlb_ratio,
           ",\"probe_ms\":", wall_ms, "}\n");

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
        let _ = delete_file(out_path[..]);
        if !rename_file(tmp_path[..], out_path[..]) {
            let _ = delete_file(tmp_path[..]);
            eprint("metal_probe: failed to atomically replace ", out_path[..]);
            exit(1);
        }
    }

    // Strictly local receipt store outside `.gfork/cas` (host-specific metrics NEVER enter `.gfork/cas`!).
    var local_rcpt_dir: u8[>..] = [];
    let out_dir_p = fs::dir(out_path[..]);
    if out_dir_p.len > 0 {
        fs::join(local_rcpt_dir, out_dir_p, "receipts");
    } else {
        local_rcpt_dir.append(".gfork/local/receipts");
    }
    var rkey: u8[>..] = [];
    cas::key_hex("metal_probe1", js[..], rkey);
    let _ = cas::put_receipt(rkey[..], "metal_probe", true, js[..], local_rcpt_dir[..]);

    if as_json {
        write_stdout(js[..]);
    } else {
        print("metal_probe v2: ", out_path[..], " (", wall_ms, " ms) | vcpus=", vcpus, " vendor=", cpu_vendor[..],
              " | L1=", c_l1, "c L2=", c_l2, "c DRAM64M=", c_dram, "c | pext=", pext_cyc, "c",
              " | c2c=", c2c_ns, "ns | STLB=+", stlb_cliff_cyc, "c | allcore=", allcore_gbps, "GB/s | par_fork=", par_fork_us, "us");
    }
}
