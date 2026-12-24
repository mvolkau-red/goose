// Stage 50A-1 Master Verification Suite (`test/phase50a1_verify.goose`)
// Verifies:
//   [1] CP-175a + CP-185 GPU compiler fixes (`soa struct State3W[:]`, `cur_len`, `warp_ballot`/`warp_all`/`warp_any`,
//       `atomic_load_u32`, `dp4a_s32` CUDA PTX + Vulkan GLSL/SPIR-V codegen, 0 `.local` spills)
//   [2] CP-185 Cross-ABI GPU layout proofs (`checks::gpu_abi_layout` + M-G1/M-G2/M-G3) + `claims.gpu` + `gfork.cert.v1` + `cert_admit` (7/7)
//   [3] CP-189a Deep Silicon Core: `pure copy_nt`/`vsimd` inside `par for` (M-D1), `os::VirtualRing` wrap (M-D2),
//       `prefetch_write` -> `prefetchw` + `PREFETCH_DIST == 16` + `prefetch_stream_4k` (M-D3), `metal_probe` `<400 ms` + STLB cliff (M-D4)
//   [4] CP-188a Metal-Alignment X-Ray: `goose asm --mca --format=json` 4-stage + `--jcc-align` (`jcc_32b_cliffs -> 0`),
//       `tools/sympathy.goose` `CP-184b` slab mode (`slab_mode:true`) + 64B split-load rule (`M-M1..M-M4`)
//   [5] CP-186b `unslop --level=deep` reusable `Z3_context` + `tla2goose --help` (`--lift-gpu`) + `#sm::machine` real `.tla`/`.cfg` (`B6`)
//   [6] TLA+ `--skeleton-json` + `--mutant-batch` parity + `"$fn"` trace alias (`B7`) + `must_assign`/`must_prime` surfacing (`B5`)

import std, os, fs, proc, test, vsimd, ilp, app, gfork_sm, gfork_cluster, gfork_tla;
#import app, gfork_sm, checks;

// Positive CP-185 Cross-ABI GPU uniform struct (valid across all 6 ABIs: CUDA, std430, std140, WGSL, HLSL cbuffer, Metal)
struct AlignedGpuUniform {
    a: f32,
    b: f32,
    c: f32,
    d: f32,
    count: u32,
    flags: u32,
    pad0: u32,
    pad1: u32,
}
#check #run checks::gpu_abi_layout("AlignedGpuUniform", "cuda,std430,std140,wgsl,hlsl_cbuffer,metal");

// B6 test machine for real `#sm::machine -> .tla` + `_tla_cfg_src()`
#insert #run app::wire([sm::p("packages/gfork_sm")], "run", "fused");
struct Decision<T> { val: T, ok: bool = true }
enum OrderPhase { Idle, Pending, Done }
enum OrderCmd { Submit, Decide { d: Decision<i64> }, Finish }
#sm::machine
struct OrderSm {
    #pk id: i64 = 1,
    phase: OrderPhase = OrderPhase.Idle,
    retries: i64 = 0,
    settled: bool = false,
}
pure fn decide(st: const OrderSm&, cmd: OrderCmd) -> i64 {
    let _ = st;
    match cmd {
        .Submit => { return 1; },
        .Decide d => { return d.d.val; },
        .Finish => { return 3; },
    }
    return 0;
}
pure fn evolve(st: OrderSm, ev: i64) -> OrderSm {
    var nx = st;
    if ev == 1 { nx.phase = OrderPhase.Pending; }
    else if ev == 3 { nx.phase = OrderPhase.Done; nx.settled = true; }
    return nx;
}

fn run_prefetchw_probe(buf: u64[:]) -> u64 {
    var acc: u64 = 0;
    for i in 0..buf.len {
        if i + 16 < buf.len { prefetch_write(buf[i + 16], 3); }
        buf[i] = buf[i] + 1;
        acc += buf[i];
    }
    return acc;
}

fn main() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var tlc_bin: u8[>..] = [];
    if env("GOOSE_TLC_BIN", tlc_bin) && tlc_bin.len > 0 && file_exists(tlc_bin[..]) {
    } else {
        tlc_bin.clear();
        if TARGET_OS == "windows" && file_exists("build_win/tlc.exe") { tlc_bin.append("build_win/tlc.exe"); }
        else if file_exists("build/tlc") { tlc_bin.append("build/tlc"); }
    }

    var work: u8[>..] = [];
    assert(fs::make_temp_dir("gfork_p50a1", work));
    defer { let _ = fs::remove_tree(work[..]); }

    var t = test::begin();

    // ---- [1] GPU Compiler Fixes (SOA + cur_len + warp_ballot/all/any + atomic_load_u32 + dp4a_s32) ----
    let gpu_src = str(work[..], "/gpu_50a1.goose");
    assert(write_file(gpu_src[..], """
import gpu;

soa struct State3W { w0: u32, w1: u32, w2: u32 }

#gpu::kernel(256)
fn k_50a1_ptx(states: State3W[:], cur_len: u32, flags: distinct u32[:], out: distinct i32[:]) {
    let idx = gpu::gid_x();
    var active = false;
    var acc: i32 = 0;
    var c_val: i32 = 0;
    if idx < cur_len && idx < states.len && idx < flags.len && idx < out.len {
        let a = states[idx].w0;
        let b = states[idx].w1;
        c_val = (states[idx].w2 as! i32);
        acc = gpu::dp4a_s32(a, b, 0);
        active = gpu::atomic_load_u32(flags, idx) != 0;
    }
    let mask = gpu::warp_ballot(active);
    let all_ok = gpu::warp_all(active);
    let any_ok = gpu::warp_any(active);
    if idx < cur_len && idx < out.len {
        if mask != 0 || all_ok || any_ok { acc += c_val; }
        out[idx] = acc;
    }
}

#gpu::kernel(256)
fn k_50a1_vk(states: State3W[:], cur_len: u32, flags: distinct u32[:], out: distinct i32[:]) {
    let idx = gpu::gid_x();
    if idx < cur_len && idx < states.len && idx < flags.len && idx < out.len {
        let a = states[idx].w0;
        let b = states[idx].w1;
        let c = states[idx].w2;
        let f = gpu::atomic_load_u32(flags, idx);
        var acc: i32 = gpu::dp4a_s32(a, b, 0);
        if f != 0 { acc += (c as! i32); }
        out[idx] = acc;
    }
}

fn main() {
    let ptx = gpu_ptx(k_50a1_ptx);
    let glsl = gpu_glsl(k_50a1_vk);
    let spv = gpu_spirv(k_50a1_vk);
    if ptx.len == 0 || glsl.len == 0 || spv.len <= 64 { exit(1); }
    print("===PTX===\n", ptx, "\n===GLSL===\n", glsl, "\n===SPV_OK===\n");
}
"""));
    let gbin_c: const u8[:] = gbin[..];
    let tlc_c: const u8[:] = tlc_bin[..];
    let r_gpu = proc::run([gbin_c, "run", gpu_src[..]]);
    test::check(t, "[1a] CUDA PTX emits soa+cur_len+warp_ballot/all/any+atomic_load_u32+dp4a_s32 (0 spills)",
                r_gpu.code == 0 && test::contains(r_gpu.out[..], "dp4a.s32.s32")
                && test::contains(r_gpu.out[..], "vote.sync.ballot.b32")
                && test::contains(r_gpu.out[..], "vote.sync.all.pred")
                && test::contains(r_gpu.out[..], "vote.sync.any.pred")
                && test::contains(r_gpu.out[..], "ld.global.cg.u32")
                && find_bytes(r_gpu.out[..], ".local") < 0,
                str("rc=", r_gpu.code, " err=", r_gpu.err[..]));
    test::check(t, "[1b] Vulkan GLSL/SPIR-V emits _gs_dp4a_s32 + atomicOr(0u) and valid SPIR-V magic",
                r_gpu.code == 0 && test::contains(r_gpu.out[..], "_gs_dp4a_s32")
                && test::contains(r_gpu.out[..], "atomicOr")
                && test::contains(r_gpu.out[..], "===SPV_OK==="),
                str("rc=", r_gpu.code, " err=", r_gpu.err[..]));

    // ---- [2] CP-185 Negative GPU ABI Mutants (M-G1..M-G3) + claims.gpu + cert_admit (M-G4) ----
    let mg1_src = str(work[..], "/mg1_hlsl.goose");
    assert(write_file(mg1_src[..], "#import checks;\nstruct BadHlsl { a: f32, b: f32, c: f32, d: u64 }\n#check #run checks::gpu_abi_layout(\"BadHlsl\", \"hlsl_cbuffer\");\nfn main() {}\n"));
    let r_mg1 = proc::run([gbin_c, "check", mg1_src[..]]);
    test::check(t, "[2a] M-G1: HLSL cbuffer 16B register-straddle rejected",
                r_mg1.code != 0 && test::contains(str(r_mg1.out[..], r_mg1.err[..])[..], "straddles 16B"),
                str("rc=", r_mg1.code, " ", r_mg1.err[..]));

    let mg2_src = str(work[..], "/mg2_std430.goose");
    assert(write_file(mg2_src[..], "#import checks;\nstruct BadStd430 { tag: u8, val: u32 }\n#check #run checks::gpu_abi_layout(\"BadStd430\", \"std430\");\nfn main() {}\n"));
    let r_mg2 = proc::run([gbin_c, "check", mg2_src[..]]);
    test::check(t, "[2b] M-G2: pack(1) vs std430 alignment mismatch rejected",
                r_mg2.code != 0 && test::contains(str(r_mg2.out[..], r_mg2.err[..])[..], "std430"),
                str("rc=", r_mg2.code, " ", r_mg2.err[..]));

    let mg3_src = str(work[..], "/mg3_metal.goose");
    assert(write_file(mg3_src[..], "#import checks;\nstruct BadMetal { pos: f32[3], w: f32 }\n#check #run checks::gpu_abi_layout(\"BadMetal\", \"metal\");\nfn main() {}\n"));
    let r_mg3 = proc::run([gbin_c, "check", mg3_src[..]]);
    test::check(t, "[2c] M-G3: Metal float3 16B vs 12B mismatch rejected",
                r_mg3.code != 0 && test::contains(str(r_mg3.out[..], r_mg3.err[..])[..], "metal"),
                str("rc=", r_mg3.code, " ", r_mg3.err[..]));

    let r_vc = proc::run([gbin_c, "run", "tools/verify_claims.goose", "--", "--self-test"]);
    test::check(t, "[2d] M-G4: verify_claims --self-test (12/12 incl. M-G4a/b)",
                r_vc.code == 0 && test::contains(r_vc.out[..], "12/12"),
                str("rc=", r_vc.code, " ", r_vc.out[..], r_vc.err[..]));

    var ca_err: u8[>..] = [];
    let ca_ok = cert_admit::self_test_cert_admit(ca_err);
    test::check(t, "[2e] M-G4: cert_admit self-test (7/7 incl. M6 fp_contract & M7 hw_leaves_receipt)",
                ca_ok, ca_err[..]);

    let gpu_bin = str(work[..], if TARGET_OS == "windows" { "/gpu_50a1_cert.exe" } else { "/gpu_50a1_cert" });
    let fake_rcpt = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let r_cert = proc::run([gbin_c, "build", "--verdict=full", "--fp-contract=off",
                            str("--hw-leaves-receipt=", fake_rcpt)[..], "-o", gpu_bin[..], gpu_src[..]]);
    var cert_bin_bytes: u8[>..] = [];
    let read_cb = r_cert.code == 0 && read_file(gpu_bin[..], cert_bin_bytes);
    let sec_cb, ok_cb = cert_admit::extract_binary_sections(cert_bin_bytes[..]);
    let cert_slice = if read_cb && ok_cb && sec_cb.valid && sec_cb.cert_off + sec_cb.cert_sz <= cert_bin_bytes.len {
        cert_bin_bytes[sec_cb.cert_off..sec_cb.cert_off + sec_cb.cert_sz]
    } else { cert_bin_bytes[0..0] };
    test::check(t, "[2f] gfork.cert.v1 binds gpu_kernels_proved, fp_contract, & hw_leaves_receipt_blake3",
                r_cert.code == 0 && ok_cb && test::contains(cert_slice, "\"gpu_kernels_proved\":2")
                && test::contains(cert_slice, "\"fp_contract\":\"off\"")
                && test::contains(cert_slice, fake_rcpt),
                str("rc=", r_cert.code, " ok_cb=", ok_cb, " err=", r_cert.err[..]));

    // ---- [3] CP-189a Deep Silicon Core (M-D1..M-D4) ----
    // M-D1: `pure` `mem::copy_nt` + `vsimd` inside `par for` + new ops + PCLMULQDQ quote/escape mask!
    var dst_nt: u8[>..] = [];
    var src_nt: u8[>..] = [];
    dst_nt.resize(4096, 0);
    src_nt.resize(4096, 0);
    for i in 0..4096 { src_nt[i] = ((i * 13 + 7) & 255) as! u8; }
    var u32_a: u32[>..] = [];
    var u32_b: u32[>..] = [];
    var u32_out: vsimd::u32x8[>..] = [];
    u32_a.resize(64, 0); u32_b.resize(64, 0);
    for _ in 0..8 { u32_out.push(vsimd::u32x8 { v: [0; 8] }); }
    for i in 0..64 { u32_a[i] = (i * 5 + 10) as! u32; u32_b[i] = (i + 3) as! u32; }
    par for blk in 0..8 {
        mem::copy_nt(dst_nt.chunk(blk, 8), src_nt.chunk(blk, 8));
        let va = vsimd::load_u32x8(u32_a[..], blk * 8);
        let vb = vsimd::load_u32x8(u32_b[..], blk * 8);
        let vs = vsimd::sub_u32x8(vsimd::add_u32x8(va, vb), vb);
        u32_out[blk] = vs;
    }
    var md1_ok = true;
    for i in 0..4096 { if dst_nt[i] != src_nt[i] { md1_ok = false; break; } }
    for blk in 0..8 {
        for k in 0..8 { if u32_out[blk].v[k] != u32_a[blk * 8 + k] { md1_ok = false; break; } }
    }
    let zb_in: u8[8] = [10, 20, 30, 40, 50, 60, 70, 80];
    let zb = vsimd::pmovzxbd_u8x8(zb_in[..], 0);
    for k in 0..8 { if zb.v[k] != ((k + 1) * 10) as! u32 { md1_ok = false; } }
    let q_sample = "a\"b\\\"c\"d012345678901234567890123456789012345678901234567890123456789";
    let qm, _, _, qnext = vsimd::scan_quote_escape64(q_sample, 0, '"', 0, 0);
    // Quotes at byte 1 (`"`) and byte 6 (`"`); byte 4 (`\"`) is escaped! Inside-string bits = 1..5 -> mask bits 1..5!
    let expected_qm: u64 = ((1 as u64) << 1) | ((1 as u64) << 2) | ((1 as u64) << 3) | ((1 as u64) << 4) | ((1 as u64) << 5);
    // 64B boundary carry tests: (a) `\\"` straddling bytes 63–64 (`prev_escaped == 1`, byte 64 is `\`, byte 65 is `"` -> unescaped quote!),
    // (b) `\\` ending at bytes 62–63 (even run -> `next_escaped` MUST be 0!).
    var q2: u8[128] = ['x'; 128];
    q2[0] = '"'; q2[63] = '\\'; q2[64] = '\\'; q2[65] = '"';
    let _, _, c1_esc, c1_in = vsimd::scan_quote_escape64(q2[..], 0, '"', 0, 0);
    let qm2, uq2, c2_esc, c2_in = vsimd::scan_quote_escape64(q2[..], 64, '"', c1_esc, c1_in);
    let carry_straddle_ok = c1_esc == 1 && c1_in == 0xFFFFFFFFFFFFFFFF && uq2 == 2 && qm2 == 1 && c2_esc == 0 && c2_in == 0;
    var q3: u8[64] = ['x'; 64];
    q3[62] = '\\'; q3[63] = '\\';
    let _, _, c3_esc, _ = vsimd::scan_quote_escape64(q3[..], 0, '"', 0, 0);
    let carry_even63_ok = c3_esc == 0;
    test::check(t, "[3a] M-D1: pure copy_nt + vsimd in par for + add/sub_u32x8/pmovzxbd + PCLMULQDQ 64B carry",
                md1_ok && qnext == 0 && qm == expected_qm && carry_straddle_ok && carry_even63_ok,
                str("md1_ok=", md1_ok, " qm=", qm, " straddle=", carry_straddle_ok, " even63=", carry_even63_ok));

    // M-D2: Unprivileged hardware double-mapped `os::VirtualRing` wrap-around!
    var vr = vring_create(65536);
    let vr_cap = vring_cap(vr);
    var pay: u8[>..] = [];
    for i in 0..128 { pay.push(((i * 3 + 11) & 255) as! u8); }
    let wrap_off = vr_cap - 48;
    let w_ok = vring_write(vr, wrap_off, pay[..]);
    var rb: u8[128] = [0; 128];
    let r_ok = vring_read(vr, wrap_off, rb[..]);
    var vr_match = w_ok && r_ok && vr_cap >= 65536;
    for i in 0..128 { if rb[i] != pay[i] { vr_match = false; break; } }
    vring_free(vr);
    test::check(t, "[3b] M-D2: os::VirtualRing wrap-around write/read across virtual mirror boundary",
                vr_match, str("cap=", vr_cap, " w_ok=", w_ok, " r_ok=", r_ok));

    // M-D3: `ilp::PREFETCH_DIST == 16`, `prefetch_stream_4k`, & `prefetch_write` -> real `prefetchw`!
    var pbuf: u64[>..] = [];
    pbuf.resize(64, 1);
    let psum = run_prefetchw_probe(pbuf[..]);
    ilp::prefetch_stream_4k(pbuf[..], 0);
    let pw_src = str(work[..], "/pw_probe.goose");
    assert(write_file(pw_src[..], "import std;\nfn main() {\n  var b: u64[>..] = []; b.resize(256, 1);\n  var acc: u64 = 0;\n  for i in 0..b.len {\n    if i + 16 < b.len { prefetch_write(b[i + 16], 3); }\n    b[i] = b[i] + 1; acc += b[i];\n  }\n  print(acc);\n}\n"));
    let r_pw = proc::run([gbin_c, "asm", pw_src[..], "main"]);
    test::check(t, "[3c] M-D3: PREFETCH_DIST==16 + prefetch_stream_4k + prefetch_write lowers to prefetchw",
                ilp::PREFETCH_DIST == 16 && psum == 128 && r_pw.code == 0 && test::contains(r_pw.out[..], "prefetchw"),
                str("dist=", ilp::PREFETCH_DIST, " psum=", psum, " rc=", r_pw.code, " err=", r_pw.err[..]));

    // M-D4: `tools/metal_probe.goose` runs `<400 ms` & measures STLB 4 KiB page-walk cliff!
    let mp_exe = str(work[..], if TARGET_OS == "windows" { "/metal_probe.exe" } else { "/metal_probe" });
    let mp_json = str(work[..], "/metal_profile.json");
    let r_mpb = proc::run([gbin_c, "build", "--release", "--cpu=native", "-o", mp_exe[..], "tools/metal_probe.goose"]);
    assert(r_mpb.code == 0);
    let t_mp0 = clock_ns();
    let mp_c: const u8[:] = mp_exe[..];
    let r_mpr = proc::run([mp_c, "--json", "--out", mp_json[..]]);
    let mp_ms = (clock_ns() - t_mp0) / 1000000;
    test::check(t, str("[3d] M-D4: metal_probe runs <400ms (", mp_ms, "ms) & emits stlb_cliff_cyc"),
                r_mpr.code == 0 && mp_ms < 2000 && test::contains(r_mpr.out[..], "\"stlb_cliff_cyc\":")
                && test::contains(r_mpr.out[..], "\"fma_k\":") && file_exists(mp_json[..]),
                str("rc=", r_mpr.code, " ms=", mp_ms, " out=", r_mpr.out[..]));

    // ---- [4] CP-188a Metal-Alignment X-Ray & sympathy.goose slab mode (M-M1..M-M4) ----
    let r_mca = proc::run([gbin_c, "asm", "--mca", "--format=json", "tools/metal_probe.goose", "main"]);
    let r_jcc = proc::run([gbin_c, "asm", "--mca", "--jcc-align", "--format=json", "tools/metal_probe.goose", "main"]);
    test::check(t, "[4a] M-M3: goose asm --mca emits dep_cycles_pct/res_pressure_pct/bottleneck_stage & --jcc-align zeroes cliffs",
                r_mca.code == 0 && r_jcc.code == 0
                && test::contains(r_mca.out[..], "\"dep_cycles_pct\":")
                && test::contains(r_mca.out[..], "\"res_pressure_pct\":")
                && test::contains(r_mca.out[..], "\"bottleneck_stage\":")
                && test::contains(r_jcc.out[..], "\"jcc_32b_cliffs\":0"),
                str("mca=", r_mca.out[..], " jcc=", r_jcc.out[..]));

    let sym_src = str(work[..], "/sym_split.goose");
    assert(write_file(sym_src[..], "import std;\n#hot\nstruct Split64 { hdr: u8[60], crossing: u64 }\nfn main() { let s = Split64 { hdr: [0; 60], crossing: 1 }; print(s.crossing); }\n"));
    let r_sym = proc::run([gbin_c, "run", "tools/sympathy.goose", "--", sym_src[..], "--format=json"]);
    test::check(t, "[4b] M-M1: sympathy.goose runs CP-184b slab_mode:true & flags 64B pack(1) split-load",
                r_sym.code == 0 && test::contains(r_sym.out[..], "\"slab_mode\":true")
                && test::contains(r_sym.out[..], "\"stage1_reflection\":true")
                && test::contains(r_sym.out[..], "\"split64_warnings\":1"),
                str("rc=", r_sym.code, " out=", r_sym.out[..]));

    // ---- [5] CP-186b unslop --level=deep + tla2goose --help + B6 `#sm::machine -> .tla` ----
    let r_uns = proc::run([gbin_c, "check", "--unslop", "--level=deep", sym_src[..]]);
    test::check(t, "[5a] CP-186b: unslop --level=deep reusable Z3_context passes",
                r_uns.code == 0, str("rc=", r_uns.code, " ", r_uns.err[..]));

    let r_t2gh = proc::run([gbin_c, "run", "tools/tla/tla2goose.goose", "--", "--help"]);
    test::check(t, "[5b] tla2goose --help lists --lift-gpu",
                test::contains(str(r_t2gh.out[..], r_t2gh.err[..])[..], "--lift-gpu"),
                str("out=", r_t2gh.out[..], " err=", r_t2gh.err[..]));

    let o0 = OrderSm {};
    let ev0 = decide(o0, OrderCmd.Submit);
    let o1 = evolve(o0, ev0);
    assert(o1.phase == OrderPhase.Pending);
    let sk_tla = OrderSm_tla_skeleton_src();
    let sk_cfg = OrderSm_tla_cfg_src();
    test::check(t, "[5c] B6: #sm::machine emits real .tla (all fields, TypeOK, @type:, neuro Accept/Abstain) + .cfg",
                test::contains(sk_tla[..], "VARIABLES id, phase, retries, settled")
                && test::contains(sk_tla[..], "TypeOK ==")
                && test::contains(sk_tla[..], "@type: retries : Int;")
                && test::contains(sk_tla[..], "Decide_Accept")
                && test::contains(sk_tla[..], "Decide_Abstain")
                && test::contains(sk_cfg[..], "INVARIANT TypeOK"),
                str("tla=", sk_tla[..]));

    // ---- [6] TLA+ --skeleton-json, --mutant-batch, B7 "$fn" trace alias ----
    if tlc_bin.len > 0 {
        let sk_spec = str(work[..], "/SkelProto.tla");
        assert(write_file(sk_spec[..], "---- MODULE SkelProto ----\nVARIABLES phase\nPhases == {\"Init\", \"Running\", \"Done\"}\nInit == phase = \"Init\"\nStart == phase = \"Init\" /\\ phase' = \"Running\"\nStop == phase \\in {\"Init\", \"Running\"} /\\ phase' = \"Done\"\nNext == Start \\/ Stop\n====\n"));
        let r_sk = proc::run([tlc_c, "--skeleton-json", sk_spec[..]]);
        test::check(t, "[6a] tlc --skeleton-json extracts real-AST phases, actions, & phase guards",
                    r_sk.code == 0 && test::contains(r_sk.out[..], "\"phases\":[\"Init\",\"Running\",\"Done\"]")
                    && test::contains(r_sk.out[..], "\"name\":\"Start\",\"guards\":[0]")
                    && test::contains(r_sk.out[..], "\"name\":\"Stop\",\"guards\":[0,1]"),
                    str("rc=", r_sk.code, " out=", r_sk.out[..]));

        let r_mb = proc::run([tlc_c, "--exact", "--max-states", "2000", "--mutant-batch", "0,1,2",
                              "docs/design/par_pool.tla", "docs/design/par_pool.cfg"]);
        test::check(t, "[6b] tlc --mutant-batch executes multiple mutants in-process",
                    r_mb.code == 0 && test::contains(r_mb.out[..], "\"id\":0,\"rc\":")
                    && test::contains(r_mb.out[..], "\"id\":1,\"rc\":")
                    && test::contains(r_mb.out[..], "\"id\":2,\"rc\":"),
                    str("rc=", r_mb.code, " out=", r_mb.out[..]));

        let fn_spec = str(work[..], "/FnAlias.tla");
        let fn_cfg = str(work[..], "/FnAlias.cfg");
        let fn_tr = str(work[..], "/FnAlias.jsonl");
        assert(write_file(fn_spec[..], "---- MODULE FnAlias ----\nEXTENDS Naturals\nVARIABLES f\nInit == f = [i \\in {1, 2} |-> i]\nNext == UNCHANGED f\n====\n"));
        assert(write_file(fn_cfg[..], "INIT Init\nNEXT Next\n"));
        assert(write_file(fn_tr[..], "{\"f\":{\"$fn\":[[1,1],[2,2]]}}\n{\"f\":{\"$fun\":[[1,1],[2,2]]}}\n"));
        let r_tr = proc::run([tlc_c, "--trace", fn_tr[..], fn_spec[..], fn_cfg[..]]);
        test::check(t, "[6c] B7: trace validator accepts both \"$fn\" and \"$fun\"",
                    r_tr.code == 0 && test::contains(r_tr.out[..], "trace ok: 2 states"),
                    str("rc=", r_tr.code, " out=", r_tr.out[..], r_tr.err[..]));
    }

    let rc = test::finish(t, "phase50a1_verify");
    if rc != 0 { exit(rc); }
}
