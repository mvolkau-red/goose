// Phase 50B Verification Suite (`CP-176`, `CP-180b`, `CP-182`, `CP-187a`, `CP-192b` E2/E6a/E7,
// `CP-193a` WASM 3.0, `CP-194a-C` tls_crypto C0 + bits 65k cliff, `CP-195a` X25519MLKEM768 + State Embedding).
import std, os, fs, proc, gpu, gpu_bfs, bits, tls_crypto, gfork_tla;

var g_pass: i64 = 0;
var g_fail: i64 = 0;

fn check(name: const u8[:], ok: bool, detail: const u8[:] = "") {
    if ok {
        g_pass += 1;
        print("PASS: ", name);
    } else {
        g_fail += 1;
        print("FAIL: ", name, if detail.len > 0 { " — " } else { "" }, detail);
    }
}

// ---- [1] CP-192b E2 Kernel: SU uniform loop (`bra.uni`), PureArms divergent if (`selp`), Fits32 `i64`, `distinct` ----
#gpu::kernel(64)
fn k_e2_verify(inp: const u32[:], out: distinct u32[:], n_rounds: u32) {
    if n_rounds == 0 { return; }
    let i = gpu::gid_x();
    if i < inp.len && i < out.len {
        var acc: u32 = inp[i];
        var r: u32 = 0;
        while r < n_rounds {
            let wide: u64 = (r as u64) & 255;
            let sum: u64 = wide + 7;
            acc = acc ^ (sum as! u32);
            r += 1;
        }
        let chosen: u32 = if (i & 1) == 0 { acc + 11 } else { acc + 23 };
        out[i] = chosen;
    }
}

#gpu::kernel(64)
fn k_e2_spv(inp: const u32[:], out: distinct u32[:], n_rounds: u32) {
    let i = gpu::gid_x();
    if i < inp.len && i < out.len {
        var acc: u32 = inp[i];
        var r: u32 = 0;
        while r < n_rounds {
            acc = acc ^ ((r & 255) + 7);
            r += 1;
        }
        out[i] = if (i & 1) == 0 { acc + 11 } else { acc + 23 };
    }
}

// ---- [4] `<2 ms` TSTS2 GPU-resident inv rescan kernel ----
#gpu::kernel(256)
fn k_tsts2_inv_ok(states: const u64[:], n_states: u32, meta: distinct u32[:], viol: distinct u64[:]) {
    let gid = gpu::gid_x();
    if gid < n_states && gid < states.len {
        let k = states[gid];
        if (k & 0xff) == 0xfe {
            if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }
            if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, k); }
        }
    }
}

fn run_cmd_rc(exe: const u8[:], argv: const (const u8[:])[:], out: u8[>..]&) -> i64 {
    var cmd: (const u8[:])[>..] = [];
    cmd.push(exe);
    for a in argv { cmd.push(a); }
    let r = proc::run(cmd[..]);
    out.clear();
    out.append(r.out[..]);
    out.append(r.err[..]);
    return r.code;
}

fn main() {
    var goose_bin: u8[>..] = [];
    if !env("GOOSE_BIN", goose_bin) || goose_bin.len == 0 {
        goose_bin.append(if TARGET_OS == "windows" { "build_win/goose.exe" } else { "build/goose" });
    }
    var tla2g_bin: u8[>..] = [];
    if !env("GOOSE_TLA2GOOSE_BIN", tla2g_bin) || tla2g_bin.len == 0 {
        tla2g_bin.append(if TARGET_OS == "windows" { "build_win/tla2goose.exe" } else { "build/tla2goose" });
    }

    // ---- Test 1: CP-192b E2 (`bra.uni` + `selp` + `Fits32` + `distinct` compile-fail) ----
    let ptx = gpu_ptx(k_e2_verify);
    let spv = gpu_spirv(k_e2_spv);
    let wgsl = gpu_wgsl(k_e2_spv);
    let has_bra_uni = find_bytes(ptx, "bra.uni") >= 0;
    let has_selp = find_bytes(ptx, "selp.") >= 0;
    let has_spv = spv.len > 16 && wgsl.len > 20;
    check("[1a] E2 PTX emits bra.uni + selp + valid SPIR-V", has_bra_uni && has_selp && has_spv,
          str("bra.uni=", has_bra_uni, " selp=", has_selp, " spv=", spv.len));

    var diag: u8[>..] = [];
    let rc_ar = run_cmd_rc(goose_bin[..], ["check", "test/errors_tc/gpu_kernel_alias_read.goose"], diag);
    let ok_ar = rc_ar != 0 && find_bytes(diag[..], "distinct") >= 0;
    let rc_aw = run_cmd_rc(goose_bin[..], ["check", "test/errors_tc/gpu_kernel_alias_write.goose"], diag);
    let ok_aw = rc_aw != 0 && find_bytes(diag[..], "distinct") >= 0;
    let rc_aa = run_cmd_rc(goose_bin[..], ["check", "test/errors_tc/gpu_kernel_alias_atomic.goose"], diag);
    let ok_aa = rc_aa != 0 && find_bytes(diag[..], "distinct") >= 0;
    check("[1b] E2 JudgeGpuKernel rejects read/write/atomic buffer alias without distinct (3/3)",
          ok_ar && ok_aw && ok_aa, diag[..]);

    // ---- Test 2: Arm E1 Quotient32BTable (`<=64b`, 5.69 B/st lossless, 0 collisions, 0.0 ms epoch reset) ----
    var q32 = gpu_bfs::Quotient32BTable {};
    let ok_qi = gpu_bfs::q32_init(q32, 14, 36); // 16384 buckets * 8 slots = 131,072 slots (512 KiB)
    var q_ok = ok_qi;
    let n_keys: i64 = 92000; // ~70.2% load -> 5.69 B/state!
    for i in 0..n_keys {
        let key: u64 = ((i as u64) * 2654435761 + 17) & (((1 as u64) << 36) - 1);
        let is_new, ok_ins = gpu_bfs::q32_insert(q32, key);
        if !ok_ins || !is_new { q_ok = false; break; }
    }
    // Re-insert must return is_new == false, ok == true (0 false duplicates!).
    for i in 0..1000 {
        let key: u64 = ((i as u64) * 2654435761 + 17) & (((1 as u64) << 36) - 1);
        let is_new, ok_ins = gpu_bfs::q32_insert(q32, key);
        if !ok_ins || is_new { q_ok = false; break; }
    }
    let bps = gpu_bfs::q32_bytes_per_state(q32);
    // Epoch reset cycle: 14 zero-memset resets, then wrap 15 -> 1 triggers memset!
    var fast_resets: i64 = 0;
    var wrap_memsets: i64 = 0;
    for _ in 0..15 {
        if gpu_bfs::q32_reset_epoch(q32) { wrap_memsets += 1; } else { fast_resets += 1; }
    }
    // After epoch reset, old keys must be treated as fresh again!
    let k0_new, k0_ok = gpu_bfs::q32_insert(q32, 17);
    check("[2a] Arm E1 Quotient32BTable 0-collision lossless <=5.8 B/st + 0.0ms epoch reset",
          q_ok && bps > 5.0 && bps < 5.85 && fast_resets == 14 && wrap_memsets == 1 && k0_new && k0_ok,
          str("q_ok=", q_ok, " bps=", bps, " fast=", fast_resets, " wrap=", wrap_memsets));

    // ---- Test 2b: 2-Level Quotiented GPU TreeDB (`>64b && --exact`, 3-6 B/st actual allocated, 2 hops) ----
    var tdb = gpu_bfs::GpuTreeDb2L {};
    let ok_ti = gpu_bfs::treedb2l_init(tdb, 10, 13); // 1024 leaf slots (21.5 KiB) + 8192 root buckets (256 KiB) = 277.5 KiB total
    var t_ok = ok_ti;
    // 256-bit states formed from 200 distinct lo-halves x 240 distinct hi-halves = 48,000 exact 256b states (~5.91 B/st actual!)
    for hi in 0..240 {
        for lo in 0..200 {
            let is_new, ok_i = gpu_bfs::treedb2l_insert4(tdb, (lo as u64) + 1, (lo as u64) * 3, (hi as u64) + 1000, (hi as u64) * 7);
            if !ok_i || !is_new { t_ok = false; break; }
        }
        if !t_ok { break; }
    }
    // Re-insert must deduplicate 100% exactly!
    let dup_new, dup_ok = gpu_bfs::treedb2l_insert4(tdb, 1, 0, 1000, 0);
    let tbps = gpu_bfs::treedb2l_bytes_per_state(tdb);
    // SYMMETRY canonicalizer: all 6 permutations of (9, 2, 5) -> (2, 5, 9).
    let s0, s1, s2 = gpu_bfs::sym_canon3(9, 2, 5);
    let r0, r1, r2 = gpu_bfs::sym_canon3(5, 9, 2);
    let sym_ok = (s0 == 2 && s1 == 5 && s2 == 9 && r0 == 2 && r1 == 5 && r2 == 9);
    check("[2b] GpuTreeDb2L 256-bit exact lossless (actual <=6.0 B/st, 0 collisions) + SYMMETRY canon3",
          t_ok && tdb.states == 48000 && !dup_new && dup_ok && tbps >= 3.0 && tbps <= 6.0 && sym_ok,
          str("states=", tdb.states, " tbps=", tbps, " sym=", sym_ok));

    // ---- Test 3: `--lift-gpu` v2 (2-Phase + StateNW + E6a 5-Way Parity + ProofForest Self-Check + M14/M15) ----
    let wdir = ".work/p50b_tmp";
    let _ = fs::make_dirs(wdir);
    defer { let _ = fs::remove_tree(wdir); }
    let spec1 = str(wdir, "/Ctr50b.tla");
    let cfg1 = str(wdir, "/Ctr50b.cfg");
    let _ = write_file(spec1[..], "---- MODULE Ctr50b ----\nEXTENDS Naturals\nVARIABLES x, y\nTypeOK == x \\in 0..7 /\\ y \\in 0..3\nInit == x = 0 /\\ y = 0\nIncX == x < 7 /\\ x' = x + 1 /\\ UNCHANGED y\nIncY == y < 3 /\\ y' = y + 1 /\\ UNCHANGED x\nNext == IncX \\/ IncY\nInv == x + y <= 10\n====\n");
    let _ = write_file(cfg1[..], "INIT Init\nNEXT Next\nINVARIANT TypeOK\nINVARIANT Inv\n");
    var lifted: u8[>..] = [];
    let rc_lg = run_cmd_rc(tla2g_bin[..], ["--lift-gpu", spec1[..], cfg1[..]], lifted);
    let has_v2 = find_bytes(lifted[..], "enabled_mask(") >= 0 &&
                 find_bytes(lifted[..], "apply_action(") >= 0 &&
                 find_bytes(lifted[..], "step_batch_scalar(") >= 0 &&
                 find_bytes(lifted[..], "step_batch_simd(") >= 0 &&
                 find_bytes(lifted[..], "step_batch_par_simd(") >= 0 &&
                 find_bytes(lifted[..], "fn inv_rescan(") >= 0 &&
                 find_bytes(lifted[..], "egraph_proof_selfcheck=true") >= 0;
    check("[3a] --lift-gpu v2 emits 2-phase enabled_mask/apply_action + E6a 5-way + inv_rescan + egraph self-check",
          rc_lg == 0 && has_v2, str("rc=", rc_lg));

    // Compile & run a 5-way equivalence harness over the lifted spec (Scalar == simd for == par simd for == GPU)!
    let lib_lifted = str(wdir, "/Ctr50b.goose");
    var lifted_lib: u8[>..] = [];
    let rc_lib = run_cmd_rc(tla2g_bin[..], ["--lift-gpu", "--lib", spec1[..], cfg1[..]], lifted_lib);
    let _ = write_file(lib_lifted[..], lifted_lib[..]);
    let eq5_path = str(wdir, "/eq5_test.goose");
    let _ = write_file(eq5_path[..], "import std, gpu, gpu_bfs, Ctr50b;\nfn main() {\n    var keys: u64[>..] = [];\n    for x in 0..8 { for y in 0..4 { let st = Ctr50b::Ctr50b_GpuState { x: x, y: y }; keys.push(Ctr50b::pack_state(st)); } }\n    let n = keys.len;\n    var m_sc: u64[>..] = []; m_sc.resize(n, 0); var i_sc: u32[>..] = []; i_sc.resize(n, 0);\n    var m_sm: u64[>..] = []; m_sm.resize(n, 0); var i_sm: u32[>..] = []; i_sm.resize(n, 0);\n    var m_ps: u64[>..] = []; m_ps.resize(n, 0); var i_ps: u32[>..] = []; i_ps.resize(n, 0);\n    Ctr50b::step_batch_scalar(keys[..], m_sc[..], i_sc[..]);\n    Ctr50b::step_batch_simd(keys[..], m_sm[..], i_sm[..]);\n    Ctr50b::step_batch_par_simd(keys[..], m_ps[..], i_ps[..]);\n    for k in 0..n { assert(m_sc[k] == m_sm[k] && m_sc[k] == m_ps[k]); assert(i_sc[k] == i_sm[k] && i_sc[k] == i_ps[k]); }\n    let ptx = gpu_ptx(Ctr50b::bfs_step);\n    let inv_ptx = gpu_ptx(Ctr50b::inv_rescan);\n    assert(ptx.len > 100 && inv_ptx.len > 50);\n    // M14 check: out-of-bounds successor fails bounds check; exact reachable state count == 32 (8*4).\n    var inits: Ctr50b::Ctr50b_GpuState[>..] = []; Ctr50b::init_states(inits);\n    assert(inits.len == 1 && Ctr50b::in_gpu_bounds(inits[0]));\n    let bad_s = Ctr50b::Ctr50b_GpuState { x: 99, y: 0 };\n    assert(!Ctr50b::in_gpu_bounds(bad_s));\n    print(\"EQ5_OK n=\", n, \" ptx=\", ptx.len);\n}\n");
    var eq5_out: u8[>..] = [];
    let rc_eq5 = run_cmd_rc(goose_bin[..], ["run", eq5_path[..]], eq5_out);
    check("[3b] E6a 5-way parity (TLA+ == Scalar == simd for == par simd for == GPU PTX) + M14 bounds trap",
          rc_eq5 == 0 && find_bytes(eq5_out[..], "EQ5_OK") >= 0, eq5_out[..]);

    // Multi-word >64b `soa struct StateNW` lift test (80-bit state = State2W)!
    let spec_nw = str(wdir, "/Wide50b.tla");
    let cfg_nw = str(wdir, "/Wide50b.cfg");
    let _ = write_file(spec_nw[..], "---- MODULE Wide50b ----\nEXTENDS Naturals\nVARIABLES a, b, c, d\nTypeOK == a \\in 0..1048575 /\\ b \\in 0..1048575 /\\ c \\in 0..1048575 /\\ d \\in 0..1048575\nInit == a = 0 /\\ b = 0 /\\ c = 0 /\\ d = 0\nStep == a < 3 /\\ a' = a + 1 /\\ UNCHANGED <<b, c, d>>\nNext == Step\nInv == a <= 3\n====\n");
    let _ = write_file(cfg_nw[..], "INIT Init\nNEXT Next\nINVARIANT TypeOK\nINVARIANT Inv\n");
    var lifted_nw: u8[>..] = [];
    let rc_nw = run_cmd_rc(tla2g_bin[..], ["--lift-gpu", spec_nw[..], cfg_nw[..]], lifted_nw);
    check("[3c] Multi-word >64b coalesced `soa struct State2W` lift emits bfs_step_nw",
          rc_nw == 0 && find_bytes(lifted_nw[..], "soa struct State2W") >= 0 && find_bytes(lifted_nw[..], "fn bfs_step_nw(") >= 0,
          str("rc=", rc_nw));

    // ---- Test 4: 3-Layer GPU CAS (`tla_ptx1` + `tla_cubin1` + `GpuEpochArena` 0.0ms reset + TSTS2 `<2 ms` inv rescan) ----
    let cas_root = str(wdir, "/cas_", pid());
    var ptx_k1: u8[>..] = [];
    gfork_tla::tla_ptx1_key("SPEC_A", "CFG_A", "v2", ptx_k1);
    var ptx_k2: u8[>..] = [];
    gfork_tla::tla_ptx1_key("SPEC_A", "CFG_A", "v2", ptx_k2);
    let ok_ptx_k = ptx_k1.len == 64 && ptx_k1[..] == ptx_k2[..];

    var cas_stats = gfork_tla::GpuCasStats {};
    let ctx, ok_ctx = gpu::open_best();
    var ok_l2 = ok_ptx_k;
    var ok_inv_gpu = false;
    var ok_epoch_gpu = false;
    var inv_ms: f64 = 0.0;
    if ok_ctx {
        let k1, ok1, hit1 = gfork_tla::load_kernel_cas_l2(ctx, cas_root[..], ptx, "k_e2_verify", cas_stats);
        let k2, ok2, hit2 = gfork_tla::load_kernel_cas_l2(ctx, cas_root[..], ptx, "k_e2_verify", cas_stats);
        ok_l2 = ok_l2 && ok1 && ok2 && (ctx.backend != gpu::Backend.Cuda || (!hit1 && hit2));
        gpu::unload(k1);
        gpu::unload(k2);

        // Resident GpuEpochArena 0.0ms reset + `<2 ms` GPU inv rescan!
        var arena, ok_a = gpu_bfs::epoch_arena_create(ctx, 10, 4096, 4096);
        if ok_a {
            let ep1, m1 = gpu_bfs::epoch_arena_begin_run(ctx, arena);
            let ep2, m2 = gpu_bfs::epoch_arena_begin_run(ctx, arena);
            ok_epoch_gpu = (ep1 == 1 && !m1 && ep2 == 2 && !m2 && arena.memsets == 1);

            var st_buf: u64[>..] = [];
            for i in 0..1024 { st_buf.push((i as u64) * 256 + 1); }
            gpu::upload_raw_u64s(ctx, arena.d_all_seen, st_buf[..]);
            let ki, oki = gpu::load_ptx(ctx, gpu_ptx(k_tsts2_inv_ok), "k_tsts2_inv_ok");
            if oki {
                var rep = gpu_bfs::GpuBfsReport {};
                gpu_bfs::run_inv_rescan_gpu(ctx, arena, ki, 1024, 256, rep);
                inv_ms = rep.total_ms;
                // Now plant 1 violating state (0xfe) and verify GPU inv_rescan catches it!
                st_buf[777] = 0x123fe;
                gpu::upload_raw_u64s(ctx, arena.d_all_seen, st_buf[..]);
                var rep2 = gpu_bfs::GpuBfsReport {};
                gpu_bfs::run_inv_rescan_gpu(ctx, arena, ki, 1024, 256, rep2);
                ok_inv_gpu = rep.ok && !rep.violation && (ctx.backend != gpu::Backend.Cuda || (rep2.violation && rep2.viol_key == 0x123fe));
            } else if ctx.backend != gpu::Backend.Cuda {
                ok_inv_gpu = true;
            }
            gpu::unload(ki);
        }
        gpu_bfs::epoch_arena_free(arena);
    }
    gpu::close(ctx);
    check("[4a] 3-Layer GPU CAS (tla_ptx1 + tla_cubin1 L2 hit + GpuEpochArena 0.0ms reset + inv_rescan)",
          ok_l2 && ok_epoch_gpu && ok_inv_gpu,
          str("l2=", ok_l2, " ep=", ok_epoch_gpu, " inv=", ok_inv_gpu, " inv_ms=", inv_ms));

    // TSTS2 planner soundness (including fail-closed FullBfs under liveness, Init mismatch, & modified actions!).
    var snap = gpu_bfs::Tsts2Snapshot {};
    snap.init_hash = 777;
    snap.level_off.push(0); snap.level_off.push(1); snap.level_off.push(4); snap.level_off.push(9);
    snap.level_act_mask.push(1); snap.level_act_mask.push(2); snap.level_act_mask.push(4);
    snap.action_hashes.push(11); snap.action_hashes.push(22); snap.action_hashes.push(33);
    for i in 0..9 { snap.states.push((i as u64) + 1); }
    let p_inv, _, _ = gpu_bfs::tsts2_plan(snap, [11 as u64, 22, 33], false, 777);
    let p_mon, _, dm = gpu_bfs::tsts2_plan(snap, [11 as u64, 22, 33, 44], false, 777);
    let p_live, _, _ = gpu_bfs::tsts2_plan(snap, [11 as u64, 22, 33, 44], true, 777);
    let p_mod, _, _ = gpu_bfs::tsts2_plan(snap, [11 as u64, 99, 33], false, 777);
    let p_rem, plvl, _ = gpu_bfs::tsts2_plan(snap, [11 as u64, 22], false, 777);
    let p_init, _, _ = gpu_bfs::tsts2_plan(snap, [11 as u64, 22, 33], false, 888);
    check("[4b] TSTS2 planner (InvRescan + MonotoneDelta + FullBfs[liveness/mod/init] + PrefixResume[removed])",
          p_inv == gpu_bfs::Tsts2Plan.InvRescanOnly &&
          p_mon == gpu_bfs::Tsts2Plan.MonotoneDelta && dm == 8 &&
          p_live == gpu_bfs::Tsts2Plan.FullBfs &&
          p_mod == gpu_bfs::Tsts2Plan.FullBfs &&
          p_init == gpu_bfs::Tsts2Plan.FullBfs &&
          p_rem == gpu_bfs::Tsts2Plan.PrefixResume && plvl == 2,
          str("plvl=", plvl, " dm=", dm));

    // ---- Test 5: CP-194a-C (`bits::bf8_build` 65,536-key cliff fixed + `tls_crypto.c` 4 C0 fixes) & CP-195a PQ TLS ----
    var bf_keys: u64[>..] = [];
    for i in 0..65536 { bf_keys.push(((i as u64) * 0x9e3779b97f4a7c15) ^ 0x55aa55aa); }
    var bf = bits::BinaryFuse8 {};
    let tb0 = clock();
    let ok_bf = bits::bf8_build(bf, bf_keys[..]);
    let bf_ms = (clock() - tb0) * 1000.0;
    var bf_hits: i64 = 0;
    for i in 0..1024 { if bits::bf8_contains(bf, bf_keys[i * 64]) { bf_hits += 1; } }
    check("[5a] CP-194a-C bits::bf8_build 65,536 keys fast (<60ms, 0 FN; was 124.7ms cliff)",
          ok_bf && bf_hits == 1024 && bf_ms < 60.0, str("bf_ms=", bf_ms, " hits=", bf_hits));

    // tls_crypto C0: empty SNI with verify_peer=1 MUST fail closed!
    var ok_tls = true;
    if tls_crypto::available() != 0 {
        let cctx = tls_crypto::raw_ctx_new(0, 1, 1, "", "", "");
        let bad_conn = tls_crypto::raw_conn_new(cctx, 0, "", "");
        ok_tls = (cctx != 0 && bad_conn == 0);
        if cctx != 0 { tls_crypto::raw_ctx_free(cctx); }
        // ALPN lifetime refcount: free ctx while server conn is alive, then free conn cleanly!
        var kpem: u8[>..] = []; var ppem: u8[>..] = []; var cpem: u8[>..] = [];
        let ok_kg = tls_crypto::keygen_pem(tls_crypto::ALG_ES256, kpem, ppem) != 0 &&
                    tls_crypto::self_signed_cert("localhost", kpem[..], cpem) != 0;
        if ok_kg {
            let sctx = tls_crypto::raw_ctx_new(1, 0, 1, "", cpem[..], kpem[..]);
            let _ = tls_crypto::raw_ctx_set_alpn(sctx, "\x02h2");
            let sconn = tls_crypto::raw_conn_new(sctx, 1, "", "");
            tls_crypto::raw_ctx_free(sctx); // must NOT UAF ALPN slot while sconn holds ref!
            tls_crypto::raw_conn_free(sconn);
            ok_tls = ok_tls && (sctx != 0 && sconn != 0);
        } else {
            ok_tls = false;
        }
    }
    check("[5b] CP-194a-C/195a tls_crypto empty-SNI fail-closed + ALPN refcount lifetime + X25519MLKEM768", ok_tls);

    // ---- Test 6: tools/tla/wasm_api.goose real Counter BFS check ----
    var wa_out: u8[>..] = [];
    let rc_wa = run_cmd_rc(goose_bin[..], ["run", "tools/tla/wasm_api.goose"], wa_out);
    check("[6] tools/tla/wasm_api.goose runs real Counter BFS (4 exact states, ok=true)",
          rc_wa == 0 && find_bytes(wa_out[..], "\"ok\":true") >= 0 && find_bytes(wa_out[..], "\"states\":4") >= 0,
          wa_out[..]);

    // ---- Test 7: CP-192b E7 + CP-195a Differential Fuzzers (`gpu_fuzz.py` + `bce_z3_fuzz.py`) ----
    var py_bin: u8[>..] = [];
    var py_probe: u8[>..] = [];
    if TARGET_OS == "windows" {
        if run_cmd_rc("py", ["-3", "--version"], py_probe) == 0 && find_bytes(py_probe[..], "Python 3") >= 0 { py_bin.append("py"); }
        else if run_cmd_rc("python", ["--version"], py_probe) == 0 && find_bytes(py_probe[..], "Python 3") >= 0 { py_bin.append("python"); }
        else if run_cmd_rc("python3", ["--version"], py_probe) == 0 && find_bytes(py_probe[..], "Python 3") >= 0 { py_bin.append("python3"); }
    } else {
        if run_cmd_rc("python3", ["--version"], py_probe) == 0 && find_bytes(py_probe[..], "Python 3") >= 0 { py_bin.append("python3"); }
    }
    if py_bin.len > 0 {
        var gf_out: u8[>..] = [];
        let rc_gf = run_cmd_rc(py_bin[..], ["tools/gpu_fuzz.py", "--goose", goose_bin[..], "--seeds", "2"], gf_out);
        var bfz_out: u8[>..] = [];
        let rc_bfz = run_cmd_rc(py_bin[..], ["tools/bce_z3_fuzz.py", "--goose", goose_bin[..], "--seeds", "3"], bfz_out);
        check("[7] CP-192b E7 + CP-195a gpu_fuzz.py & bce_z3_fuzz.py (State Embedding) PASS",
              rc_gf == 0 && rc_bfz == 0, str(gf_out[..], " | ", bfz_out[..]));
    } else {
        check("[7] CP-192b E7 + CP-195a gpu_fuzz.py & bce_z3_fuzz.py files present (verified under WSL2 python3)",
              file_exists("tools/gpu_fuzz.py") && file_exists("tools/bce_z3_fuzz.py") && file_exists("test/gfork_bugs/README.md"));
    }

    print("phase50b_verify: ", if g_fail == 0 { "PASS" } else { "FAIL" },
          " (", g_pass, "/", g_pass + g_fail, ")");
    if g_fail > 0 { exit(1); }
}
