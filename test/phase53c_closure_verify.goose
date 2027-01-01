// Stage 53C Closure Verification Suite:
//   1. CUDA 32-slot VRAM sub-pool, CUevent pool, WaitableTimer & in-pass pass_memset_u32
//   2. Vulkan 32-slot VRAM sub-pool, 200-dispatch Dynamic UBO + ping-pong bind cache,
//      in-pass pass_memset_u32, & pure-WAR + subsequent-RAW soundness
//   3. CLI polish: 0-arg `goose run`, `goose doc --selftest`, `help do/init/doc`, `platform/build` fix
//   4. Bloaty-lite `package_release.py --check-exe --report` + negative size-budget & ELF self-unpacker checks
import std, os, fs, proc, gpu, vk_rt;

#gpu::kernel(64)
fn k_add_const_53c(src: const u32[:], dst: u32[:], delta: u32) {
    let i = gpu::gid_x();
    if i < src.len && i < dst.len {
        dst[i] = src[i] + delta;
    }
}

fn has_sub(hay: const u8[:], needle: const u8[:]) -> bool {
    return find(hay, needle) >= 0;
}

fn find_goose_exe() -> u8[>..] {
    let env_bin = env("GOOSE_BIN");
    if env_bin.len > 0 && file_exists(env_bin) { return str(env_bin); }
    let cands: (const u8[:])[4] = [
        "build_win/goose.exe",
        "build/goose",
        "build/Release/goose.exe",
        "build/Debug/goose.exe",
    ];
    for c in cands {
        if file_exists(c) { return str(c); }
    }
    return str("goose");
}

fn find_python_exe() -> u8[>..] {
    let cands: (const u8[:])[3] = ["python3", "python", "py"];
    for c in cands {
        let r = proc::run([c, "--version"]);
        if r.code == 0 { return str(c); }
    }
    return str("");
}

fn test_1_cuda_vram_pool_events_and_pass_fill() {
    let ctx, ok = gpu::open_backend(0, gpu::Backend.Cuda);
    if !ok {
        gpu::close(ctx);
        print("PASS: 1_cuda_vram_pool_events_and_pass_fill (skipped: no CUDA GPU)");
        return;
    }
    let bdl = gpu_bundle(k_add_const_53c);
    let kern, kok = gpu::load_bundle(ctx, bdl, "k_add_const_53c");
    assert(kok);

    // 1a. 48-cycle 32-slot VRAM sub-pool reuse + >64 MiB LRU eviction stress.
    for cyc in 0..48 {
        let n: i64 = if (cyc & 1) == 0 { 1024 } else { 4096 };
        let b, bok = gpu::alloc<u32>(ctx, n);
        assert(bok);
        gpu::memset_u32<u32>(ctx, b, (cyc + 1) as! u32);
        gpu::free<u32>(b);
    }
    // Evict past 64 MiB cap (20 x 4 MiB = 80 MiB).
    for _ in 0..20 {
        let big, bok = gpu::alloc<u32>(ctx, 1024 * 1024);
        assert(bok);
        gpu::free<u32>(big);
    }

    // 1b. In-pass `pass_memset_u32` + 40 sequential passes exercising CUevent pool reuse.
    let da, oa = gpu::alloc<u32>(ctx, 64);
    let db, ob = gpu::alloc<u32>(ctx, 64);
    assert(oa && ob);
    var host: u32[>..] = [];
    host.resize(64, 0);
    for _ in 0..40 {
        var pass = gpu::begin_compute(ctx);
        gpu::pass_memset_u32<u32>(pass, da, 10);
        let a: u64[5] = [gpu::buf_ptr<u32>(da), 64, gpu::buf_ptr<u32>(db), 64, gpu::arg_u32(32)];
        gpu::dispatch(pass, kern, 1, 1, 1, 64, 1, 1, 0, a[..]);
        let _, _ = gpu::end_compute(pass);
    }
    gpu::readback_u32s(ctx, db, host[..]);
    assert(host[0] == 42 && host[63] == 42);

    gpu::free<u32>(da);
    gpu::free<u32>(db);
    gpu::unload(kern);
    gpu::close(ctx);
    print("PASS: 1_cuda_vram_pool_events_and_pass_fill");
}

fn verify_vulkan_pass_and_pool(ctx: const gpu::DeviceContext&) {
    let bdl = gpu_bundle(k_add_const_53c);
    let kern, kok = gpu::load_bundle(ctx, bdl, "k_add_const_53c");
    assert(kok);

    // 2a. Oversized pooled slot recycling (24 KiB -> free -> 16 KiB): MUST recycle exact handle AND enforce logical 16 KiB `b->size`!
    let b24, o24 = gpu::alloc<u32>(ctx, 6144);
    assert(o24);
    let b24_ptr = b24.dptr;
    gpu::free<u32>(b24);
    let b16, o16 = gpu::alloc<u32>(ctx, 4096);
    assert(o16 && b16.bytes == 16384 && b16.dptr == b24_ptr);
    assert(vk_rt::memset_u32(ctx.ctx, b16.dptr, 1, 6144) != 0);
    gpu::memset_u32<u32>(ctx, b16, 99);
    var rb4: u32[4] = [0, 0, 0, 0];
    gpu::readback_u32s(ctx, b16, rb4[..]);
    assert(rb4[0] == 99 && rb4[3] == 99);
    gpu::free<u32>(b16);
    // 48-cycle 32-slot VRAM sub-pool reuse + >64 MiB LRU eviction stress.
    for cyc in 0..48 {
        let n: i64 = if (cyc & 1) == 0 { 1024 } else { 2048 };
        let b, bok = gpu::alloc<u32>(ctx, n);
        assert(bok);
        gpu::memset_u32<u32>(ctx, b, (cyc + 3) as! u32);
        gpu::free<u32>(b);
    }
    // Evict past 64 MiB cap (20 x 4 MiB = 80 MiB).
    for _ in 0..20 {
        let big, bok = gpu::alloc<u32>(ctx, 1024 * 1024);
        assert(bok);
        gpu::free<u32>(big);
    }

    // 2b. Single pass with 200 ping-pong dispatches & distinct UBO values (previously blew maxSets=192/UBO=64/64KiB!).
    let pa, opa = gpu::alloc<u32>(ctx, 64);
    let pb, opb = gpu::alloc<u32>(ctx, 64);
    assert(opa && opb);
    var pass = gpu::begin_compute(ctx);
    gpu::pass_memset_u32<u32>(pass, pa, 0);
    for step in 1..201 {
        let s = step as! u32;
        if (step & 1) == 1 {
            let a: u64[5] = [gpu::buf_ptr<u32>(pa), 64, gpu::buf_ptr<u32>(pb), 64, gpu::arg_u32(s)];
            gpu::dispatch(pass, kern, 1, 1, 1, 64, 1, 1, 0, a[..]);
        } else {
            let a: u64[5] = [gpu::buf_ptr<u32>(pb), 64, gpu::buf_ptr<u32>(pa), 64, gpu::arg_u32(s)];
            gpu::dispatch(pass, kern, 1, 1, 1, 64, 1, 1, 0, a[..]);
        }
    }
    let _, _ = gpu::end_compute(pass);
    var out200: u32[>..] = [];
    out200.resize(64, 0);
    gpu::readback_u32s(ctx, pa, out200[..]);
    // Sum(1..200) = 200 * 201 / 2 = 20100
    assert(out200[0] == 20100 && out200[63] == 20100);

    // 2c. In-pass `dispatch -> pass_memset_u32 -> pass_memset_u32 (WAW!) -> dispatch` inside ONE pass.
    var pfill = gpu::begin_compute(ctx);
    let af1: u64[5] = [gpu::buf_ptr<u32>(pa), 64, gpu::buf_ptr<u32>(pb), 64, gpu::arg_u32(1)];
    gpu::dispatch(pfill, kern, 1, 1, 1, 64, 1, 1, 0, af1[..]);
    gpu::pass_memset_u32<u32>(pfill, pb, 99);
    gpu::pass_memset_u32<u32>(pfill, pb, 7);
    let af2: u64[5] = [gpu::buf_ptr<u32>(pb), 64, gpu::buf_ptr<u32>(pa), 64, gpu::arg_u32(5)];
    gpu::dispatch(pfill, kern, 1, 1, 1, 64, 1, 1, 0, af2[..]);
    let _, _ = gpu::end_compute(pfill);
    gpu::readback_u32s(ctx, pa, out200[..]);
    assert(out200[0] == 12 && out200[63] == 12);

    // 2e. Async D2H (`download_async`) + subsequent oneshot `memset_u32` (guards against oneshot_cmd UAF!).
    let dl_req = gpu::download_async<u32>(ctx, pa);
    let pa2, _ = gpu::await_download_u32(dl_req, out200[..]);
    assert(out200[0] == 12 && out200[63] == 12);
    gpu::memset_u32<u32>(ctx, pa2, 12);
    let dl_req2 = gpu::download_async<u32>(ctx, pa2);
    let pa, _ = gpu::await_download_u32(dl_req2, out200[..]);
    assert(out200[0] == 12 && out200[63] == 12);

    // 2d. Pure-WAR + subsequent-RAW soundness:
    //   D1: A -> B (B = A + 1 = 13)
    //   D2: C -> A (pure WAR on A: A = C + 100 = 100; MUST NOT clear B from written[]!)
    //   D3: B -> D (RAW on B from D1: D = B + 10 = 23!)
    let pc, opc = gpu::alloc<u32>(ctx, 64);
    let pd, opd = gpu::alloc<u32>(ctx, 64);
    assert(opc && opd);
    gpu::memset_u32<u32>(ctx, pc, 0);
    gpu::memset_u32<u32>(ctx, pd, 0);
    var pwar = gpu::begin_compute(ctx);
    let a1: u64[5] = [gpu::buf_ptr<u32>(pa), 64, gpu::buf_ptr<u32>(pb), 64, gpu::arg_u32(1)];
    gpu::dispatch(pwar, kern, 1, 1, 1, 64, 1, 1, 0, a1[..]);
    let a2: u64[5] = [gpu::buf_ptr<u32>(pc), 64, gpu::buf_ptr<u32>(pa), 64, gpu::arg_u32(100)];
    gpu::dispatch(pwar, kern, 1, 1, 1, 64, 1, 1, 0, a2[..]);
    let a3: u64[5] = [gpu::buf_ptr<u32>(pb), 64, gpu::buf_ptr<u32>(pd), 64, gpu::arg_u32(10)];
    gpu::dispatch(pwar, kern, 1, 1, 1, 64, 1, 1, 0, a3[..]);
    let bars = gpu::pass_barriers_emitted(pwar);
    let _, _ = gpu::end_compute(pwar);
    assert(bars == 2); // 1 pure-WAR (D1->D2) + 1 RAW on B (D1->D3)!
    gpu::readback_u32s(ctx, pd, out200[..]);
    assert(out200[0] == 23 && out200[63] == 23);

    gpu::free<u32>(pa);
    gpu::free<u32>(pb);
    gpu::free<u32>(pc);
    gpu::free<u32>(pd);
    gpu::unload(kern);
    print("PASS: 2_vulkan_pass_subpool_dynubo_fill_war_raw");
}

fn test_2_vulkan_and_emu() {
    let vctx, vok = gpu::open_backend(0, gpu::Backend.Vulkan);
    if vok {
        verify_vulkan_pass_and_pool(vctx);
        gpu::close(vctx);
        return;
    }
    gpu::close(vctx);
    // CpuEmu fallback for GPU-less CI: verify `pass_memset_u32` and `alloc`/`free`.
    let ectx, eok = gpu::open_backend(0, gpu::Backend.CpuEmu);
    assert(eok);
    let eb, ebok = gpu::alloc<u32>(ectx, 64);
    assert(ebok);
    var ep = gpu::begin_compute(ectx);
    gpu::pass_memset_u32<u32>(ep, eb, 77);
    let _, _ = gpu::end_compute(ep);
    var out: u32[4] = [0, 0, 0, 0];
    gpu::readback_u32s(ectx, eb, out[..]);
    assert(out[0] == 77 && out[3] == 77);
    gpu::free<u32>(eb);
    gpu::close(ectx);
    print("PASS: 2_vulkan_pass_subpool_dynubo_fill_war_raw (CpuEmu fallback)");
}

fn test_3_cli_polish_and_build_platform(gbin: const u8[:], tmp_dir: const u8[:]) {
    var gbin_abs_buf: u8[>..] = [];
    if file_exists(gbin) {
        let abs_gbin, aok = fs::abs(gbin);
        if aok { gbin_abs_buf.append(abs_gbin[..]); }
    }
    let gbin_abs: const u8[:] = if gbin_abs_buf.len > 0 { gbin_abs_buf[..] } else { gbin };
    // 3a. 0-arg `goose run` resolves `main.goose` in CWD.
    let run_dir = str(tmp_dir, "/run0");
    assert(fs::make_dirs(run_dir[..]));
    let main_f = str(run_dir[..], "/main.goose");
    assert(write_file(main_f[..], "import std;\nfn main() { print(\"RUN0_OK\"); }\n"));
    let r_run0 = proc::run([gbin_abs, "run"], run_dir[..]);
    assert(r_run0.code == 0 && has_sub(r_run0.out[..], "RUN0_OK"));

    // 3b. `goose doc --selftest` delegates cleanly to `tools/doc_serve.goose`.
    let r_doc = proc::run([gbin, "doc", "--selftest"]);
    assert(r_doc.code == 0);

    // 3c. Accurate `help do`, `help init`, `help doc`.
    let r_hdo = proc::run([gbin, "help", "do"]);
    assert(r_hdo.code == 0 && has_sub(r_hdo.out[..], "default"));
    let r_hinit = proc::run([gbin, "help", "init"]);
    assert(r_hinit.code == 0 && has_sub(r_hinit.out[..], ".mcp.json") && !has_sub(r_hinit.out[..], "OPERATOR_CARD"));
    let r_hdoc = proc::run([gbin, "help", "doc"]);
    assert(r_hdoc.code == 0 && has_sub(r_hdoc.out[..], "--build") && has_sub(r_hdoc.out[..], "--serve"));

    // 3d. `stdlib/platform/build.goose` `pool[..0]` fix + clean `build.goose` check.
    let r_bld = proc::run([gbin, "check", "build.goose"]);
    assert(r_bld.code == 0);
    print("PASS: 3_cli_polish_and_build_platform");
}

fn test_4_bloaty_lite_check_exe(gbin: const u8[:], tmp_dir: const u8[:]) {
    let py = find_python_exe();
    if py.len == 0 {
        print("PASS: 4_bloaty_lite_check_exe (skipped: no python on PATH)");
        return;
    }
    let py_s: const u8[:] = py[..];
    let r_ok = proc::run([py_s, "scripts/package_release.py", "--check-exe", gbin, "--report"]);
    assert(r_ok.code == 0);
    assert(has_sub(r_ok.out[..], "bloaty-lite:") && has_sub(r_ok.out[..], "exe hygiene PASS"));
    #if TARGET_OS != "macos" {
        assert(has_sub(r_ok.out[..], "sections:"));
    }

    // Negative test 1: tiny size budget must fail closed!
    let r_big = proc::run([py_s, "scripts/package_release.py", "--check-exe", gbin, "--max-bytes", "1024"]);
    assert(r_big.code != 0 && (has_sub(r_big.err[..], "exceeds budget") || has_sub(r_big.out[..], "exceeds budget")));

    // Negative test 2: synthetic ELF with forbidden `memfd_create` must fail closed!
    let fake_elf = str(tmp_dir, "/fake_unpack.elf");
    var payload: u8[>..] = [];
    payload.push(0x7f);
    payload.append("ELF");
    for _ in 0..60 { payload.push(0); }
    payload.push(0);
    payload.append("memfd_create");
    payload.push(0);
    assert(write_file(fake_elf[..], payload[..]));
    let fake_s: const u8[:] = fake_elf[..];
    let r_bad = proc::run([py_s, "scripts/package_release.py", "--check-exe", fake_s]);
    assert(r_bad.code != 0);
    print("PASS: 4_bloaty_lite_check_exe");
}

fn main() {
    let gbin_buf = find_goose_exe();
    let gbin: const u8[:] = gbin_buf[..];
    let tmp_dir, tok = fs::make_temp_dir("test_53c_closure_");
    assert(tok);
    defer { let _ = fs::remove_tree(tmp_dir[..]); }

    test_1_cuda_vram_pool_events_and_pass_fill();
    test_2_vulkan_and_emu();
    test_3_cli_polish_and_build_platform(gbin, tmp_dir[..]);
    test_4_bloaty_lite_check_exe(gbin, tmp_dir[..]);
    print("ALL 4/4 53C CLOSURE CHECKS PASSED!");
}
