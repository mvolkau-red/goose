// Phase 34A1 Verification Suite:
//   1. M1 `#insert(whole_program) #run` + M4 `#config` lattice (multi-file, collision, sealed invariant) + M2 `checks::forbid_os_io_in_sim`
//   2. M3 `stdlib/trace_ir.goose` (JSONL + Mermaid seq/flow + reserved `end`/escape + XSS-safe `inspect_html`)
//   3. `stdlib/blake3.goose` official BLAKE3 v1.0 test vectors + 8-way AVX2 SIMD parity & throughput
//   4. Single-node `GforkCore` 3-Zone Hybrid Log + SPSC + `del` tombstones + pinned-epoch protection + Cold BLAKE3 bit-flip
//   5. Exhaustive crash-at-every-write-boundary VOPR (incl. cursors + post-recovery writes + `snap_as_of`),
//      adversarial SB/LSE recovery, and real `DirectIoRing` (`O_DIRECT`/IOCP)
//   6. `stdlib/elle.goose` Strict-1SR + fresh-instance crash/recover + BLAKE3 incremental snapshots + PITR `restore_until` (incl. negatives)
//   7. Reactive WAL Watch (`SubRing` wired, >16-key overflow, `min_retained_lsn` resync, cursor monotonicity/`max_lag_ms`),
//      unpinned `snap_as_of`, and `@spec` formal verification (`gfork_hybrid_log` + `gfork_watch`)
import std, os, fs, proc, test, json, sim, storage_sim, blake3, trace_ir, config, elle, gfork_core, spec, specs.gfork_core_spec;

fn make_b3_pattern(n: i64) -> u8[>..] {
    var buf: u8[>..] = [];
    buf.resize(n, 0);
    for i in 0..n {
        buf[i] = (i % 251) as! u8;
    }
    return buf;
}

fn b3_hex_of_len(n: i64) -> u8[>..] {
    let data = make_b3_pattern(n);
    var out: u8[>..] = [];
    blake3::hash_hex(data[..], out);
    return out;
}

fn find_goose_exe(out: u8[>..]&) -> bool {
    out.clear();
    if env("GOOSE_EXE", out) && out.len > 0 && file_exists(out[..]) { return true; }
    out.clear();
    var win_check: u8[>..] = [];
    let is_win = env("OS", win_check) && test::contains(win_check[..], "Windows");
    if is_win && file_exists("build_win/goose.exe") {
        out.append("build_win/goose.exe");
        return true;
    }
    if file_exists("/home/dadhi/goose_wsl_unity/goose") {
        out.append("/home/dadhi/goose_wsl_unity/goose");
        return true;
    }
    if file_exists("build/goose") {
        out.append("build/goose");
        return true;
    }
    return false;
}

fn parse_u64_list(s: const u8[:], out: i64[>..]&) {
    out.clear();
    if s.len == 0 { return; }
    each_split(s, ',') { tok =>
        let v, ok = parse_int(tok);
        if ok { out.push(v); }
    };
}

fn main() {
    var r = test::begin(20261221);
    var exe_buf: u8[>..] = [];
    let have_exe = find_goose_exe(exe_buf);
    let exe_s = exe_buf[..];

    var wdir: u8[>..] = [];
    wdir.append(".work/phase34a1_test_");
    format(wdir, pid());
    let _ = fs::remove_tree(wdir[..]);
    let _ = make_dir(".work");
    let _ = make_dir(wdir[..]);

    // ------------------------------------------------------------------------
    // 1. M1 `#insert(whole_program) #run` + M4 `config` lattice + M2 `forbid_os_io_in_sim`
    // ------------------------------------------------------------------------
    print("=== 1. M1 whole_program #insert + M4 #config lattice + M2 forbid_os_io_in_sim ===\n");
    {
        var p_mod_a: u8[>..] = [];
        fs::join(p_mod_a, wdir[..], "mod_a.goose");
        let _ = write_file(p_mod_a[..], """
namespace app_a;
import std;

#config
struct NodeCfg {
    port:        i64     = 8080,
    workers:     i64     = 4,
    enable_sync: bool    = true,
    no_sync:     bool    = false,
    ratio:       f64     = 0.5,
    node_name:   u8[>..] = [],
}

// Sealed runtime config constructed from untrusted `#config` draft with invariant check.
sealed struct ValidNodeCfg invariant self.port >= 1024 && self.workers >= 1 {
    port:    i64 = 8080,
    workers: i64 = 4,
}

fn lift_valid(draft: const NodeCfg&) -> ValidNodeCfg, bool {
    if draft.port < 1024 || draft.workers < 1 {
        return ValidNodeCfg {}, false;
    }
    return ValidNodeCfg { port: draft.port, workers: draft.workers }, true;
}
""");
        var p_mod_b: u8[>..] = [];
        fs::join(p_mod_b, wdir[..], "mod_b.goose");
        let _ = write_file(p_mod_b[..], """
namespace app_b;
import std;

// Same short name `NodeCfg` in another namespace -> M4 qualifies `load_app_a_NodeCfg` & `load_app_b_NodeCfg`!
#config
struct NodeCfg {
    retries: i64 = 3,
}
""");
        var p_app: u8[>..] = [];
        fs::join(p_app, wdir[..], "app_wp.goose");
        let _ = write_file(p_app[..], """
#import config;
#import checks;
import std, config, mod_a, mod_b;

// M1: whole-program `#insert` sees `#config` structs across BOTH `mod_a` and `mod_b`!
#insert(whole_program) #run config::emit_configs();

@sim
fn clean_sim_step(x: i64) -> i64 { return x + 1; }

#check #run checks::forbid_os_io_in_sim("", "sim");

fn main() {
    // Last-wins duplicate JSON key + ENV + CLI lattice + `--no-sync` on literal `no_sync` field + `--` sentinel.
    let json_ov = "{\"port\":9000,\"port\":9001,\"workers\":8,\"enable_sync\":false}";
    let env_kvs: (const u8[:])[2] = ["GFORK_WORKERS=12", "GFORK_NODE_NAME=n1"];
    let cli: (const u8[:])[4] = ["--port=9090", "--enable-sync", "--no-sync", "--"];
    let cfg, ok, err = load_app_a_NodeCfg(json_ov, "GFORK", env_kvs[..], cli[..]);
    assert(ok && err.len == 0);
    assert(cfg.port == 9090 && cfg.workers == 12 && cfg.enable_sync && cfg.no_sync && cfg.node_name[..] == "n1");

    // Lift into `sealed struct ValidNodeCfg invariant`!
    let vcfg, vok = app_a::lift_valid(cfg);
    assert(vok && vcfg.port == 9090 && vcfg.workers == 12);

    // Namespace-qualified colliding loader `load_app_b_NodeCfg` also works (3-arg & 4-arg overloads).
    let b_cli: (const u8[:])[1] = ["--retries=7"];
    let bcfg, bok, _ = load_app_b_NodeCfg("", "GFORK_B", b_cli[..]);
    assert(bok && bcfg.retries == 7);

    // Negative JSON & CLI fail-closed + atomic non-mutation guarantees.
    var guard_cfg = app_a::NodeCfg { port: 7777, .. };
    let ok_arr, _ = config::apply_json(guard_cfg, "[1,2,3]");
    assert(!ok_arr && guard_cfg.port == 7777);
    let ok_unk, _ = config::apply_json(guard_cfg, "{\"port\":1111,\"prto\":2222}");
    assert(!ok_unk && guard_cfg.port == 7777); // atomic rollback!
    let bad_cli1: (const u8[:])[2] = ["--port=1234", "--port"];
    let ok_mval, _ = config::apply_args(guard_cfg, bad_cli1[..]);
    assert(!ok_mval && guard_cfg.port == 7777); // atomic rollback!
    let bad_cli2: (const u8[:])[1] = ["-port=1234"];
    let ok_dash, _ = config::apply_args(guard_cfg, bad_cli2[..]);
    assert(!ok_dash);
    let bad_nan: (const u8[:])[1] = ["--ratio=nan"];
    let ok_nan, _ = config::apply_args(guard_cfg, bad_nan[..]);
    assert(!ok_nan);

    assert(clean_sim_step(41) == 42);
    print("WP_CONFIG_OK");
}
""");
        var wp_ok = false;
        if have_exe {
            let av: (const u8[:])[3] = [exe_s, "run", p_app[..]];
            let res = proc::run(av[..], "", "");
            wp_ok = res.code == 0 && test::contains(res.out[..], "WP_CONFIG_OK");
            if !wp_ok {
                print("M1/M4 stdout: ", res.out[..], "\nstderr: ", res.err[..]);
            }
        }
        test::check(r, "M1_whole_program_multi_file_config_lattice_sealed_and_M2_clean", wp_ok);

        // Negative M2 tests: (a) transitive `time_ns()`, (b) `hardware_threads()` builtin, (c) `io_ring::dir_fsync` (`goose_ior_*`).
        var p_bad_sim1: u8[>..] = [];
        fs::join(p_bad_sim1, wdir[..], "bad_sim_clock.goose");
        let _ = write_file(p_bad_sim1[..], """
#import checks;
import std, os;
fn sneaky_clock() -> i64 { return time_ns(); }
@sim
fn bad_sim_step() -> i64 { return sneaky_clock(); }
#check #run checks::forbid_os_io_in_sim("", "sim");
fn main() { let _ = bad_sim_step(); }
""");
        var p_bad_sim2: u8[>..] = [];
        fs::join(p_bad_sim2, wdir[..], "bad_sim_thr.goose");
        let _ = write_file(p_bad_sim2[..], """
#import checks;
import std;
@sim
fn bad_thr_step() -> i64 { return hardware_threads(); }
#check #run checks::forbid_os_io_in_sim("", "sim");
fn main() { let _ = bad_thr_step(); }
""");
        var p_bad_sim3: u8[>..] = [];
        fs::join(p_bad_sim3, wdir[..], "bad_sim_ior.goose");
        let _ = write_file(p_bad_sim3[..], """
#import checks;
import std, io_ring;
@sim
fn bad_ior_step() -> bool { return io_ring::dir_fsync("."); }
#check #run checks::forbid_os_io_in_sim("", "sim");
fn main() { let _ = bad_ior_step(); }
""");
        var m2_neg_ok = false;
        if have_exe {
            let av1: (const u8[:])[3] = [exe_s, "check", p_bad_sim1[..]];
            let r1 = proc::run(av1[..], "", "");
            let av2: (const u8[:])[3] = [exe_s, "check", p_bad_sim2[..]];
            let r2 = proc::run(av2[..], "", "");
            let av3: (const u8[:])[3] = [exe_s, "check", p_bad_sim3[..]];
            let r3 = proc::run(av3[..], "", "");
            m2_neg_ok = r1.code != 0 && test::contains(r1.err[..], "non-deterministic OS I/O/clock/thread escape") &&
                        r2.code != 0 && test::contains(r2.err[..], "non-deterministic OS I/O/clock/thread escape") &&
                        r3.code != 0 && test::contains(r3.err[..], "non-deterministic OS I/O/clock/thread escape");
        }
        test::check(r, "M2_forbid_os_io_in_sim_catches_clock_builtin_and_io_ring_escapes", m2_neg_ok);
    }

    // ------------------------------------------------------------------------
    // 2. M3 `stdlib/trace_ir.goose` (JSONL + Mermaid + reserved `end`/escape + XSS-safe HTML)
    // ------------------------------------------------------------------------
    print("=== 2. M3 trace_ir JSONL, Mermaid & HTML inspector ===\n");
    {
        var tlog = trace_ir::TraceLog { .. };
        trace_ir::record(tlog, 100, 1, 7, 1, trace_ir::EventKind.Send, "end", "node_0", "put(k=\"a\";v=|x|\\)");
        trace_ir::record(tlog, 105, 1, 7, 2, trace_ir::EventKind.Commit, "node_0", "disk", "fsync ok");
        trace_ir::record(tlog, 110, 1, 7, 3, trace_ir::EventKind.Return, "node_0", "end", "ok `done`");
        trace_ir::record(tlog, 120, 1, 7, 4, trace_ir::EventKind.Crash, "node_0", "", "power loss <script>");

        var jsonl: u8[>..] = [];
        trace_ir::emit_jsonl(tlog, jsonl);
        var valid_lines: i64 = 0;
        each_split(jsonl[..], '\n') { line =>
            if line.len > 0 {
                var doc: json::Node[>..] = [];
                var dec: u8[>..] = [];
                let root, err = json::parse(line, doc, dec);
                if root != null && err.len == 0 { valid_lines += 1; }
            }
        };

        var seq_mmd: u8[>..] = [];
        trace_ir::emit_mermaid_seq(tlog, seq_mmd);
        var flow_mmd: u8[>..] = [];
        trace_ir::emit_mermaid_flow(tlog, flow_mmd);
        var html_out: u8[>..] = [];
        trace_ir::inspect_html(tlog, "VOPR <Trace>", html_out);

        test::check(r, "trace_ir_jsonl_mermaid_reserved_id_and_escaped_html",
                    valid_lines == 4 &&
                    test::contains(seq_mmd[..], "sequenceDiagram") &&
                    test::contains(seq_mmd[..], "p_end->>node_0:") &&
                    !test::contains(flow_mmd[..], "\\\"") &&
                    !test::contains(flow_mmd[..], "`") &&
                    test::contains(seq_mmd[..], "Note over node_0: crash") &&
                    test::contains(html_out[..], "&lt;script&gt;") &&
                    !test::contains(html_out[..], "<script>"));
    }

    // ------------------------------------------------------------------------
    // 3. `stdlib/blake3.goose` Official Test Vectors + 8-Way AVX2 SIMD Parity & Throughput
    // ------------------------------------------------------------------------
    print("=== 3. stdlib/blake3 official vectors + 8-way AVX2 SIMD parity & throughput ===\n");
    {
        let v0 = b3_hex_of_len(0);
        let v1 = b3_hex_of_len(1);
        let v64 = b3_hex_of_len(64);
        let v65 = b3_hex_of_len(65);
        let v1024 = b3_hex_of_len(1024);
        let v1025 = b3_hex_of_len(1025);
        let v2048 = b3_hex_of_len(2048);
        let v8192 = b3_hex_of_len(8192);
        let v8193 = b3_hex_of_len(8193);
        let v65536 = b3_hex_of_len(65536);
        let v102400 = b3_hex_of_len(102400);

        let vec_ok =
            v0[..] == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262" &&
            v1[..] == "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213" &&
            v64[..] == "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98" &&
            v65[..] == "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee" &&
            v1024[..] == "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7" &&
            v1025[..] == "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444" &&
            v2048[..] == "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a" &&
            v8192[..] == "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63" &&
            v8193[..] == "bab6c09cb8ce8cf459261398d2e7aef35700bf488116ceb94a36d0f5f1b7bc3b" &&
            v65536[..] == "68d647e619a930e7b1082f74f334b0c65a315725569bdc123f0ee11881717bfe" &&
            v102400[..] == "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085";
        test::check(r, "blake3_official_standard_vectors_0_to_100KiB", vec_ok);

        let key_str = "whats the Elvish word for friend";
        var key32: u8[32] = [0; 32];
        for i in 0..32 { key32[i] = key_str[i]; }
        let p65 = make_b3_pattern(65);
        let kd = blake3::keyed_hash(key32, p65[..]);
        var kd_hex: u8[>..] = [];
        blake3::to_hex(kd, kd_hex);

        let dk = blake3::derive_key("BLAKE3 2019-12-27 16:29:52 test vectors context", p65[..]);
        var dk_hex: u8[>..] = [];
        blake3::to_hex(dk, dk_hex);

        let big = make_b3_pattern(102400);
        var sh = blake3::Hasher { .. };
        blake3::init(sh);
        var off: i64 = 0;
        let steps: i64[5] = [13, 1024, 9000, 333, 17000];
        var si: i64 = 0;
        while off < big.len {
            let st = steps[si % 5];
            let take = if off + st > big.len { big.len - off } else { st };
            blake3::update(sh, big[off..off + take]);
            off += take;
            si += 1;
        }
        var sd: u8[32] = [0; 32];
        blake3::finalize(sh, sd);
        var sd_hex: u8[>..] = [];
        blake3::to_hex(sd, sd_hex);

        test::check(r, "blake3_keyed_derive_and_streaming_parity",
                    kd_hex[..] == "c0a4edefa2d2accb9277c371ac12fcdbb52988a86edc54f0716e1591b4326e72" &&
                    dk_hex[..] == "51fd05c3c1cfbc8ed67d139ad76f5cf8236cd2acd26627a30c104dfd9d3ff8a8" &&
                    sd_hex[..] == v102400[..]);

        let seg64k = make_b3_pattern(65536);
        let t0 = clock_ns();
        var sink_b: u8 = 0;
        for _ in 0..32 {
            let d = blake3::hash(seg64k[..]);
            sink_b ^= d[0];
        }
        let dt_ns = clock_ns() - t0;
        let mb_s = if dt_ns > 0 { 2.0 / (dt_ns / 1000000000.0) } else { 0.0 };
        print("  [blake3 64KiB throughput: ", mb_s as! i64, " MB/s, sink=", sink_b as i64, "]\n");
    }

    // ------------------------------------------------------------------------
    // 4. Single-Node `GforkCore` 3-Zone Hybrid Log + SPSC + `del` + Pinned Epoch + Cold BLAKE3
    // ------------------------------------------------------------------------
    print("=== 4. GforkCore 3-Zone Hybrid Log + SPSC + del + pinned epoch + Cold BLAKE3 ===\n");
    {
        var s = sim::Sim { .. };
        sim::init_seed(s, 42, 10000);
        var dev = storage_sim::SimBlockDev { .. };
        var core = gfork_core::GforkCore { .. };
        assert(gfork_core::open_sim(core, dev, s));

        // Reject user writes to reserved cursor table 63, unknown ops, & oversized frames upfront.
        assert(!gfork_core::enqueue_put(core, 0, gfork_core::CURSOR_TABLE_ID, "x", "y", 1));
        assert(!gfork_core::enqueue_req(core, 0, 99, 0, "x", "y", 1));
        var huge_val: u8[>..] = [];
        huge_val.resize(gfork_core::effective_wal_cap(core) + 1, 0x41);
        assert(!gfork_core::enqueue_put(core, 0, 1, "big", huge_val[..], 1));

        // Enqueue across 4 independent worker SPSC rings (0 MPSC CAS contention).
        for wi in 0..4 {
            let k = str("w", wi, "_k");
            let v = str("val_", wi);
            assert(gfork_core::enqueue_put(core, wi, 1, k[..], v[..], 100 + (wi as u64)));
        }
        let cr = gfork_core::commit_batch(core, dev, s);
        assert(cr.ok && cr.count == 4 && cr.last_lsn == 4);

        // Overwrite `w2_k` at a newer epoch, pin that epoch, then flush_cold -> MUST NOT evict pinned node!
        let _, ok_ow = gfork_core::put(core, dev, s, 1, "w2_k", "val_2_v2", 110);
        assert(ok_ow);
        let pinned_ep = gfork_core::pin_epoch(core.epochs);
        gfork_core::freeze_warm(core);
        assert(gfork_core::flush_cold(core, dev, s));
        assert(core.bounds.flushed == 5 && core.bounds.head == 5 && core.cold_segs.len == 1);
        // `w2_k` is at `pinned_ep`, so it remains active in Hot while `w0/w1/w3` were reclaimed!
        assert(core.hot_active_count == 1 && core.epochs.reclaimed_count == 3);
        gfork_core::unpin_epoch(core.epochs, pinned_ep);
        gfork_core::reclaim_epochs(core);
        assert(core.hot_active_count == 0 && core.kv_arena.len == 0 && core.epochs.reclaimed_count == 4);

        // Read back from Cold O_DIRECT segment + verify delete tombstone propagates through Cold!
        var val: u8[>..] = [];
        let found, io_ok = gfork_core::get(core, dev, s, 1, "w2_k", val);
        assert(found && io_ok && val[..] == "val_2_v2");

        let d_lsn, d_ok = gfork_core::del(core, dev, s, 1, "w2_k", 120);
        assert(d_ok && d_lsn == 6);
        let f_del_hot, ok_dh = gfork_core::get(core, dev, s, 1, "w2_k", val);
        assert(!f_del_hot && ok_dh);
        gfork_core::freeze_warm(core);
        assert(gfork_core::flush_cold(core, dev, s));
        let f_del_cold, ok_dc = gfork_core::get(core, dev, s, 1, "w2_k", val);
        assert(!f_del_cold && ok_dc);

        // Inject a silent 1-bit flip inside Cold segment 0 -> BLAKE3-256 MUST detect it!
        let seg_off = core.cold_segs[0].disk_off as i64;
        dev.durable[seg_off + 32] ^= 0x04;
        let f_bad, ok_bad = gfork_core::get(core, dev, s, 1, "w1_k", val);
        dev.durable[seg_off + 32] ^= 0x04;
        var card: u8[>..] = [];
        gfork_core::inspect_html(core, card);

        test::check(r, "hybrid_log_spsc_del_pinned_epoch_and_blake3_bitflip_caught",
                    !f_bad && !ok_bad && test::contains(card[..], "GforkCore HybridLog"));
    }

    // ------------------------------------------------------------------------
    // 5. Exhaustive Crash-at-Every-Write-Boundary VOPR + Adversarial SB/LSE + Real `DirectIoRing`
    // ------------------------------------------------------------------------
    print("=== 5. Exhaustive crash-at-every-write-boundary VOPR + adversarial SB/LSE + DirectIoRing ===\n");
    {
        var s = sim::Sim { .. };
        sim::init_seed(s, 3401, 10000);
        var dev = storage_sim::SimBlockDev { .. };
        var core = gfork_core::GforkCore { .. };
        assert(gfork_core::open_sim(core, dev, s));
        storage_sim::sim_dev_begin_record(dev);

        // Workload with puts, delete (`k0` deleted at LSN 6), cold flush (at LSN 4), and cursor advance (LSN 9).
        for i in 1..9 {
            let k = str("k", i % 4);
            if i == 6 {
                let _, dok = gfork_core::del(core, dev, s, 0, "k0", (i * 10) as u64);
                assert(dok);
            } else {
                let v = str("v", i);
                let _, ok = gfork_core::put(core, dev, s, 0, k[..], v[..], (i * 10) as u64);
                assert(ok);
            }
            if i == 4 {
                gfork_core::freeze_warm(core);
                assert(gfork_core::flush_cold(core, dev, s));
            }
        }
        let clsn, cok = gfork_core::advance_cursor(core, dev, s, "settlement", 8, 90);
        assert(cok && clsn == 9);
        let n_ops = dev.log_ops.len;

        // Exhaustively replay crashes at EVERY write/fsync boundary across all 4 crash modes!
        var all_boundaries_ok = true;
        var bad_boundary: i64 = -1;
        for b in 0..n_ops {
            for mode in 0..4 {
                var rs = sim::Sim { .. };
                sim::init_seed(rs, (10000 + b * 7 + mode) as u64, 10000);
                var crashed_dev = storage_sim::SimBlockDev { .. };
                storage_sim::sim_dev_materialize_boundary(dev, crashed_dev, b, mode);

                var rec = gfork_core::GforkCore { .. };
                rec.cfg = core.cfg;
                if !gfork_core::recover(rec, crashed_dev, rs) {
                    all_boundaries_ok = false;
                    bad_boundary = b;
                    break;
                }
                if rec.bounds.flushed > rec.bounds.head || rec.bounds.head > rec.bounds.ro || rec.bounds.ro > rec.bounds.tail || rec.bounds.tail > 9 {
                    all_boundaries_ok = false;
                    bad_boundary = b;
                    break;
                }
                var outv: u8[>..] = [];
                for ki in 0..4 {
                    let k = str("k", ki);
                    let got, iok = gfork_core::get(rec, crashed_dev, rs, 0, k[..], outv);
                    if !iok { all_boundaries_ok = false; bad_boundary = b; break; }
                    var want_i: i64 = 0;
                    var want_del = false;
                    for wi in 1..9 {
                        if (wi as u64) > rec.bounds.tail { break; }
                        if wi == 6 && ki == 0 {
                            want_del = true;
                            want_i = 0;
                        } else if wi != 6 && (wi % 4) == ki {
                            want_del = false;
                            want_i = wi;
                        }
                    }
                    if want_del || want_i == 0 {
                        if got { all_boundaries_ok = false; bad_boundary = b; break; }
                    } else {
                        let exp = str("v", want_i);
                        if !got || outv[..] != exp[..] { all_boundaries_ok = false; bad_boundary = b; break; }
                    }
                }
                // Verify durable cursor recovery & post-recovery write + `snap_as_of` + cold flush!
                if rec.bounds.tail == 9 {
                    if rec.cursors.len != 1 || gfork_core::cursor_name(rec.cursors[0]) != "settlement" || rec.cursors[0].acked_lsn != 8 {
                        all_boundaries_ok = false;
                        bad_boundary = b;
                    }
                }
                if all_boundaries_ok && b == n_ops - 1 && mode == 3 {
                    let p_lsn, p_ok = gfork_core::put(rec, crashed_dev, rs, 0, "post_rec", "alive", 100);
                    var ts = gfork_core::TempSnap { .. };
                    let sn_ok = gfork_core::snap_as_of(rec, crashed_dev, rs, p_lsn, ts);
                    var pv: u8[>..] = [];
                    let got_p = gfork_core::temp_snap_get(ts, 0, "post_rec", pv);
                    gfork_core::freeze_warm(rec);
                    let fl_ok = gfork_core::flush_cold(rec, crashed_dev, rs);
                    if !p_ok || !sn_ok || !got_p || pv[..] != "alive" || !fl_ok {
                        all_boundaries_ok = false;
                        bad_boundary = b;
                    }
                }
                if !all_boundaries_ok {
                    var flog = trace_ir::TraceLog { .. };
                    trace_ir::record(flog, 0, rec.bounds.tail, b as u64, mode as u64,
                                     trace_ir::EventKind.Crash, "vopr", "disk", str("fail b=", b));
                    var mmd: u8[>..] = [];
                    trace_ir::emit_mermaid_seq(flog, mmd);
                    print("CRASH BOUNDARY FAIL b=", b, "\n", mmd[..]);
                    break;
                }
            }
            if !all_boundaries_ok { break; }
        }
        test::check(r, "exhaustive_crash_at_every_write_boundary_vopr",
                    all_boundaries_ok && n_ops >= 10 && bad_boundary == -1);

        // Adversarial recovery: Slot B corrupt -> Slot A failover, both slots corrupt -> fail closed,
        // mid-WAL LSE -> fail closed, flush_cold I/O failure -> clean rollback!
        var adv_ok = true;
        {
            var as1 = sim::Sim { .. };
            sim::init_seed(as1, 55, 10000);
            var adev = storage_sim::SimBlockDev { .. };
            var acore = gfork_core::GforkCore { .. };
            assert(gfork_core::open_sim(acore, adev, as1));
            let _, o1 = gfork_core::put(acore, adev, as1, 0, "a", "1", 1);
            assert(o1);
            gfork_core::freeze_warm(acore);
            assert(gfork_core::flush_cold(acore, adev, as1)); // gen 2 -> Slot B

            // Corrupt Slot B -> recover MUST fail over cleanly to valid Slot A + WAL replay!
            let saved_b = adev.durable[gfork_core::SB_SLOT_B_OFF];
            adev.durable[gfork_core::SB_SLOT_B_OFF] ^= 0xFF;
            var rec_a = gfork_core::GforkCore { .. };
            rec_a.cfg = acore.cfg;
            if !gfork_core::recover(rec_a, adev, as1) || rec_a.bounds.tail != 1 { adv_ok = false; }

            // Corrupt Slot A as well -> both slots invalid -> MUST fail closed!
            let saved_a = adev.durable[gfork_core::SB_SLOT_A_OFF];
            adev.durable[gfork_core::SB_SLOT_A_OFF] ^= 0xFF;
            var rec_none = gfork_core::GforkCore { .. };
            rec_none.cfg = acore.cfg;
            if gfork_core::recover(rec_none, adev, as1) { adv_ok = false; }
            adev.durable[gfork_core::SB_SLOT_A_OFF] = saved_a;
            adev.durable[gfork_core::SB_SLOT_B_OFF] = saved_b;

            // Inject LSE (-EIO) on WAL page 0 -> MUST fail closed (never silently drop committed WAL)!
            let wal_lba = gfork_core::WAL_START_OFF / storage_sim::SECTOR_SIZE;
            storage_sim::sim_dev_inject_lse(adev, wal_lba);
            var rec_lse = gfork_core::GforkCore { .. };
            rec_lse.cfg = acore.cfg;
            if gfork_core::recover(rec_lse, adev, as1) { adv_ok = false; }
            storage_sim::sim_dev_clear_lse(adev, wal_lba);

            // `flush_cold` I/O failure rollback: close device -> flush_cold returns false with bounds unchanged.
            let _, o2 = gfork_core::put(acore, adev, as1, 0, "b", "2", 2);
            assert(o2);
            gfork_core::freeze_warm(acore);
            let before_flushed = acore.bounds.flushed;
            let before_segs = acore.cold_segs.len;
            storage_sim::sim_dev_close(adev);
            if gfork_core::flush_cold(acore, adev, as1) { adv_ok = false; }
            if acore.bounds.flushed != before_flushed || acore.cold_segs.len != before_segs { adv_ok = false; }
        }
        test::check(r, "adversarial_sb_failover_lse_fail_closed_and_flush_rollback", adv_ok);

        // Real-disk `DirectIoRing` (`O_DIRECT` / Win IOCP) write + delete + cold flush + reopen + `snap_as_of`.
        var db_file: u8[>..] = [];
        fs::join(db_file, wdir[..], "direct_core.db");
        var ds = sim::Sim { .. };
        sim::init_seed(ds, 99, 10000);
        var ddev = storage_sim::DirectIoRing { .. };
        var dcore = gfork_core::GforkCore { .. };
        let dok1 = gfork_core::open_direct(dcore, ddev, ds, wdir[..], db_file[..], gfork_core::CoreConfig { .. }, true);
        var direct_ok = false;
        if dok1 {
            let l1, ok1 = gfork_core::put(dcore, ddev, ds, 2, "acct:1", "500", 1);
            let l2, ok2 = gfork_core::put(dcore, ddev, ds, 2, "acct:2", "900", 2);
            gfork_core::freeze_warm(dcore);
            let fc = gfork_core::flush_cold(dcore, ddev, ds);
            let l3, ok3 = gfork_core::put(dcore, ddev, ds, 2, "acct:1", "750", 3);
            let l4, ok4 = gfork_core::advance_cursor(dcore, ddev, ds, "cdc", 3, 4);
            storage_sim::direct_close(ddev);

            var ddev2 = storage_sim::DirectIoRing { .. };
            var dcore2 = gfork_core::GforkCore { .. };
            let dok2 = gfork_core::open_direct(dcore2, ddev2, ds, wdir[..], db_file[..], gfork_core::CoreConfig { .. }, false);
            var v1: u8[>..] = [];
            var v2: u8[>..] = [];
            let f1, i1 = gfork_core::get(dcore2, ddev2, ds, 2, "acct:1", v1);
            let f2, i2 = gfork_core::get(dcore2, ddev2, ds, 2, "acct:2", v2);
            let cur_ok = dcore2.cursors.len == 1 && gfork_core::cursor_name(dcore2.cursors[0]) == "cdc" && dcore2.cursors[0].acked_lsn == 3;
            // Verify `snap_as_of` works immediately after fresh reopen (`recover()` rebuilt `wal_archive`)!
            var reopen_snap = gfork_core::TempSnap { .. };
            let rs_ok = gfork_core::snap_as_of(dcore2, ddev2, ds, 1, reopen_snap);
            var sv1: u8[>..] = [];
            let got_sv1 = gfork_core::temp_snap_get(reopen_snap, 2, "acct:1", sv1);
            // Verify post-recovery `watch_from`: lagging subscriber gets NeedResync, caught-up gets Empty!
            var post_sub = gfork_core::sub_new(8, gfork_core::U64_MAX, 0);
            var post_out: gfork_core::CommitNotice[>..] = [];
            let st_lag = gfork_core::watch_from(dcore2, post_sub, 1, 0, post_out);
            let st_up = gfork_core::watch_from(dcore2, post_sub, dcore2.bounds.tail, 0, post_out);
            storage_sim::direct_close(ddev2);
            direct_ok = ok1 && ok2 && fc && ok3 && ok4 && l1 == 1 && l2 == 2 && l3 == 3 && l4 == 4 &&
                        dok2 && f1 && i1 && v1[..] == "750" && f2 && i2 && v2[..] == "900" && cur_ok &&
                        rs_ok && got_sv1 && sv1[..] == "500" &&
                        st_lag == gfork_core::WatchStatus.NeedResync && st_up == gfork_core::WatchStatus.Empty;
        }
        test::check(r, "real_direct_io_ring_cold_flush_reopen_and_snap_as_of", direct_ok);
    }

    // ------------------------------------------------------------------------
    // 6. `stdlib/elle.goose` Strict-1SR + Fresh Crash/Recover + BLAKE3 Incremental Snapshots & PITR
    // ------------------------------------------------------------------------
    print("=== 6. Elle Strict-1SR + fresh crash/recover + BLAKE3 snapshots & PITR restore_until ===\n");
    {
        var s = sim::Sim { .. };
        sim::init_seed(s, 777, 10000);
        var dev = storage_sim::SimBlockDev { .. };
        var core = gfork_core::GforkCore { .. };
        assert(gfork_core::open_sim(core, dev, s));
        var hist = elle::ElleHistory { .. };
        var store = gfork_core::ContentStore { .. };

        var cur_val: u8[>..] = [];
        var list_vals: i64[>..] = [];
        var snap1 = gfork_core::SnapshotManifest { .. };
        var snap1_ok = false;
        var mid_lsn: u64 = 0;

        for tx in 1..13 {
            let key_id = (tx % 3) + 1;
            let kstr = str("L", key_id);
            let t0 = tx * 10;
            let tid = elle::tx_begin(hist, 1, t0, t0 + 8);
            let found, iok = gfork_core::get(core, dev, s, 0, kstr[..], cur_val);
            assert(iok);
            parse_u64_list(if found { cur_val[..] } else { "" }, list_vals);
            elle::tx_read_list(hist, tid, key_id, list_vals[..]);

            var next_s: u8[>..] = [];
            if found && cur_val.len > 0 {
                next_s.append(cur_val[..]);
                next_s.push(',');
            }
            format(next_s, tx);
            let lsn, pok = gfork_core::put(core, dev, s, 0, kstr[..], next_s[..], (t0 + 5) as u64);
            assert(pok);
            elle::tx_append(hist, tid, key_id, tx);

            if tx == 4 {
                snap1_ok = gfork_core::create_snapshot(core, dev, s, store, snap1);
            } else if tx == 7 {
                mid_lsn = lsn;
            } else if tx == 8 {
                // Real crash: inject an unfsynced stray write, crash, and recover into a FRESH `GforkCore`!
                var stray: u8[>..] = [];
                stray.resize(gfork_core::PAGE_SIZE, 0xAB);
                let _ = storage_sim::sim_dev_write_block(dev, s, gfork_core::WAL_START_OFF + (core.wal_tail_off as i64), stray[..]);
                storage_sim::sim_dev_crash(dev, s);
                let saved_cfg = core.cfg;
                gfork_core::reset_core_state(core, saved_cfg);
                assert(gfork_core::recover(core, dev, s));
                elle::record_crash(hist, t0 + 9);
            }
        }
        for kid in 1..4 {
            let kstr = str("L", kid);
            let found, iok = gfork_core::get(core, dev, s, 0, kstr[..], cur_val);
            assert(found && iok);
            parse_u64_list(cur_val[..], list_vals);
            for lv in list_vals { elle::record_durable_value(hist, kid, lv); }
        }
        let _, cur_ok = gfork_core::advance_cursor(core, dev, s, "analytics", 10, 200);
        assert(cur_ok);
        let chunks_before = store.chunks.count;
        var snap2 = gfork_core::SnapshotManifest { .. };
        let snap2_ok = gfork_core::create_snapshot(core, dev, s, store, snap2);
        let chunks_after = store.chunks.count;

        var elle_res = elle::ElleReport { .. };
        elle::check(hist, elle_res);

        // PITR `restore_until(mid_lsn)` and `restore_until(13)` from snap1 + recovered WAL archive!
        var pitr_mid = gfork_core::TempSnap { .. };
        let pitr_mid_ok = gfork_core::restore_until(mid_lsn, snap1, store, core.wal_archive[..], pitr_mid);
        var mv: u8[>..] = [];
        let got_l2 = gfork_core::temp_snap_get(pitr_mid, 0, "L2", mv);

        var pitr_end = gfork_core::TempSnap { .. };
        let pitr_end_ok = gfork_core::restore_until(13, snap1, store, core.wal_archive[..], pitr_end);
        var ev: u8[>..] = [];
        let got_l2_end = gfork_core::temp_snap_get(pitr_end, 0, "L2", ev);
        let pitr_cur_ok = pitr_end.cursors.len == 1 && pitr_end.cursors[0].acked_lsn == 10;

        // Adversarial PITR negative checks (all MUST fail closed!):
        // (a) target_lsn < snap.base_lsn
        var pitr_neg = gfork_core::TempSnap { .. };
        let neg_lt = !gfork_core::restore_until(snap1.base_lsn - 1, snap1, store, core.wal_archive[..], pitr_neg);
        // (b) truncated WAL archive
        let neg_trunc = !gfork_core::restore_until(13, snap1, store, core.wal_archive[..16], pitr_neg);
        // (c) tampered WAL archive trailing byte
        var bad_wal: u8[>..] = [];
        bad_wal.append(core.wal_archive[..]);
        bad_wal[bad_wal.len - 1] ^= 0xFF;
        let neg_wal = !gfork_core::restore_until(13, snap1, store, bad_wal[..], pitr_neg);
        // (d) tampered manifest_hash
        snap1.manifest_hash[0] ^= 0x01;
        let neg_mh = !gfork_core::restore_until(13, snap1, store, core.wal_archive[..], pitr_neg);
        snap1.manifest_hash[0] ^= 0x01;
        // (e) tampered cold chunk bytes inside ContentStore
        store.data[0] ^= 0x01;
        let neg_chunk = !gfork_core::restore_until(13, snap1, store, core.wal_archive[..], pitr_neg);
        store.data[0] ^= 0x01;

        // (f) tampered cursor inside SnapshotManifest (caught by manifest_hash!)
        let saved_cur_ack = snap2.cursors[0].acked_lsn;
        snap2.cursors[0].acked_lsn = 9999;
        let neg_cur = !gfork_core::restore_until(13, snap2, store, core.wal_archive[..], pitr_neg);
        snap2.cursors[0].acked_lsn = saved_cur_ack;

        test::check(r, "elle_strict_1sr_and_blake3_pitr_restore_until",
                    elle_res.ok && elle_res.anomalies == elle::ANOM_NONE &&
                    snap1_ok && snap2_ok && snap2.segs.len == 2 && chunks_before == 1 && chunks_after == 2 &&
                    pitr_mid_ok && got_l2 && mv[..] == "1,4,7" &&
                    pitr_end_ok && got_l2_end && ev[..] == "1,4,7,10" && pitr_cur_ok &&
                    neg_lt && neg_trunc && neg_wal && neg_mh && neg_chunk && neg_cur);
    }

    // ------------------------------------------------------------------------
    // 7. Reactive WAL Watch (`SubRing` wired, >16-key overflow, `min_retained_lsn` resync,
    //    cursor monotonicity/`max_lag_ms`), Unpinned `snap_as_of`, and `@spec` Models
    // ------------------------------------------------------------------------
    print("=== 7. Reactive WAL Watch + cursors + unpinned snap_as_of + @spec models ===\n");
    {
        var s = sim::Sim { .. };
        sim::init_seed(s, 888, 10000);
        var dev = storage_sim::SimBlockDev { .. };
        var core = gfork_core::GforkCore { .. };
        let cfg = gfork_core::CoreConfig { max_lag_lsn: 10, max_lag_ms: 5000, .. };
        assert(gfork_core::open_sim(core, dev, s, cfg));

        let l1, ok1 = gfork_core::put(core, dev, s, 1, "hot_key", "v1", 10);
        assert(ok1 && l1 == 1);

        for i in 0..20 {
            let k = str("bulk_", i);
            assert(gfork_core::enqueue_put(core, i % 4, 2, k[..], "b", 20));
        }
        let cr2 = gfork_core::commit_batch(core, dev, s);
        assert(cr2.ok && cr2.count == 20);
        assert(core.notices[1].key_bloom_64 == gfork_core::BLOOM_OVERFLOW_SENTINEL);
        assert(core.notices[1].overflow_len == 20);

        var sub_hit = gfork_core::sub_new(4, (1 as u64) << 2, gfork_core::key_hash64(2, "bulk_7"));
        var sub_miss = gfork_core::sub_new(4, (1 as u64) << 2, gfork_core::key_hash64(2, "not_there"));

        var out_n: gfork_core::CommitNotice[>..] = [];
        let st_hit = gfork_core::watch_from(core, sub_hit, 0, 0, out_n);
        let hit_cnt = out_n.len;
        let hit_last = sub_hit.state.last_lsn;
        let st_miss = gfork_core::watch_from(core, sub_miss, 0, 0, out_n);
        let miss_cnt = out_n.len;

        // Durable cursor validation: empty group rejected; rollback does not regress `acked_lsn` or clear `unhealthy`!
        assert(!gfork_core::enqueue_cursor_advance(core, 0, "", 1, 10));
        let _, cok1 = gfork_core::advance_cursor(core, dev, s, "laggy", 2, 10);
        let _, cok2 = gfork_core::advance_cursor(core, dev, s, "healthy", 20, 100);
        assert(cok1 && cok2);
        core.now_ms = 120;
        let pin = gfork_core::update_cursor_health_and_pin(core);
        let laggy_unhealthy = core.cursors[0].unhealthy && !core.cursors[1].unhealthy && pin == 20;
        // Stale rollback advance on `laggy` (acked=1 <= 2) must keep `acked_lsn == 2` and `unhealthy == true`!
        let _, cok_stale = gfork_core::advance_cursor(core, dev, s, "laggy", 1, 130);
        assert(cok_stale && core.cursors[0].acked_lsn == 2 && core.cursors[0].unhealthy);

        // Slow-client eviction directly via `watch_from` on cap=2 `SubRing` (4 matching notices > cap 2)!
        var slow = gfork_core::sub_new(2, gfork_core::U64_MAX, 0);
        let st_ev = gfork_core::watch_from(core, slow, 0, 0, out_n);
        let slow_evicted = slow.state.evicted;
        gfork_core::sub_reset_after_resync(slow, core.bounds.tail);
        let st_after = gfork_core::watch_from(core, slow, slow.state.last_lsn, 0, out_n);

        // Unpinned Temporal `snap_as_of(lsn)` + `min_retained_lsn` compaction `NeedResync` even for `last_lsn == 0`!
        let _, ok_ow = gfork_core::put(core, dev, s, 1, "hot_key", "v2_new", 140);
        assert(ok_ow);
        gfork_core::freeze_warm(core);
        assert(gfork_core::flush_cold(core, dev, s));
        assert(core.min_retained_lsn == 20);
        var late_sub = gfork_core::sub_new(8, gfork_core::U64_MAX, 0);
        let st_late0 = gfork_core::watch_from(core, late_sub, 0, 0, out_n);

        // Time-based `max_lag_ms` health shedding: advance clock past 5000 ms -> `healthy` becomes unhealthy!
        core.now_ms = 6000;
        let _ = gfork_core::update_cursor_health_and_pin(core);
        let time_shed_ok = core.cursors[1].unhealthy;

        let readers_before = core.epochs.active_readers;
        var tsnap = gfork_core::TempSnap { .. };
        let ts_ok = gfork_core::snap_as_of(core, dev, s, 1, tsnap);
        let readers_after = core.epochs.active_readers;
        var old_v: u8[>..] = [];
        let got_old = gfork_core::temp_snap_get(tsnap, 1, "hot_key", old_v);
        var cur_v: u8[>..] = [];
        let got_cur, cur_iok = gfork_core::get(core, dev, s, 1, "hot_key", cur_v);

        test::check(r, "reactive_watch_overflow_eviction_cursor_bounds_and_unpinned_snap_as_of",
                    st_hit == gfork_core::WatchStatus.Ok && hit_cnt == 1 && hit_last == 21 &&
                    st_miss == gfork_core::WatchStatus.Empty && miss_cnt == 0 &&
                    st_ev == gfork_core::WatchStatus.NeedResync && slow_evicted &&
                    st_after == gfork_core::WatchStatus.Empty &&
                    st_late0 == gfork_core::WatchStatus.NeedResync &&
                    laggy_unhealthy && time_shed_ok &&
                    ts_ok && readers_before == 0 && readers_after == 0 &&
                    got_old && old_v[..] == "v1" &&
                    got_cur && cur_iok && cur_v[..] == "v2_new");

        var hl_rep = spec::VerifyReport {};
        gfork_core_spec::verify_hybrid_log_spec(hl_rep);
        var wm_rep = spec::VerifyReport {};
        gfork_core_spec::verify_watch_spec(wm_rep);
        print("  [@spec gfork_hybrid_log: ok=", hl_rep.ok, " states=", hl_rep.states,
              " transitions=", hl_rep.transitions, "]\n");
        print("  [@spec gfork_watch: ok=", wm_rep.ok, " states=", wm_rep.states,
              " transitions=", wm_rep.transitions, "]\n");
        test::check(r, "spec_models_gfork_hybrid_log_and_gfork_watch_verified",
                    hl_rep.ok && hl_rep.states > 20 &&
                    wm_rep.ok && wm_rep.states > 20);
    }

    let _ = fs::remove_tree(wdir[..]);
    if test::finish(r, "phase34a1_verify") != 0 { abort("phase34a1_verify failed"); }
}
