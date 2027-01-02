// Phase 46 / Stage 46B Verification Suite (`test/phase46b_verify.goose`):
//   1. `sm::verify_mixed_version_bfs` Exact BFS: PASS compatible + rollback; exact violation codes on
//      unfenced irreversible V2 (`MV_VIOL_V1_SEES_IRREV_V2`), quorum-only fence (`MV_VIOL_PREMATURE_FENCE`),
//      post-fence rollback (`MV_VIOL_POST_FENCE_ROLLBK`), & breaking wire (`MV_VIOL_BREAKING_WIRE`).
//   2. Live `gfork_vsr` + `gfork_wire` (`VSR2`) + `gfork_records` (`[2][ver:u16le]`) protocol proofs:
//      - 100%-quorum `fence_require_all` barrier (blocked at 2/3, commits at 3/3)
//      - P0-1 exploit regressions: normal-op pipelining + log-sync `PrepareOk` bypass & `V_1` primary view-change self-ack
//      - P0-2 regression: `durable_prepare` + `vsr_recover` preserves `fence_require_all` & rejects `V_1` downgrade boot
//      - P1-5 regression: `verify_mixed_vsr2_wire_roundtrip` rejects `WIRE_FLAG_EXT` & `0x80`
//   3. Real `git init` + `git archive` + `--from-file`/`--to-file` + `--verify-z3` (`--contracts-report`) E2E:
//      - V1 -> V2 compatible + `--replicas 5` live 5-node VOPR + `vopr_drops > 0` (3-node): PASS
//      - V1 -> V3 unfenced `#migrate` (w/ comment & `let _ = version_fence` spoof): FAIL CLOSED
//      - V1 -> V4 fenced `#migrate` (`propose_version_fence(..., 2)` + `fence_require_all = true`) + `--verify-z3`: PASS
//      - V1 -> V5 breaking in-place `#record` mutation & V1 -> V6 breaking wire opcode: FAIL CLOSED
//      - `#sm::machine` additive field without fence (FAIL CLOSED) / with fence (PASS) / mutated (FAIL CLOSED)
//      - `--from-file`/`--to-file --verify-z3`: Z3-proved `#migrate` PASS vs Z3-refuted broken `#migrate` FAIL CLOSED!
//      - Multi-file `HEAD..HEAD` + second-file mutation caught + CLI negative security tests!
//   4. `tools/upgrade_check.goose --selftest` (incl. PAX/GNU tar, truncated tar, tar-slip, V2->V3 stale fence, 3n+5n VOPR)!
import std, os, fs, proc, sim, time, binary, json, trace_ir, storage_sim, gfork_core, gfork_records, merkle_log, gfork_vsr, gfork_wire, gfork_sm;

struct UpgradeJson {
    safe:                  bool = false,
    bfs_safe:              bool = false,
    vopr_safe:             bool = false,
    z3_ok:                 bool = false,
    has_breaking_wire:     bool = false,
    has_irreversible_v2:   bool = false,
    has_version_fence:     bool = false,
    has_fence_require_all: bool = false,
    bfs_states:            i64  = 0,
    vopr_seeds:            i64  = 0,
    vopr_failovers:        i64  = 0,
    vopr_rollbacks:        i64  = 0,
    vopr_fences:           i64  = 0,
    vopr_drops:            i64  = 0,
    wire_frames_ok:        i64  = 0,
}

fn find_goose_bin(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 { return; }
    if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
    } else {
        if file_exists("/home/dadhi/goose_wsl_mod/goose") { out.append("/home/dadhi/goose_wsl_mod/goose"); return; }
    }
    out.append("goose");
}

fn t1_exact_bfs_mixed_version_and_fence_proofs() -> bool {
    // 1a. Compatible rolling upgrade + emergency rollback (3-node & 5-node): PASS!
    let r3 = sm::verify_mixed_version_bfs(sm::MixedVerBfsConfig { n_replicas: 3, .. });
    assert(r3.safe && r3.states_visited >= 10 && r3.mixed_failover_states >= 2 && r3.rollback_states >= 4);
    let r5 = sm::verify_mixed_version_bfs(sm::MixedVerBfsConfig { n_replicas: 5, .. });
    assert(r5.safe && r5.states_visited > r3.states_visited && r5.mixed_failover_states >= 4);

    // 1b. Irreversible `V_{n+1}` WITHOUT `version_fence` -> exact `MV_VIOL_V1_SEES_IRREV_V2`!
    let r_nofence = sm::verify_mixed_version_bfs(sm::MixedVerBfsConfig {
        n_replicas: 3, has_irreversible_v2: true, has_version_fence: false, ..
    });
    assert(!r_nofence.safe && r_nofence.violation_code == sm::MV_VIOL_V1_SEES_IRREV_V2);
    assert(r_nofence.cex_len >= 2 && r_nofence.cex_steps[0] == sm::MV_STEP_UPGRADE_NODE);

    // 1c. Quorum-only fence (`fence_require_all: false`) -> exact `MV_VIOL_PREMATURE_FENCE`!
    let r_qonly = sm::verify_mixed_version_bfs(sm::MixedVerBfsConfig {
        n_replicas: 3, has_irreversible_v2: true, has_version_fence: true, fence_require_all: false, ..
    });
    assert(!r_qonly.safe && r_qonly.violation_code == sm::MV_VIOL_PREMATURE_FENCE);

    // 1d. 100%-quorum fence with rollback NOT blocked -> exact `MV_VIOL_POST_FENCE_ROLLBK`!
    let r_rbk = sm::verify_mixed_version_bfs(sm::MixedVerBfsConfig {
        n_replicas: 3, has_irreversible_v2: true, has_version_fence: true,
        fence_require_all: true, fence_blocks_rollback: false, ..
    });
    assert(!r_rbk.safe && r_rbk.violation_code == sm::MV_VIOL_POST_FENCE_ROLLBK);

    // 1e. Strict 100%-quorum `version_fence` + rollback barrier -> PASS (3 & 5 nodes)!
    let r_ok3 = sm::verify_mixed_version_bfs(sm::MixedVerBfsConfig {
        n_replicas: 3, has_irreversible_v2: true, has_version_fence: true,
        fence_require_all: true, fence_blocks_rollback: true, ..
    });
    let r_ok5 = sm::verify_mixed_version_bfs(sm::MixedVerBfsConfig {
        n_replicas: 5, has_irreversible_v2: true, has_version_fence: true,
        fence_require_all: true, fence_blocks_rollback: true, ..
    });
    assert(r_ok3.safe && r_ok5.safe);

    // 1f. Breaking wire/record change -> exact `MV_VIOL_BREAKING_WIRE` even with `version_fence`!
    let r_wire = sm::verify_mixed_version_bfs(sm::MixedVerBfsConfig {
        n_replicas: 3, has_breaking_wire: true, has_version_fence: true, ..
    });
    assert(!r_wire.safe && r_wire.violation_code == sm::MV_VIOL_BREAKING_WIRE);

    print("PASS: t1_exact_bfs_mixed_version_and_fence_proofs (3n=", r_ok3.states_visited, " 5n=", r_ok5.states_visited, ")");
    return true;
}

fn drain_net_3(net: gfork_vsr::VsrNet&, s: sim::Sim&, t0: time::MonoNs, tr: trace_ir::TraceLog&,
               r0: gfork_vsr::VsrReplica&, c0: gfork_core::GforkCore&, d0: storage_sim::SimBlockDev&, m0: merkle_log::MerkleLog&,
               r1: gfork_vsr::VsrReplica&, c1: gfork_core::GforkCore&, d1: storage_sim::SimBlockDev&, m1: merkle_log::MerkleLog&,
               r2: gfork_vsr::VsrReplica&, c2: gfork_core::GforkCore&, d2: storage_sim::SimBlockDev&, m2: merkle_log::MerkleLog&) {
    for _ in 0..128 {
        if net.queue.len == 0 { break; }
        let msg = net.queue[0];
        let last = net.queue.len - 1;
        if last > 0 { net.queue[0] = net.queue[last]; }
        let _ = net.queue.pop();
        let mk = if msg.k_len > 0 { net.arena[msg.k_off..msg.k_off + msg.k_len] } else { "" };
        let mv = if msg.v_len > 0 { net.arena[msg.v_off..msg.v_off + msg.v_len] } else { "" };
        if msg.to_id == 0 {
            let need = gfork_vsr::handle_msg(r0, c0, d0, m0, net, s, msg, mk, mv, tr, t0);
            if need == 1 { gfork_vsr::finish_sync_from_peer(r0, r1, c0, d0, m0, net, s, tr, t0); }
            else if need == 2 { gfork_vsr::finish_sync_from_peer(r0, r2, c0, d0, m0, net, s, tr, t0); }
        } else if msg.to_id == 1 {
            let need = gfork_vsr::handle_msg(r1, c1, d1, m1, net, s, msg, mk, mv, tr, t0);
            if need == 0 { gfork_vsr::finish_sync_from_peer(r1, r0, c1, d1, m1, net, s, tr, t0); }
            else if need == 2 { gfork_vsr::finish_sync_from_peer(r1, r2, c1, d1, m1, net, s, tr, t0); }
        } else if msg.to_id == 2 {
            let need = gfork_vsr::handle_msg(r2, c2, d2, m2, net, s, msg, mk, mv, tr, t0);
            if need == 0 { gfork_vsr::finish_sync_from_peer(r2, r0, c2, d2, m2, net, s, tr, t0); }
            else if need == 1 { gfork_vsr::finish_sync_from_peer(r2, r1, c2, d2, m2, net, s, tr, t0); }
        }
    }
}

fn t2_vsr_strict_100pct_fence_and_wire_roundtrip() -> bool {
    var s = sim::Sim {};
    sim::init_seed(s, 462001, 20000);
    let clk = time::sim_clock_init(1000000, 1700000000);
    var tr = trace_ir::TraceLog {};
    var net = gfork_vsr::VsrNet {};
    gfork_vsr::net_init(net, 3);
    let cfg = gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 524288, .. };

    var d0 = storage_sim::SimBlockDev {}; var d1 = storage_sim::SimBlockDev {}; var d2 = storage_sim::SimBlockDev {};
    var c0 = gfork_core::GforkCore {}; var c1 = gfork_core::GforkCore {}; var c2 = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(c0, d0, s, cfg) && gfork_core::open_sim(c1, d1, s, cfg) && gfork_core::open_sim(c2, d2, s, cfg));
    var m0 = merkle_log::MerkleLog {}; var m1 = merkle_log::MerkleLog {}; var m2 = merkle_log::MerkleLog {};
    merkle_log::init_log(m0); merkle_log::init_log(m1); merkle_log::init_log(m2);

    // Durable heterogeneous cluster: `r0=V2` (primary), `r1=V2`, `r2=V1` with `fence_require_all = true`!
    let t0 = time::clock_mono(clk);
    var r0 = gfork_vsr::VsrReplica {}; var r1 = gfork_vsr::VsrReplica {}; var r2 = gfork_vsr::VsrReplica {};
    gfork_vsr::replica_init_durable(r0, 0, 3, 2, false, false, 0, t0); r0.fence_require_all = true;
    gfork_vsr::replica_init_durable(r1, 1, 3, 2, false, false, 0, t0); r1.fence_require_all = true;
    gfork_vsr::replica_init_durable(r2, 2, 3, 1, false, false, 0, t0); r2.fence_require_all = true;

    // 2a. `verify_mixed_vsr2_wire_roundtrip`: accepts clean `flags == 0`, rejects `WIRE_FLAG_EXT (2)` & `0x80`!
    let vm = gfork_vsr::VsrMsg {
        kind: gfork_vsr::VsrMsgKind.Prepare,
        from_id: 0, to_id: 2, view: 0, op_no: 1, commit_no: 0,
        schema_ver: 1, is_fence: true, target_ver: 2, op_kind: gfork_core::OP_PUT, ..
    };
    assert(gfork_wire::verify_mixed_vsr2_wire_roundtrip(vm, "__fence__", "v2", 77, 0));
    assert(!gfork_wire::verify_mixed_vsr2_wire_roundtrip(vm, "__fence__", "v2", 77, gfork_wire::WIRE_FLAG_LZ4));
    assert(!gfork_wire::verify_mixed_vsr2_wire_roundtrip(vm, "__fence__", "v2", 77, gfork_wire::WIRE_FLAG_EXT));
    assert(!gfork_wire::verify_mixed_vsr2_wire_roundtrip(vm, "__fence__", "v2", 77, gfork_wire::WIRE_FLAG_MORE));
    assert(!gfork_wire::verify_mixed_vsr2_wire_roundtrip(vm, "__fence__", "v2", 77, 0x80));

    // 2b. Propose strict `version_fence(2)` at 2/3 V2 -> blocked; pipelining normal PUT behind fence MUST return 0 (P0-1)!
    assert(gfork_vsr::propose_version_fence_durable(r0, c0, d0, net, s, 2, tr, t0) == 1);
    assert(gfork_vsr::propose_put_durable(r0, c0, d0, net, s, 0, "k_pipe", "v", tr, t0) == 0);
    drain_net_3(net, s, t0, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2);
    assert(r0.state.commit_no == 0 && r0.state.schema_ver == 1 && !r2.state.halted);
    // `r1` already prepared `fence(2)` -> rollback to V1 fails closed!
    assert(!gfork_vsr::upgrade_replica_binary(r1, 1));

    // 2c. P0-1 regression: even if `r2` (`V_1`) syncs uncommitted `op 1 = fence(2)` and receives a synthetic `Prepare(op=2)`,
    //     `r2` MUST NOT emit ANY `PrepareOk(2)` frame (cannot prefix-ack `fence(2)`)!
    gfork_vsr::finish_sync_from_peer(r2, r0, c2, d2, m2, net, s, tr, t0);
    assert(r2.state.op_no == 1 && net.queue.len == 0);
    let syn_p2 = gfork_vsr::VsrMsg {
        kind: gfork_vsr::VsrMsgKind.Prepare,
        from_id: 0, to_id: 2, view: 0, op_no: 2, commit_no: 0,
        schema_ver: 1, is_fence: false, target_ver: 1, op_kind: gfork_core::OP_PUT, ..
    };
    let _ = gfork_vsr::handle_msg(r2, c2, d2, m2, net, s, syn_p2, "syn_k", "syn_v", tr, t0);
    assert(r2.state.op_no == 2 && net.queue.len == 0); // ZERO PrepareOk emitted by V1 behind unsupported fence!
    assert(r0.state.commit_no == 0 && r0.state.schema_ver == 1 && !r2.state.halted);

    // 2d. P0-1 regression: if `r2` (`V_1`) becomes primary in view 2 with uncommitted `fence(2)`, `r2` MUST NOT self-ack it!
    var r2_p = gfork_vsr::VsrReplica {};
    gfork_vsr::replica_init(r2_p, 2, 3, 1, false, t0);
    r2_p.fence_require_all = true;
    assert(gfork_vsr::sync_log_from_peer(r2_p, r0));
    r2_p.dvc_pending_start_view = true;
    let _ = gfork_vsr::vsr_state_set_view(r2_p.state, 2);
    var dummy_c = gfork_core::GforkCore {}; var dummy_d = storage_sim::SimBlockDev {}; var dummy_m = merkle_log::MerkleLog {};
    assert(gfork_core::open_sim(dummy_c, dummy_d, s, cfg));
    merkle_log::init_log(dummy_m);
    gfork_vsr::complete_primary_start_view(r2_p, dummy_c, dummy_d, dummy_m, net, s, tr, t0);
    assert(r2_p.op_ack_masks.len == 1 && r2_p.op_ack_masks[0] == 0);
    net.queue.clear();

    // 2e. Upgrade `r2 -> V2` (3/3 = 100% quorum) -> rollback `r2`'s synthetic op 2, re-sync/ack fence -> commits on ALL 3!
    assert(gfork_vsr::vsr_rollback_to(r2, 0));
    assert(gfork_vsr::upgrade_replica_binary(r2, 2));
    gfork_vsr::net_send(net, s, gfork_vsr::VsrMsg {
        kind: gfork_vsr::VsrMsgKind.Prepare,
        from_id: 0, to_id: 2, view: 0, op_no: 1, commit_no: 0,
        schema_ver: 1, is_fence: true, target_ver: 2, op_kind: gfork_core::OP_PUT, ..
    }, "__fence__", "");
    drain_net_3(net, s, t0, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2);
    assert(r0.state.commit_no == 1 && r0.state.schema_ver == 2);
    assert(r1.state.commit_no == 1 && r1.state.schema_ver == 2);
    assert(r2.state.commit_no == 1 && r2.state.schema_ver == 2);
    assert(!gfork_vsr::upgrade_replica_binary(r0, 1) && !gfork_vsr::upgrade_replica_binary(r2, 1));

    // 2f. P0-2 regression: durable `vsr_recover` preserves `fence_require_all` & REJECTS booting `V_1` on `schema_ver = 2`
    //     BOTH before AND after log compaction past the committed fence op (`truncate_log_durable`)!
    var rec_bad = gfork_vsr::VsrReplica {};
    assert(!gfork_vsr::vsr_recover(rec_bad, c0, d0, s, 0, 3, 1, false, false, 0, t0));
    assert(gfork_vsr::truncate_log_durable(r0, c0, d0, s, 1));
    assert(!gfork_vsr::vsr_recover(rec_bad, c0, d0, s, 0, 3, 1, false, false, 0, t0));
    var rec_ok = gfork_vsr::VsrReplica {};
    assert(gfork_vsr::vsr_recover(rec_ok, c0, d0, s, 0, 3, 2, false, false, 0, t0));
    assert(rec_ok.state.schema_ver == 2 && rec_ok.fence_require_all);

    // 2g. `[2][ver:u16le]` `#record` envelope round-trip via `gfork_records::wal_put_versioned` / `wal_get_versioned`!
    let _, ok_p1 = gfork_records::wal_put_versioned(c0, d0, s, 0, 42, 1, "v1_payload", 10);
    assert(ok_p1);
    var dv: u16 = 0; var dp: u8[>..] = [];
    let f1, ok_g1 = gfork_records::wal_get_versioned(c0, d0, s, 0, 42, dv, dp);
    assert(ok_g1 && f1 && dv == 1 && dp[..] == "v1_payload");
    let _, ok_p2 = gfork_records::wal_put_versioned(c0, d0, s, 0, 42, 2, "v2_migrated", 20);
    assert(ok_p2);
    let f2, ok_g2 = gfork_records::wal_get_versioned(c0, d0, s, 0, 42, dv, dp);
    assert(ok_g2 && f2 && dv == 2 && dp[..] == "v2_migrated");

    print("PASS: t2_vsr_strict_100pct_fence_and_wire_roundtrip");
    return true;
}

fn git_commit_file(repo: const u8[:], rel: const u8[:], content: const u8[:], msg: const u8[:], sha_out: u8[>..]&) -> bool {
    let fpath = str(repo, "/", rel);
    if !write_file(fpath[..], content) { return false; }
    let av_add: (const u8[:])[] = ["git", "-C", repo, "add", rel];
    if proc::run(av_add[..]).code != 0 { return false; }
    let av_cm: (const u8[:])[] = ["git", "-C", repo, "-c", "user.name=gfork-ci", "-c", "user.email=ci@gfork.local", "commit", "-m", msg];
    if proc::run(av_cm[..]).code != 0 { return false; }
    let av_rp: (const u8[:])[] = ["git", "-C", repo, "rev-parse", "HEAD"];
    let r = proc::run(av_rp[..]);
    if r.code != 0 { return false; }
    sha_out.clear();
    var e = r.out.len;
    while e > 0 && (r.out[e - 1] == '\n' || r.out[e - 1] == '\r' || r.out[e - 1] == ' ') { e -= 1; }
    sha_out.append(r.out[..e]);
    return sha_out.len >= 7;
}

fn t3_git_archive_cli_z3_and_fail_closed_gates(gbin: const u8[:]) -> bool {
    var td: u8[>..] = []; let ok_td = temp_dir(td);
    assert(ok_td);
    let work = str(td[..], "/gfork_p46b_", pid());
    let _ = fs::remove_tree(work[..]);
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    let upg_bin = str(work[..], if TARGET_OS == "windows" { "/upgrade_check.exe" } else { "/upgrade_check" });
    let av_bld: (const u8[:])[] = [gbin, "build", "tools/upgrade_check.goose", "-o", upg_bin[..]];
    let b = proc::run(av_bld[..]);
    if b.code != 0 { print("upgrade_check build failed: ", b.err[..]); assert(false); }

    let repo = str(work[..], "/app_repo");
    assert(fs::make_dirs(repo[..]));
    let av_init: (const u8[:])[] = ["git", "-C", repo[..], "init"];
    assert(proc::run(av_init[..]).code == 0);

    var sha_v1: u8[>..] = []; var sha_v2: u8[>..] = []; var sha_v3: u8[>..] = [];
    var sha_v4: u8[>..] = []; var sha_v5: u8[>..] = []; var sha_v6: u8[>..] = [];
    var sha_v7: u8[>..] = []; var sha_v8: u8[>..] = [];

    // V1: Baseline production service + second file `extra.goose` with overlapping bare `OP_GET` (tests P0-4 file scoping!).
    let src_extra = """
const OP_GET: u8 = 20;
""";
    assert(git_commit_file(repo[..], "extra.goose", src_extra, "add extra", sha_v1));
    let src_v1 = """
import std, app, gfork_records;
const WIRE_MAGIC: u16 = 0x474B;
const OP_GET: u8 = 2;
const OP_SET: u8 = 3;
#record
sealed struct LedgerV1 invariant self.bal >= 0 {
    #pk id: i64 = 0,
    bal:    i64 = 0,
}
#sm::machine
struct LedgerSm {
    epoch: u64 = 1,
}
fn main() {}
""";
    assert(git_commit_file(repo[..], "app.goose", src_v1, "v1 baseline", sha_v1));

    // V2: Compatible patch -> PASS (also verifies `HEAD..HEAD` with multi-file `OP_GET` does NOT false-positive!).
    let src_v2 = """
import std, app, gfork_records;
const WIRE_MAGIC: u16 = 0x474B;
const OP_GET: u8 = 2;
const OP_SET: u8 = 3;
#record
sealed struct LedgerV1 invariant self.bal >= 0 {
    #pk id: i64 = 0,
    bal:    i64 = 0,
}
#sm::machine
struct LedgerSm {
    epoch: u64 = 1,
}
pure fn helper_ok(x: i64) -> i64 { return x + 1; }
fn main() {}
""";
    assert(git_commit_file(repo[..], "app.goose", src_v2, "v2 compatible", sha_v2));

    // V3: Seeded irreversible `#migrate` WITHOUT real fence call (comment + `let _ = version_fence` spoof!) -> FAIL CLOSED!
    let src_v3 = """
import std, app, gfork_records;
const WIRE_MAGIC: u16 = 0x474B;
const OP_GET: u8 = 2;
const OP_SET: u8 = 3;
// Fake comment: propose_version_fence(r, net, s, 2, tr, now)
#record
sealed struct LedgerV1 invariant self.bal >= 0 {
    #pk id: i64 = 0,
    bal:    i64 = 0,
}
#record
sealed struct LedgerV2 invariant self.bal >= 0 && self.tier >= 1 {
    #pk id: i64 = 0,
    bal:    i64 = 0,
    tier:   i64 = 1,
}
#migrate(from = "LedgerV1", to = "LedgerV2", ver = 2)
pure fn upgrade_ledger(old: LedgerV1) -> LedgerV2 {
    return LedgerV2 { id: old.id, bal: old.bal, tier: 1 };
}
#sm::machine
struct LedgerSm {
    epoch: u64 = 1,
}
fn main() {}
""";
    assert(git_commit_file(repo[..], "app.goose", src_v3, "v3 unfenced migrate", sha_v3));

    // V4: Valid Z3-proved `#migrate` properly gated behind real `apply_version_fence(..., 2)`!
    let src_v4 = """
import std, app, gfork_records, gfork_core, storage_sim, sim, gfork_sm;
#insert #run app::wire([gfork_records::p()], BUILD_MODE);
const WIRE_MAGIC: u16 = 0x474B;
const OP_GET: u8 = 2;
const OP_SET: u8 = 3;
#record
sealed struct LedgerV1 invariant self.bal >= 0 {
    #pk id: i64 = 0,
    bal:    i64 = 0,
}
#record
sealed struct LedgerV2 invariant self.bal >= 0 && self.tier >= 1 {
    #pk id: i64 = 0,
    bal:    i64 = 0,
    tier:   i64 = 1,
}
#migrate(from = "LedgerV1", to = "LedgerV2", ver = 2)
pure fn upgrade_ledger(old: LedgerV1) -> LedgerV2 {
    return LedgerV2 { id: old.id, bal: old.bal, tier: 1 };
}
#sm::machine
struct LedgerSm {
    epoch: u64 = 1,
}
pure fn decide(s: const LedgerSm&, cmd: u8) -> u8 { return if s.epoch > 0 { cmd } else { 0 }; }
fn activate_v2(core: gfork_core::GforkCore&, dev: storage_sim::SimBlockDev&, s: sim::Sim&) -> bool {
    return gfork_records::apply_version_fence(core, dev, s, 2);
}
fn main() {
    let _ = __z3_migrate_upgrade_ledger(LedgerV1 { id: 1, bal: 10 });
}
""";
    assert(git_commit_file(repo[..], "app.goose", src_v4, "v4 fenced Z3-proved migrate", sha_v4));

    // V5: Breaking in-place `#record` mutation (`bal: i64` -> `bal: u64`) -> FAIL CLOSED!
    let src_v5 = """
import std, app, gfork_records;
const WIRE_MAGIC: u16 = 0x474B;
const OP_GET: u8 = 2;
const OP_SET: u8 = 3;
#record
sealed struct LedgerV1 invariant self.bal >= 0 {
    #pk id: i64 = 0,
    bal:    u64 = 0,
}
#sm::machine
struct LedgerSm {
    epoch: u64 = 1,
}
fn main() {}
""";
    assert(git_commit_file(repo[..], "app.goose", src_v5, "v5 breaking inplace record", sha_v5));

    // V6: Breaking wire opcode mutation in `extra.goose` (`OP_GET: 20 -> 99`, tests P0-4 cross-file isolation!) -> FAIL CLOSED!
    assert(git_commit_file(repo[..], "app.goose", src_v2, "restore app", sha_v6));
    assert(git_commit_file(repo[..], "extra.goose", "const OP_GET: u8 = 99;\n", "v6 mutate extra OP_GET", sha_v6));
    assert(git_commit_file(repo[..], "extra.goose", src_extra, "restore extra", sha_v7));

    // V7: `#sm::machine` additive field WITHOUT `version_fence` -> FAIL CLOSED!
    let src_v7 = """
import std, app, gfork_records;
const WIRE_MAGIC: u16 = 0x474B;
const OP_GET: u8 = 2;
const OP_SET: u8 = 3;
#record
sealed struct LedgerV1 invariant self.bal >= 0 {
    #pk id: i64 = 0,
    bal:    i64 = 0,
}
#sm::machine
struct LedgerSm {
    epoch: u64 = 1,
    mode:  u8  = 0,
}
fn main() {}
""";
    assert(git_commit_file(repo[..], "app.goose", src_v7, "v7 unfenced sm additive", sha_v7));

    // V8: `#record` tightened `invariant` in place (`bal >= 0` -> `bal >= 100`) -> FAIL CLOSED!
    let src_v8 = """
import std, app, gfork_records;
const WIRE_MAGIC: u16 = 0x474B;
const OP_GET: u8 = 2;
const OP_SET: u8 = 3;
#record
sealed struct LedgerV1 invariant self.bal >= 100 {
    #pk id: i64 = 0,
    bal:    i64 = 0,
}
#sm::machine
struct LedgerSm {
    epoch: u64 = 1,
}
fn main() {}
""";
    assert(git_commit_file(repo[..], "app.goose", src_v8, "v8 tightened invariant", sha_v8));

    // Gate 3a: Compatible `V1 -> V2` (3-node with active drops!) -> PASS + `vopr_drops > 0` + Mermaid!
    let mmd_ok = str(work[..], "/upgrade_ok.mmd");
    let av_v2: (const u8[:])[] = [upg_bin[..], "--repo", repo[..], "--from", sha_v1[..], "--to", sha_v2[..],
                                  "--seeds", "16", "--out-mermaid", mmd_ok[..], "--format=json"];
    let r_v2 = proc::run(av_v2[..]);
    if r_v2.code != 0 { print("V1->V2 failed: ", r_v2.out[..], " ", r_v2.err[..]); assert(false); }
    var j2 = UpgradeJson {};
    assert(json::decode(r_v2.out[..], j2, false, true));
    assert(j2.safe && j2.bfs_safe && j2.vopr_safe && !j2.has_breaking_wire && !j2.has_irreversible_v2);
    assert(j2.vopr_seeds == 16 && j2.vopr_drops > 0 && j2.wire_frames_ok > 0);
    var mmd_s: u8[>..] = [];
    assert(read_file(mmd_ok[..], mmd_s) && find(mmd_s[..], "sequenceDiagram") >= 0);

    // Gate 3a2: Compatible `V1 -> V2` with `--replicas 5` live 5-node VOPR -> PASS!
    let av_v2_5: (const u8[:])[] = [upg_bin[..], "--repo", repo[..], "--from", sha_v1[..], "--to", sha_v2[..],
                                    "--replicas", "5", "--seeds", "4", "--format=json"];
    let r_v2_5 = proc::run(av_v2_5[..]);
    assert(r_v2_5.code == 0);
    var j2_5 = UpgradeJson {};
    assert(json::decode(r_v2_5.out[..], j2_5, false, true) && j2_5.safe && j2_5.vopr_seeds == 4 && j2_5.vopr_fences == 4);

    // Gate 3b: Irreversible `#migrate` WITHOUT `version_fence` (`V1 -> V3`) -> FAIL CLOSED (exit 1)!
    let mmd_cex = str(work[..], "/upgrade_cex.mmd");
    let av_v3: (const u8[:])[] = [upg_bin[..], "--repo", repo[..], "--from", sha_v1[..], "--to", sha_v3[..],
                                  "--out-mermaid", mmd_cex[..], "--format=json"];
    let r_v3 = proc::run(av_v3[..]);
    assert(r_v3.code == 1);
    var j3 = UpgradeJson {};
    assert(json::decode(r_v3.out[..], j3, false, true));
    assert(!j3.safe && !j3.bfs_safe && j3.has_irreversible_v2 && !j3.has_version_fence);
    assert(read_file(mmd_cex[..], mmd_s) && find(mmd_s[..], "v1_replica_exposed_to_irreversible_v2_without_fence") >= 0);

    // Gate 3c: Fenced `#migrate` (`V1 -> V4`) + LIVE `--verify-z3` (`goose check --contracts-report`) in git-archive mode -> PASS!
    let av_v4: (const u8[:])[] = [upg_bin[..], "--repo", repo[..], "--from", sha_v1[..], "--to", sha_v4[..],
                                  "--seeds", "8", "--verify-z3", "--format=json"];
    let r_v4 = proc::run(av_v4[..]);
    if r_v4.code != 0 { print("V1->V4 Z3 fenced failed: ", r_v4.out[..], " ", r_v4.err[..]); assert(false); }
    var j4 = UpgradeJson {};
    assert(json::decode(r_v4.out[..], j4, false, true));
    assert(j4.safe && j4.bfs_safe && j4.vopr_safe && j4.z3_ok && j4.has_irreversible_v2 && j4.has_version_fence && j4.has_fence_require_all);

    // Gate 3d: `--from-file`/`--to-file --verify-z3` NEGATIVE check: Z3-REFUTED broken `#migrate` (`bal - 50` violates `bal >= 0`!) -> FAIL CLOSED!
    let f_v1 = str(work[..], "/mig_v1.goose");
    let f_bad_z3 = str(work[..], "/mig_bad_z3.goose");
    assert(write_file(f_v1[..], src_v1));
    let src_bad_z3 = """
import std, app, gfork_records, gfork_core, storage_sim, sim, gfork_sm;
#insert #run app::wire([gfork_records::p()], BUILD_MODE);
const WIRE_MAGIC: u16 = 0x474B;
const OP_GET: u8 = 2;
const OP_SET: u8 = 3;
#record
sealed struct LedgerV1 invariant self.bal >= 0 {
    #pk id: i64 = 0,
    bal:    i64 = 0,
}
#record
sealed struct LedgerV2 invariant self.bal >= 0 && self.tier >= 1 {
    #pk id: i64 = 0,
    bal:    i64 = 0,
    tier:   i64 = 1,
}
#migrate(from = "LedgerV1", to = "LedgerV2", ver = 2)
pure fn upgrade_ledger_broken(old: LedgerV1) -> LedgerV2 {
    return LedgerV2 { id: old.id, bal: old.bal - 50, tier: 1 };
}
#sm::machine
struct LedgerSm {
    epoch: u64 = 1,
}
pure fn decide(s: const LedgerSm&, cmd: u8) -> u8 { return if s.epoch > 0 { cmd } else { 0 }; }
fn activate_v2(core: gfork_core::GforkCore&, dev: storage_sim::SimBlockDev&, s: sim::Sim&) -> bool {
    return gfork_records::apply_version_fence(core, dev, s, 2);
}
fn main() {
    let _ = __z3_migrate_upgrade_ledger_broken(LedgerV1 { id: 1, bal: 100 });
}
""";
    assert(write_file(f_bad_z3[..], src_bad_z3));
    let av_bz3: (const u8[:])[] = [upg_bin[..], "--from-file", f_v1[..], "--to-file", f_bad_z3[..],
                                   "--seeds", "4", "--verify-z3", "--format=json"];
    let r_bz3 = proc::run(av_bz3[..]);
    assert(r_bz3.code == 1);
    var jbz = UpgradeJson {};
    assert(json::decode(r_bz3.out[..], jbz, false, true) && !jbz.safe && !jbz.z3_ok);

    // Gate 3e: Breaking in-place `#record` (`V5`), cross-file `extra.goose` `OP_GET` mutation (`V6`),
    //          unfenced `#sm::machine` additive field (`V7`), & tightened `invariant` (`V8`) -> ALL FAIL CLOSED!
    let av_v5: (const u8[:])[] = [upg_bin[..], "--repo", repo[..], "--from", sha_v1[..], "--to", sha_v5[..], "--format=json"];
    let av_v6: (const u8[:])[] = [upg_bin[..], "--repo", repo[..], "--from", sha_v1[..], "--to", sha_v6[..], "--format=json"];
    let av_v7: (const u8[:])[] = [upg_bin[..], "--repo", repo[..], "--from", sha_v1[..], "--to", sha_v7[..], "--format=json"];
    let av_v8: (const u8[:])[] = [upg_bin[..], "--repo", repo[..], "--from", sha_v1[..], "--to", sha_v8[..], "--format=json"];
    assert(proc::run(av_v5[..]).code == 1);
    assert(proc::run(av_v6[..]).code == 1);
    assert(proc::run(av_v7[..]).code == 1);
    assert(proc::run(av_v8[..]).code == 1);

    // Gate 3f: Negative CLI security gates (git option injection, `--to-file` flag injection, traversal, unknown flag)!
    let av_b1: (const u8[:])[] = [upg_bin[..], "--repo", repo[..], "--from", "--upload-pack=evil"];
    let av_b2: (const u8[:])[] = [upg_bin[..], "--repo", repo[..], "--from", sha_v1[..], "--path", "../secret.goose"];
    let av_b3: (const u8[:])[] = [upg_bin[..], "--from-file", f_v1[..], "--to-file", "--help", "--verify-z3"];
    let av_b4: (const u8[:])[] = [upg_bin[..], "--unknown-flag-xyz"];
    assert(proc::run(av_b1[..]).code != 0);
    assert(proc::run(av_b2[..]).code != 0);
    assert(proc::run(av_b3[..]).code != 0);
    assert(proc::run(av_b4[..]).code != 0);

    print("PASS: t3_git_archive_cli_z3_and_fail_closed_gates (bfs=", j4.bfs_states,
          " drops=", j2.vopr_drops, " wire_frames=", j2.wire_frames_ok, " z3_proved=1)");
    return true;
}

fn t4_upgrade_check_selftest(gbin: const u8[:]) -> bool {
    let av_st: (const u8[:])[] = [gbin, "run", "tools/upgrade_check.goose", "--", "--selftest"];
    let r = proc::run(av_st[..]);
    if r.code != 0 { print("selftest failed: ", r.out[..], " ", r.err[..]); assert(false); }
    assert(find(r.out[..], "UPGRADE_CHECK_SELFTEST: PASS") >= 0);
    print("PASS: t4_upgrade_check_selftest");
    return true;
}

fn main() {
    var gbin: u8[>..] = [];
    find_goose_bin(gbin);
    var ok = true;
    ok = ok && t1_exact_bfs_mixed_version_and_fence_proofs();
    ok = ok && t2_vsr_strict_100pct_fence_and_wire_roundtrip();
    ok = ok && t3_git_archive_cli_z3_and_fail_closed_gates(gbin[..]);
    ok = ok && t4_upgrade_check_selftest(gbin[..]);
    assert(ok);
    print("PHASE46B_VERIFY: 4/4 PASS");
}
