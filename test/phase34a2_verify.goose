// Phase 34 (Stage 34A2) Verification Suite:
//   1. Mechanical Sympathy Tier A-Core: 3-way SSE4.2+PCLMULQDQ crc32c parity & speedup,
//      likely/unlikely, branchless select (cmov, incl. ref-returning calls & unsigned widening),
//      cpu_pause, prefetch locality 0..3, mem::copy_nt, #align(128) CachePadded<T> & lock-free
//      acquire/release AtomicSnap<T>, 128B-aligned soa struct columns, large stack-aligned locals.
//   2. Core Safety Bleed-Forwards: MonoNs vs WallSec + SimClock sub-second carry & ±60s skew,
//      transitive holds_note<T, "secret"/"pii"> + automatic config::format_summary redaction.
//   3. Opt-In packages/gfork_cluster/merkle_log.goose: RFC 6962 BLAKE3-256 MMR inclusion/consistency proofs,
//      checkpoint-bound Dual Proof, 64B Signer seam, anchored compaction epochs, covered_lsn=0
//      tail retention, and 10 adversarial tamper/fork/truncation/forged-empty-tail rejections.
//   4. Non-tautological native @spec models `gfork_merkle` and `gfork_vsr` (0 violations/deadlocks).
//   5. 3-Node Multi-VSR HA consensus: ±60s skew immunity, split-brain stale_op >= new_op rollback,
//      lagging new-primary DoViewChange sync, post-ViewChange uncommitted op commit (VSR §4.2 step 5),
//      and >64-op batch catchup without spurious halt.
//   6. Scrubbing + protocol-aware LSE / bit-flip online chunk repair (plus wrong-digest/wrong-size
//      rejection) + fail-closed safe halt on permanent quorum corruption.
//   7. Crash-safe deterministic bit-identical compaction (.Compactable vs .Forever, non-overlapping
//      write preserving old segments on SB rollback) + version_fence quorum safety (V1 backups refuse
//      V2 PrepareOk) + V2 upgrade + view-change survival + GforkCore recover() restoring schema_ver=2.
//   8. 5-Node Multi-VSR HA (2-node simultaneous isolation, lagging new primary DoViewChange sync,
//      quorum=3 failover, 5-node convergence) + stdlib/prof.goose A/B baseline gate.

import std, os, sim, time, crc32, blake3, config, checks, spec, prof, storage_sim, gfork_core, merkle_log, gfork_vsr, trace_ir, specs.merkle_log_spec, specs.gfork_vsr_spec;

#check #run checks::forbid_os_io_in_sim("", "sim");

// ============================================================================
// Compile-Time Layout & Transitive `holds_note` Assertions
// ============================================================================

struct TwoPadded {
    a: u8 = 1,
    b: CachePadded<u64> = CachePadded<u64> { val: 42 },
}

#assert sizeof<CachePadded<u64>> == 128;
#assert alignof<CachePadded<u64>> == 128;
#assert offsetof<TwoPadded, b> == 128;
#assert sizeof<TwoPadded> == 256;
#assert sizeof<AtomicSnap<u64>> == 512;

@secret
struct ApiToken {
    raw: u8[] = "tok_live_secret_999",
}

struct NestedCreds {
    tok: ApiToken = ApiToken {},
    @pii email: u8[] = "alice@example.com",
}

struct AppSecretCfg {
    host:  u8[]        = "127.0.0.1",
    port:  i64         = 8080,
    @secret master_key: u8[] = "mk_top_secret",
    creds: NestedCreds = NestedCreds {},
}

struct CleanCfg {
    host: u8[] = "127.0.0.1",
    port: i64  = 8080,
}

#assert holds_note<ApiToken, "secret">;
#assert holds_note<NestedCreds, "secret">;
#assert holds_note<NestedCreds, "pii">;
#assert holds_note<AppSecretCfg, "secret">;
#assert holds_note<AppSecretCfg, "pii">;
#assert !holds_note<CleanCfg, "secret">;
#assert !holds_note<CleanCfg, "pii">;

soa struct AlignedRow {
    tag: u8  = 0,
    val: u64 = 0,
    aux: u32 = 0,
}

pure fn crc32c_scalar_ref(data: const u8[:], init_crc: u32 = 0) -> u32 {
    var c: u32 = ~init_crc;
    for b in data {
        c ^= b;
        for _ in 0..8 {
            let mask: u32 = 0 - (c & 1);
            c = (c >> 1) ^ (0x82F63B78 & mask);
        }
    }
    return ~c;
}

fn ref_of_u64(s: const AtomicSnap<u64>&) -> const u64& {
    return atomic_snap_read(s);
}

// ============================================================================
// Test 1: Mechanical Sympathy Tier A-Core Parity & Alignment
// ============================================================================

@sim
fn test_tier_a_core() -> bool {
    let lens: i64[16] = [0, 1, 3, 7, 8, 15, 63, 255, 767, 768, 769, 1536, 3071, 3072, 3073, 16384];
    var buf: u8[>..] = [];
    buf.resize(16384, 0);
    for i in 0..16384 {
        buf[i] = ((i * 131 + 17) ^ (i >> 3)) as! u8;
    }
    let seeds: u32[3] = [0, 0x12345678, 0xDEADBEEF];
    for si in 0..3 {
        let seed = seeds[si];
        for li in 0..16 {
            let n = lens[li];
            let sl = buf[0..n];
            let got1 = crc32c(sl, seed);
            let got2 = crc32::crc32c_update(seed, sl);
            let got3 = storage_sim::crc32c_chain(sl, seed);
            let want = crc32c_scalar_ref(sl, seed);
            if got1 != want || got2 != want || got3 != want { return false; }
        }
    }
    if crc32::crc32c_checksum("123456789") != 0xE3069283 { return false; }

    // likely / unlikely / branchless select (including ref-returning call + unsigned widening)
    var acc: i64 = 0;
    for i in 0..64 {
        let cond = likely(i < 60) && !unlikely(i == 63);
        acc += select(cond, i * 3 + 1, i - 10);
    }
    var ref_acc: i64 = 0;
    for i in 0..64 {
        ref_acc += if i < 60 && !(i == 63) { i * 3 + 1 } else { i - 10 };
    }
    if acc != ref_acc { return false; }
    let uhi: u32 = 0xFFFFFFFF;
    let wide_sel: i64 = select(true, uhi, 0 as i64);
    if wide_sel != 4294967295 { return false; }
    if select(false, 1.5, 2.5) != 2.5 { return false; }
    cpu_pause();
    prefetch_read(buf[0], 0);
    prefetch_read(buf[64], 1);
    prefetch_read(buf[128], 2);
    prefetch_read(buf[192], 3);
    prefetch_read(buf[256]);
    prefetch_write(buf[320], 0);
    prefetch_write(buf[384]);

    // mem::copy_nt parity: small, large, unaligned, and overlapping slices
    var dst: u8[>..] = [];
    dst.resize(8192, 0);
    mem::copy_nt(dst[0..37], buf[0..37]);
    mem::copy_nt(dst[37..8192], buf[37..8192]);
    for i in 0..8192 { if dst[i] != buf[i] { return false; } }
    mem::copy_nt(dst[16..512], dst[0..496]);
    for i in 0..496 { if dst[16 + i] != buf[i] { return false; } }

    // Lock-free acquire/release AtomicSnap<T> + ref-returning call inside select()
    var snap = atomic_snap_init(100 as u64);
    if atomic_snap_read(snap) != 100 || atomic_snap_epoch(snap) != 1 { return false; }
    let e2 = atomic_snap_publish(snap, 200);
    if e2 != 2 || select(true, ref_of_u64(snap), 999 as u64) != 200 { return false; }
    let e3 = atomic_snap_publish(snap, 300);
    if e3 != 3 || atomic_snap_read(snap) != 300 { return false; }

    // Large stack-allocated aligned array (FixedLocal > 4 KiB) + growable CachePadded array
    var big_pad: CachePadded<u64>[40] = [CachePadded<u64> { val: 7 }; 40];
    big_pad[39].val = 99;
    if big_pad[0].val != 7 || big_pad[39].val != 99 { return false; }
    var grow_pad: CachePadded<i64>[>..] = [];
    for i in 0..8 { grow_pad.push(CachePadded<i64> { val: i * 11 }); }
    if grow_pad[7].val != 77 { return false; }

    // 128-byte aligned soa struct column scatter/gather
    var rows: AlignedRow[>..] = [];
    for i in 0..512 {
        rows.push(AlignedRow { tag: (i & 255) as! u8, val: (i as u64) * 17, aux: (i as! u32) ^ 0xA5A5 });
    }
    var sum_v: u64 = 0;
    for i in 0..rows.len {
        if rows[i].tag != ((i & 255) as! u8) { return false; }
        sum_v += rows[i].val;
    }
    return sum_v == (511 * 512 / 2) * 17;
}

// ============================================================================
// Test 2: MonoNs vs WallSec (Sub-Second Carry) + Transitive `holds_note`
// ============================================================================

@sim
fn test_time_and_holds_note() -> bool {
    var clk = time::sim_clock_init(1000000000, 1700000000);
    let m0 = time::clock_mono(clk);
    let w0 = time::clock_wall(clk);
    // 5 x 250ms = 1250ms MUST advance wall_sec by +1s (sub-second carry fix!)
    for _ in 0..5 { time::sim_clock_advance_ms(clk, 250); }
    if time::mono_elapsed_ms(time::clock_mono(clk), m0) != 1250 { return false; }
    if time::clock_wall(clk).sec != w0.sec + 1 { return false; }

    time::sim_clock_skew_wall(clk, 60);
    let w1 = time::clock_wall(clk);
    if w1.sec != w0.sec + 61 { return false; }
    time::sim_clock_skew_wall(clk, -120);
    time::sim_clock_advance_ms(clk, 100);
    let m2 = time::clock_mono(clk);
    let w2 = time::clock_wall(clk);
    if time::mono_elapsed_ms(m2, m0) != 1350 { return false; }
    let exp = time::wall_add_sec(w0, 10);
    if !time::wall_expired(exp, w1) || time::wall_expired(exp, w2) { return false; }

    let cfg = AppSecretCfg {};
    var summary: u8[>..] = [];
    config::format_summary(cfg, summary);
    let s = summary[..];
    if find_bytes(s, "host=127.0.0.1\n") < 0 || find_bytes(s, "port=8080\n") < 0 { return false; }
    if find_bytes(s, "master_key=[REDACTED]\n") < 0 || find_bytes(s, "creds=[REDACTED]\n") < 0 { return false; }
    if find_bytes(s, "mk_top_secret") >= 0 || find_bytes(s, "tok_live_secret_999") >= 0 || find_bytes(s, "alice@example.com") >= 0 {
        return false;
    }
    return true;
}

// ============================================================================
// Test 3: packages/gfork_cluster/merkle_log.goose — MMR, Dual Proof, Signer Seam & 10 Attacks
// ============================================================================

@sim
fn test_merkle_log_and_adversarial() -> bool {
    var mlog: merkle_log::MerkleLog = merkle_log::MerkleLog { .. };
    merkle_log::init_log(mlog);
    let signer = merkle_log::witness_signer_init(7, "cluster-prod-witness");
    let wrong_signer = merkle_log::witness_signer_init(7, "attacker-key");

    var leaves: u8[32][>..] = [];
    var roots: u8[32][>..] = [];
    for i in 0..16 {
        let d = blake3::hash(str("seg-", i));
        leaves.push(d);
        let idx = merkle_log::append_leaf_digest(mlog, d, ((i + 1) * 10) as u64);
        if idx != i { return false; }
        roots.push(merkle_log::root(mlog));
    }

    // Exhaustive inclusion & consistency proofs across sizes 1..16
    var iproof: u8[32][>..] = [];
    for sz in 1..17 {
        for li in 0..sz {
            if !merkle_log::prove_inclusion(mlog, li, sz, iproof) { return false; }
            if !merkle_log::verify_inclusion(li, sz, leaves[li], iproof[..], roots[sz - 1]) { return false; }
        }
    }
    var cproof: u8[32][>..] = [];
    for old_sz in 1..17 {
        for new_sz in old_sz..17 {
            if !merkle_log::prove_consistency(mlog, old_sz, new_sz, cproof) { return false; }
            if !merkle_log::verify_consistency(old_sz, new_sz, roots[old_sz - 1], roots[new_sz - 1], cproof[..]) {
                return false;
            }
        }
    }

    // Boundary negatives: size=0, old=0, truncated proof, extra trailing proof hash
    if merkle_log::verify_inclusion(0, 0, leaves[0], iproof[..], roots[0]) { return false; }
    if merkle_log::verify_consistency(0, 4, roots[0], roots[3], cproof[..]) { return false; }
    let _ = merkle_log::prove_inclusion(mlog, 3, 16, iproof);
    iproof.push(leaves[0]);
    if merkle_log::verify_inclusion(3, 16, leaves[3], iproof[..], roots[15]) { return false; }

    // Dual Proof over active linear batch tail + signed checkpoint (64B sig slot)
    let cp_empty = merkle_log::make_checkpoint(mlog, signer, 7);
    if !merkle_log::verify_checkpoint(signer, cp_empty) { return false; }
    if merkle_log::verify_checkpoint(wrong_signer, cp_empty) { return false; }
    var dp_empty: merkle_log::DualProof = merkle_log::DualProof { .. };
    if !merkle_log::build_dual_proof(mlog, 10, dp_empty) { return false; }
    if !merkle_log::verify_dual_proof(signer, dp_empty, 10, roots[9], cp_empty, 160) { return false; }

    let b1 = blake3::hash("batch-161");
    let b2 = blake3::hash("batch-162");
    if !merkle_log::append_batch(mlog, 161, b1) { return false; }
    if !merkle_log::append_batch(mlog, 162, b2) { return false; }
    if merkle_log::append_batch(mlog, 162, b2) { return false; }

    // `covered_lsn == 0` retains & re-anchors active unsealed tail cleanly!
    let meta_h = blake3::hash("meta-leaf");
    let _ = merkle_log::append_leaf_digest(mlog, meta_h, 0);
    if mlog.tail.len != 2 || mlog.last_lsn != 162 { return false; }

    let cp_new = merkle_log::make_checkpoint(mlog, signer, 7);
    var dp: merkle_log::DualProof = merkle_log::DualProof { .. };
    if !merkle_log::build_dual_proof(mlog, 10, dp) { return false; }
    if !merkle_log::verify_dual_proof(signer, dp, 10, roots[9], cp_new, 162) { return false; }

    // Compaction-safe anchored epoch preserves unbroken consistency from old_sz=10!
    let comp_state = blake3::hash("compacted-epoch-1");
    let anchor_idx = merkle_log::anchor_compaction_epoch(mlog, comp_state, 162);
    if anchor_idx != 17 { return false; }
    let root_post = merkle_log::root(mlog);
    if !merkle_log::prove_consistency(mlog, 10, 18, cproof) { return false; }
    if !merkle_log::verify_consistency(10, 18, roots[9], root_post, cproof[..]) { return false; }

    // 10 Adversarial attacks MUST ALL FAIL CLOSED:
    // 1. Forged inclusion sibling bit-flip
    let _ = merkle_log::prove_inclusion(mlog, 5, 16, iproof);
    iproof[0][0] ^= 1;
    if merkle_log::verify_inclusion(5, 16, leaves[5], iproof[..], roots[15]) { return false; }
    // 2. Forked root (diverged leaf 3)
    var forked: merkle_log::MerkleLog = merkle_log::MerkleLog { .. };
    merkle_log::init_log(forked);
    for i in 0..16 {
        let d = if i == 3 { blake3::hash("evil-seg-3") } else { leaves[i] };
        let _ = merkle_log::append_leaf_digest(forked, d, ((i + 1) * 10) as u64);
    }
    let forked_root = merkle_log::root(forked);
    let _ = merkle_log::prove_consistency(forked, 10, 16, cproof);
    if merkle_log::verify_consistency(10, 16, roots[9], forked_root, cproof[..]) { return false; }
    // 3. Forged consistency sibling bit-flip
    let _ = merkle_log::prove_consistency(mlog, 5, 16, cproof);
    cproof[0][7] ^= 0x80;
    if merkle_log::verify_consistency(5, 16, roots[4], roots[15], cproof[..]) { return false; }
    // 4. Actual DualProof tail truncation (pop batch 162!)
    let popped = dp.tail_links.pop();
    if merkle_log::verify_dual_proof(signer, dp, 10, roots[9], cp_new, 162) { return false; }
    dp.tail_links.push(popped);
    // 5. Forged empty-tail `sealed_lsn`/`target_lsn` escalation (P0-5: `dp_empty` matches `cp_empty.tree_size == 16`!)
    dp_empty.sealed_lsn = 9999;
    dp_empty.target_lsn = 9999;
    if merkle_log::verify_dual_proof(signer, dp_empty, 10, roots[9], cp_empty, 9999) { return false; }
    // 6. Reordered batch LSN in DualProof tail
    let saved_lsn = dp.tail_links[1].batch_lsn;
    dp.tail_links[1].batch_lsn = 160;
    if merkle_log::verify_dual_proof(signer, dp, 10, roots[9], cp_new, 162) { return false; }
    dp.tail_links[1].batch_lsn = saved_lsn;
    // 7. Tampered prev_blake3 link
    dp.tail_links[0].prev_blake3[0] ^= 1;
    if merkle_log::verify_dual_proof(signer, dp, 10, roots[9], cp_new, 162) { return false; }
    dp.tail_links[0].prev_blake3[0] ^= 1;
    // 8. Tampered signed checkpoint (LSN altered)
    var bad_cp = cp_new;
    bad_cp.lsn += 1;
    if merkle_log::verify_dual_proof(signer, dp, 10, roots[9], bad_cp, 163) { return false; }
    // 9. Wrong witness key on DualProof
    if merkle_log::verify_dual_proof(wrong_signer, dp, 10, roots[9], cp_new, 162) { return false; }
    // 10. Non-exact expected_target_lsn mismatch
    if merkle_log::verify_dual_proof(signer, dp, 10, roots[9], cp_new, 161) { return false; }

    return true;
}

// ============================================================================
// Test 4: Non-Tautological Native `@spec` Models `gfork_merkle` & `gfork_vsr`
// ============================================================================

fn test_native_specs() -> bool {
    var rm: spec::VerifyReport = spec::VerifyReport { .. };
    merkle_log_spec::verify_merkle_spec(rm);
    if !rm.ok {
        print("FAIL gfork_merkle @spec: ", rm.failed_kind, " ", rm.failed_name, " ", rm.detail);
        return false;
    }
    var rv: spec::VerifyReport = spec::VerifyReport { .. };
    gfork_vsr_spec::verify_vsr_spec(rv);
    if !rv.ok {
        print("FAIL gfork_vsr @spec: ", rv.failed_kind, " ", rv.failed_name, " ", rv.detail);
        return false;
    }
    print("  @spec gfork_merkle: ", rm.states, " states / ", rm.transitions, " trans (0 violations, 0 deadlocks)");
    print("  @spec gfork_vsr:    ", rv.states, " states / ", rv.transitions, " trans (0 violations, 0 deadlocks)");
    return true;
}

// ============================================================================
// Shared Compact Cluster Delivery Helpers (Uses `finish_sync_from_peer`)
// ============================================================================

fn pump_net_3(net: gfork_vsr::VsrNet&, s: sim::Sim&, clk: const time::SimClock&, tr: trace_ir::TraceLog&,
              r0: gfork_vsr::VsrReplica&, c0: gfork_core::GforkCore&, d0: storage_sim::SimBlockDev&, m0: merkle_log::MerkleLog&,
              r1: gfork_vsr::VsrReplica&, c1: gfork_core::GforkCore&, d1: storage_sim::SimBlockDev&, m1: merkle_log::MerkleLog&,
              r2: gfork_vsr::VsrReplica&, c2: gfork_core::GforkCore&, d2: storage_sim::SimBlockDev&, m2: merkle_log::MerkleLog&) {
    let mono = time::clock_mono(clk);
    var head: i64 = 0;
    while head < net.queue.len && head < 1024 {
        let msg = net.queue[head];
        let k = net.arena[msg.k_off..msg.k_off + msg.k_len];
        let v = net.arena[msg.v_off..msg.v_off + msg.v_len];
        head += 1;
        if msg.to_id == 0 {
            let src = gfork_vsr::handle_msg(r0, c0, d0, m0, net, s, msg, k, v, tr, mono);
            if src == 1 { gfork_vsr::finish_sync_from_peer(r0, r1, c0, d0, m0, net, s, tr, mono); }
            else if src == 2 { gfork_vsr::finish_sync_from_peer(r0, r2, c0, d0, m0, net, s, tr, mono); }
        } else if msg.to_id == 1 {
            let src = gfork_vsr::handle_msg(r1, c1, d1, m1, net, s, msg, k, v, tr, mono);
            if src == 0 { gfork_vsr::finish_sync_from_peer(r1, r0, c1, d1, m1, net, s, tr, mono); }
            else if src == 2 { gfork_vsr::finish_sync_from_peer(r1, r2, c1, d1, m1, net, s, tr, mono); }
        } else if msg.to_id == 2 {
            let src = gfork_vsr::handle_msg(r2, c2, d2, m2, net, s, msg, k, v, tr, mono);
            if src == 0 { gfork_vsr::finish_sync_from_peer(r2, r0, c2, d2, m2, net, s, tr, mono); }
            else if src == 1 { gfork_vsr::finish_sync_from_peer(r2, r1, c2, d2, m2, net, s, tr, mono); }
        }
    }
    net.queue.clear();
    net.arena.clear();
}

// ============================================================================
// Test 5: 3-Node VSR Consensus, Split-Brain Stale-Op >= New-Op, Uncommitted VC & >64-Op Catchup
// ============================================================================

@sim
fn test_vsr_3node_partition_and_view_change() -> bool {
    var s = sim::Sim { .. };
    sim::init_seed(s, 340205, 10000);
    var clk = time::sim_clock_init(1000000, 1700000000);
    var tr: trace_ir::TraceLog = trace_ir::TraceLog { .. };
    var net: gfork_vsr::VsrNet = gfork_vsr::VsrNet { .. };
    gfork_vsr::net_init(net, 3);

    var r0: gfork_vsr::VsrReplica = gfork_vsr::VsrReplica { .. };
    var r1: gfork_vsr::VsrReplica = gfork_vsr::VsrReplica { .. };
    var r2: gfork_vsr::VsrReplica = gfork_vsr::VsrReplica { .. };
    var c0: gfork_core::GforkCore = gfork_core::GforkCore { .. };
    var c1: gfork_core::GforkCore = gfork_core::GforkCore { .. };
    var c2: gfork_core::GforkCore = gfork_core::GforkCore { .. };
    var d0: storage_sim::SimBlockDev = storage_sim::SimBlockDev { .. };
    var d1: storage_sim::SimBlockDev = storage_sim::SimBlockDev { .. };
    var d2: storage_sim::SimBlockDev = storage_sim::SimBlockDev { .. };
    var m0: merkle_log::MerkleLog = merkle_log::MerkleLog { .. };
    var m1: merkle_log::MerkleLog = merkle_log::MerkleLog { .. };
    var m2: merkle_log::MerkleLog = merkle_log::MerkleLog { .. };

    let cfg = gfork_core::CoreConfig { n_workers: 1, wal_zone_bytes: 524288, disk_cap_bytes: 1048576, .. };
    let init_m = time::clock_mono(clk);
    gfork_vsr::replica_init(r0, 0, 3, 2, true, init_m);
    gfork_vsr::replica_init(r1, 1, 3, 2, true, init_m);
    gfork_vsr::replica_init(r2, 2, 3, 2, true, init_m);
    merkle_log::init_log(m0);
    merkle_log::init_log(m1);
    merkle_log::init_log(m2);
    if !gfork_core::open_sim(c0, d0, s, cfg) { return false; }
    if !gfork_core::open_sim(c1, d1, s, cfg) { return false; }
    if !gfork_core::open_sim(c2, d2, s, cfg) { return false; }

    // View 0: primary n0 commits 2 puts.
    if gfork_vsr::propose_put(r0, net, s, 0, "acct:1", "100", tr, time::clock_mono(clk)) != 1 { return false; }
    if gfork_vsr::propose_put(r0, net, s, 0, "acct:2", "250", tr, time::clock_mono(clk)) != 2 { return false; }
    pump_net_3(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2);
    if r0.state.commit_no != 2 || r1.state.commit_no != 2 || r2.state.commit_no != 2 { return false; }

    // Inject ±60s WallSec skew -> zero spurious view changes!
    time::sim_clock_skew_wall(clk, 60);
    gfork_vsr::tick_monotonic(r1, clk, net, s, tr);
    time::sim_clock_skew_wall(clk, -120);
    gfork_vsr::tick_monotonic(r2, clk, net, s, tr);
    if r1.state.view != 0 || r2.state.view != 0 { return false; }

    // P0-3 test: prepare uncommitted op 3 on r0 & r2 only (block r0->r1 and r2->r0 so op 3 stays uncommitted!),
    // then isolate r0 so lagging r1 wins View 1 by syncing op 3 from r2 (P0-2!), and r2 acks op 3 via PrepareOk!
    gfork_vsr::net_set_link(net, 0, 1, true);
    gfork_vsr::net_set_link(net, 2, 0, true);
    if gfork_vsr::propose_put(r0, net, s, 0, "uncomm_vc", "survived", tr, time::clock_mono(clk)) != 3 { return false; }
    pump_net_3(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2);
    if r0.state.commit_no != 2 || r2.state.op_no != 3 || r1.state.op_no != 2 { return false; }

    // Partition r0 completely; r1 (lagging at op_no=2) & r2 (at op_no=3) run ViewChange to View 1!
    gfork_vsr::net_heal_all(net);
    gfork_vsr::net_isolate(net, 0, true);
    time::sim_clock_advance_ms(clk, 600);
    gfork_vsr::tick_monotonic(r1, clk, net, s, tr);
    gfork_vsr::tick_monotonic(r2, clk, net, s, tr);
    pump_net_3(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2);
    // r1 MUST have synced op 3 from r2 (P0-2!), broadcast StartView(op_no=3), received PrepareOk from r2 (P0-3!), and committed op 3!
    if r1.state.view != 1 || !gfork_vsr::is_primary(r1) || r1.state.commit_no != 3 || r2.state.commit_no != 3 {
        print("FAIL P0-2/P0-3 view change: r1.c=", r1.state.commit_no, " r2.c=", r2.state.commit_no);
        return false;
    }

    // P0-1 test: isolated stale primary r0 proposes 3 stale ops (r0.op_no = 6 > r1.op_no = 4)!
    let _ = gfork_vsr::propose_put(r0, net, s, 0, "acct:1", "EVIL_STALE", tr, time::clock_mono(clk));
    let _ = gfork_vsr::propose_put(r0, net, s, 0, "stale2", "bad2", tr, time::clock_mono(clk));
    let _ = gfork_vsr::propose_put(r0, net, s, 0, "stale3", "bad3", tr, time::clock_mono(clk));
    pump_net_3(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2);
    if r0.state.commit_no != 2 || r0.state.op_no != 6 { return false; }

    // New primary r1 commits op 4 (`acct:1 = 175`) -> r0 has HIGHER op_no (6 > 4)!
    if gfork_vsr::propose_put(r1, net, s, 0, "acct:1", "175", tr, time::clock_mono(clk)) != 4 { return false; }
    pump_net_3(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2);
    if r1.state.commit_no != 4 || r2.state.commit_no != 4 { return false; }

    // Heal partition & deliver StartView to r0 -> r0 MUST roll back all 4 stale uncommitted ops (NOT commit EVIL_STALE!)
    gfork_vsr::net_heal_all(net);
    gfork_vsr::net_send(net, s, gfork_vsr::VsrMsg {
        kind: gfork_vsr::VsrMsgKind.StartView,
        from_id: 1,
        to_id: 0,
        view: r1.state.view,
        op_no: r1.state.op_no,
        commit_no: r1.state.commit_no,
        ..
    }, "", "");
    pump_net_3(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2);
    if r0.state.view != 1 || r0.state.op_no != 4 || r0.state.commit_no != 4 { return false; }

    var val0: u8[>..] = [];
    if !gfork_core::get(c0, d0, s, 0, "acct:1", val0) || val0[..] != "175" { return false; }
    if !gfork_core::get(c0, d0, s, 0, "uncomm_vc", val0) || val0[..] != "survived" { return false; }
    if gfork_core::get(c0, d0, s, 0, "stale2", val0) { return false; }

    // P1-4 test: isolate r2, commit 70 ops (> WORKER_RING_CAP=64) on r1+r0, heal r2 -> catchup MUST NOT halt!
    gfork_vsr::net_isolate(net, 2, true);
    for i in 0..70 {
        let _ = gfork_vsr::propose_put(r1, net, s, 0, str("bulk_", i)[..], "ok", tr, time::clock_mono(clk));
        pump_net_3(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2);
    }
    if r1.state.commit_no != 74 { return false; }
    gfork_vsr::net_heal_all(net);
    gfork_vsr::net_send(net, s, gfork_vsr::VsrMsg {
        kind: gfork_vsr::VsrMsgKind.Commit,
        from_id: 1,
        to_id: 2,
        view: r1.state.view,
        commit_no: r1.state.commit_no,
        ..
    }, "", "");
    pump_net_3(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2);
    if r2.state.halted || r2.state.commit_no != 74 { return false; }
    if !gfork_core::get(c2, d2, s, 0, "bulk_69", val0) || val0[..] != "ok" { return false; }

    var mmd: u8[>..] = [];
    trace_ir::emit_mermaid_seq(tr, mmd);
    return find_bytes(mmd[..], "sequenceDiagram") >= 0 && find_bytes(mmd[..], "start_view") >= 0;
}

// ============================================================================
// Test 6: Scrubbing + Protocol-Aware LSE & Bit-Flip Online Repair + Safe Halt
// ============================================================================

@sim
fn test_scrub_lse_repair_and_safe_halt() -> bool {
    var s = sim::Sim { .. };
    sim::init_seed(s, 340206, 10000);
    var clk = time::sim_clock_init(1000000, 1700000000);
    var tr: trace_ir::TraceLog = trace_ir::TraceLog { .. };
    var net: gfork_vsr::VsrNet = gfork_vsr::VsrNet { .. };
    gfork_vsr::net_init(net, 3);

    var r0: gfork_vsr::VsrReplica = gfork_vsr::VsrReplica { .. };
    var r1: gfork_vsr::VsrReplica = gfork_vsr::VsrReplica { .. };
    var r2: gfork_vsr::VsrReplica = gfork_vsr::VsrReplica { .. };
    var c0: gfork_core::GforkCore = gfork_core::GforkCore { .. };
    var c1: gfork_core::GforkCore = gfork_core::GforkCore { .. };
    var c2: gfork_core::GforkCore = gfork_core::GforkCore { .. };
    var d0: storage_sim::SimBlockDev = storage_sim::SimBlockDev { .. };
    var d1: storage_sim::SimBlockDev = storage_sim::SimBlockDev { .. };
    var d2: storage_sim::SimBlockDev = storage_sim::SimBlockDev { .. };
    var m0: merkle_log::MerkleLog = merkle_log::MerkleLog { .. };
    var m1: merkle_log::MerkleLog = merkle_log::MerkleLog { .. };
    var m2: merkle_log::MerkleLog = merkle_log::MerkleLog { .. };

    let cfg = gfork_core::CoreConfig { n_workers: 1, wal_zone_bytes: 32768, disk_cap_bytes: 131072, .. };
    let init_m = time::clock_mono(clk);
    gfork_vsr::replica_init(r0, 0, 3, 2, false, init_m);
    gfork_vsr::replica_init(r1, 1, 3, 2, false, init_m);
    gfork_vsr::replica_init(r2, 2, 3, 2, false, init_m);
    if !gfork_core::open_sim(c0, d0, s, cfg) { return false; }
    if !gfork_core::open_sim(c1, d1, s, cfg) { return false; }
    if !gfork_core::open_sim(c2, d2, s, cfg) { return false; }

    let _ = gfork_vsr::propose_put(r0, net, s, 0, "cold_k1", "precious_data_alpha", tr, init_m);
    let _ = gfork_vsr::propose_put(r0, net, s, 0, "cold_k2", "precious_data_beta", tr, init_m);
    pump_net_3(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2);

    gfork_core::freeze_warm(c0);
    gfork_core::freeze_warm(c1);
    gfork_core::freeze_warm(c2);
    if !gfork_core::flush_cold(c0, d0, s) || !gfork_core::flush_cold(c1, d1, s) || !gfork_core::flush_cold(c2, d2, s) {
        return false;
    }

    let seg1 = c1.cold_segs[0];
    let seg2 = c2.cold_segs[0];
    storage_sim::sim_dev_inject_bitflip(d1, (seg1.disk_off as i64) / storage_sim::SECTOR_SIZE, 64, 3);
    storage_sim::sim_dev_inject_lse(d2, (seg2.disk_off as i64) / storage_sim::SECTOR_SIZE);

    let sc0 = gfork_vsr::scrub_step(r0, c0, d0, s);
    let sc1 = gfork_vsr::scrub_step(r1, c1, d1, s);
    let sc2 = gfork_vsr::scrub_step(r2, c2, d2, s);
    if !sc0.healthy || sc1.healthy || sc2.healthy { return false; }

    var chunk: u8[>..] = [];
    if !gfork_vsr::serve_repair_chunk(c0, d0, s, seg1.seg_id, seg1.digest, chunk) { return false; }
    // Negative checks: reject wrong digest AND wrong chunk size!
    chunk[0] ^= 0xFF;
    if gfork_vsr::apply_repair_chunk(r1, c1, d1, s, sc1.checked_idx, chunk[..]) { return false; }
    chunk[0] ^= 0xFF;
    if gfork_vsr::apply_repair_chunk(r1, c1, d1, s, sc1.checked_idx, chunk[0..64]) { return false; }

    if !gfork_vsr::apply_repair_chunk(r1, c1, d1, s, sc1.checked_idx, chunk[..]) { return false; }
    if !gfork_vsr::serve_repair_chunk(c0, d0, s, seg2.seg_id, seg2.digest, chunk) { return false; }
    if !gfork_vsr::apply_repair_chunk(r2, c2, d2, s, sc2.checked_idx, chunk[..]) { return false; }

    if !gfork_vsr::scrub_step(r1, c1, d1, s).healthy || !gfork_vsr::scrub_step(r2, c2, d2, s).healthy { return false; }
    var out1: u8[>..] = [];
    var out2: u8[>..] = [];
    if !gfork_core::get(c1, d1, s, 0, "cold_k1", out1) || out1[..] != "precious_data_alpha" { return false; }
    if !gfork_core::get(c2, d2, s, 0, "cold_k2", out2) || out2[..] != "precious_data_beta" { return false; }

    // Permanent quorum corruption -> fail-closed safe halt!
    storage_sim::sim_dev_inject_bitflip(d0, (c0.cold_segs[0].disk_off as i64) / storage_sim::SECTOR_SIZE, 12, 1);
    storage_sim::sim_dev_inject_bitflip(d1, (c1.cold_segs[0].disk_off as i64) / storage_sim::SECTOR_SIZE, 12, 1);
    storage_sim::sim_dev_inject_bitflip(d2, (c2.cold_segs[0].disk_off as i64) / storage_sim::SECTOR_SIZE, 12, 1);
    if gfork_vsr::scrub_step(r2, c2, d2, s).healthy { return false; }
    if gfork_vsr::serve_repair_chunk(c0, d0, s, seg2.seg_id, seg2.digest, chunk) { return false; }
    if gfork_vsr::serve_repair_chunk(c1, d1, s, seg2.seg_id, seg2.digest, chunk) { return false; }
    gfork_vsr::safe_halt(r2);
    return r2.state.halted;
}

// ============================================================================
// Test 7: Crash-Safe Deterministic Compaction & `version_fence` Quorum Safety
// ============================================================================

@sim
fn test_compaction_and_version_fence() -> bool {
    var s = sim::Sim { .. };
    sim::init_seed(s, 340207, 10000);
    var clk = time::sim_clock_init(1000000, 1700000000);
    var tr: trace_ir::TraceLog = trace_ir::TraceLog { .. };
    var net: gfork_vsr::VsrNet = gfork_vsr::VsrNet { .. };
    gfork_vsr::net_init(net, 3);

    var r0: gfork_vsr::VsrReplica = gfork_vsr::VsrReplica { .. };
    var r1: gfork_vsr::VsrReplica = gfork_vsr::VsrReplica { .. };
    var r2: gfork_vsr::VsrReplica = gfork_vsr::VsrReplica { .. };
    var c0: gfork_core::GforkCore = gfork_core::GforkCore { .. };
    var c1: gfork_core::GforkCore = gfork_core::GforkCore { .. };
    var c2: gfork_core::GforkCore = gfork_core::GforkCore { .. };
    var d0: storage_sim::SimBlockDev = storage_sim::SimBlockDev { .. };
    var d1: storage_sim::SimBlockDev = storage_sim::SimBlockDev { .. };
    var d2: storage_sim::SimBlockDev = storage_sim::SimBlockDev { .. };
    var m0: merkle_log::MerkleLog = merkle_log::MerkleLog { .. };
    var m1: merkle_log::MerkleLog = merkle_log::MerkleLog { .. };
    var m2: merkle_log::MerkleLog = merkle_log::MerkleLog { .. };

    let cfg = gfork_core::CoreConfig { n_workers: 1, wal_zone_bytes: 32768, disk_cap_bytes: 131072, .. };
    let init_m = time::clock_mono(clk);
    // Start with ONLY r0 on V2 and r1,r2 on V1 -> version_fence(2) MUST NOT commit (preserves V1 quorum!).
    gfork_vsr::replica_init(r0, 0, 3, 2, true, init_m);
    gfork_vsr::replica_init(r1, 1, 3, 1, true, init_m);
    gfork_vsr::replica_init(r2, 2, 3, 1, true, init_m);
    merkle_log::init_log(m0);
    merkle_log::init_log(m1);
    merkle_log::init_log(m2);
    merkle_log::set_bucket_retention(m0, 1, merkle_log::RetentionPolicy.Forever);
    merkle_log::set_bucket_retention(m1, 1, merkle_log::RetentionPolicy.Forever);
    merkle_log::set_bucket_retention(m2, 1, merkle_log::RetentionPolicy.Forever);

    if !gfork_core::open_sim(c0, d0, s, cfg) { return false; }
    if !gfork_core::open_sim(c1, d1, s, cfg) { return false; }
    if !gfork_core::open_sim(c2, d2, s, cfg) { return false; }

    // Reject downgrade / same-version fence:
    if gfork_vsr::propose_version_fence(r0, net, s, 1, tr, init_m) != 0 { return false; }
    // Propose V2 fence when 2/3 nodes are still V1 -> V1 backups refuse PrepareOk so fence does NOT commit!
    let _ = gfork_vsr::propose_version_fence(r0, net, s, 2, tr, init_m);
    pump_net_3(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2);
    if r0.state.commit_no != 0 || r1.state.halted || r2.state.halted { return false; }

    // Reset cluster with V2 quorum (r0 & r1 upgraded to V2; r2 still V1) for compaction & rolling upgrade!
    gfork_vsr::replica_init(r0, 0, 3, 2, true, init_m);
    gfork_vsr::replica_init(r1, 1, 3, 2, true, init_m);
    gfork_vsr::replica_init(r2, 2, 3, 1, true, init_m);

    let _ = gfork_vsr::propose_put(r0, net, s, 0, "k_over", "v1", tr, init_m);
    let _ = gfork_vsr::propose_put(r0, net, s, 0, "k_del", "gone", tr, init_m);
    let _ = gfork_vsr::propose_put(r0, net, s, 1, "audit", "entry1", tr, init_m);
    pump_net_3(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2);
    gfork_core::freeze_warm(c0);
    gfork_core::freeze_warm(c1);
    if !gfork_core::flush_cold(c0, d0, s) || !gfork_core::flush_cold(c1, d1, s) { return false; }
    let _ = merkle_log::append_leaf_digest(m0, c0.cold_segs[0].digest, c0.bounds.flushed);
    let _ = merkle_log::append_leaf_digest(m1, c1.cold_segs[0].digest, c1.bounds.flushed);

    let _ = gfork_vsr::propose_put(r0, net, s, 0, "k_over", "v2", tr, init_m);
    let _ = gfork_vsr::propose_del(r0, net, s, 0, "k_del", tr, init_m);
    let _ = gfork_vsr::propose_put(r0, net, s, 1, "audit", "entry2", tr, init_m);
    pump_net_3(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2);
    gfork_core::freeze_warm(c0);
    gfork_core::freeze_warm(c1);
    if !gfork_core::flush_cold(c0, d0, s) || !gfork_core::flush_cold(c1, d1, s) { return false; }
    let _ = merkle_log::append_leaf_digest(m0, c0.cold_segs[1].digest, c0.bounds.flushed);
    let _ = merkle_log::append_leaf_digest(m1, c1.cold_segs[1].digest, c1.bounds.flushed);

    let old_off0 = c0.cold_segs[0].disk_off;
    let pre_root0 = merkle_log::root(m0);
    let pre_sz0 = m0.leaf_count;

    // Crash-safe deterministic compaction writes to NON-OVERLAPPING offset (never clobbers old_off0 before SB flip)!
    let ok0, dig0 = gfork_vsr::compact_cold_deterministic(c0, d0, m0, true, 100, s);
    let ok1, dig1 = gfork_vsr::compact_cold_deterministic(c1, d1, m1, true, 100, s);
    if !ok0 || !ok1 || !blake3::digest_eq(dig0, dig1) { return false; }
    if c0.cold_segs[0].disk_off == old_off0 { return false; }
    if c0.cold_segs.len != 1 || c0.cold_segs[0].rec_count != 3 { return false; }

    var outv: u8[>..] = [];
    if !gfork_core::get(c0, d0, s, 0, "k_over", outv) || outv[..] != "v2" { return false; }
    if gfork_core::get(c0, d0, s, 0, "k_del", outv) { return false; }
    var cproof: u8[32][>..] = [];
    let post_root0 = merkle_log::root(m0);
    if !merkle_log::prove_consistency(m0, pre_sz0, m0.leaf_count, cproof) { return false; }
    if !merkle_log::verify_consistency(pre_sz0, m0.leaf_count, pre_root0, post_root0, cproof[..]) { return false; }

    // V2 quorum commits `version_fence(2)` -> r0 & r1 flip schema_ver=2; when r2 syncs Commit/StartView it safely halts!
    let fop = gfork_vsr::propose_version_fence(r0, net, s, 2, tr, time::clock_mono(clk));
    if fop == 0 { return false; }
    pump_net_3(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2);
    if r0.state.schema_ver != 2 || r1.state.schema_ver != 2 { return false; }
    if !r2.state.halted || r2.state.schema_ver != 1 { return false; }

    // Verify `schema_ver == 2` survives crash + `gfork_core::recover()` from A/B superblock!
    var c0_rec: gfork_core::GforkCore = gfork_core::GforkCore { .. };
    gfork_core::reset_core_state(c0_rec, cfg);
    if !gfork_core::recover(c0_rec, d0, s) || c0_rec.cfg.schema_ver != 2 { return false; }

    return true;
}

// ============================================================================
// Test 8: 5-Node Multi-VSR HA (2-Node Isolation + Lagging Primary Sync + Quorum=3 Failover)
// ============================================================================

@sim
fn test_vsr_5node_double_fault_failover() -> bool {
    var s = sim::Sim { .. };
    sim::init_seed(s, 340208, 10000);
    var clk = time::sim_clock_init(1000000, 1700000000);
    var tr: trace_ir::TraceLog = trace_ir::TraceLog { .. };
    var net: gfork_vsr::VsrNet = gfork_vsr::VsrNet { .. };
    gfork_vsr::net_init(net, 5);

    var r0: gfork_vsr::VsrReplica = gfork_vsr::VsrReplica { .. };
    var r1: gfork_vsr::VsrReplica = gfork_vsr::VsrReplica { .. };
    var r2: gfork_vsr::VsrReplica = gfork_vsr::VsrReplica { .. };
    var r3: gfork_vsr::VsrReplica = gfork_vsr::VsrReplica { .. };
    var r4: gfork_vsr::VsrReplica = gfork_vsr::VsrReplica { .. };
    var c0: gfork_core::GforkCore = gfork_core::GforkCore { .. };
    var c1: gfork_core::GforkCore = gfork_core::GforkCore { .. };
    var c2: gfork_core::GforkCore = gfork_core::GforkCore { .. };
    var c3: gfork_core::GforkCore = gfork_core::GforkCore { .. };
    var c4: gfork_core::GforkCore = gfork_core::GforkCore { .. };
    var d0: storage_sim::SimBlockDev = storage_sim::SimBlockDev { .. };
    var d1: storage_sim::SimBlockDev = storage_sim::SimBlockDev { .. };
    var d2: storage_sim::SimBlockDev = storage_sim::SimBlockDev { .. };
    var d3: storage_sim::SimBlockDev = storage_sim::SimBlockDev { .. };
    var d4: storage_sim::SimBlockDev = storage_sim::SimBlockDev { .. };
    var m0: merkle_log::MerkleLog = merkle_log::MerkleLog { .. };
    var m1: merkle_log::MerkleLog = merkle_log::MerkleLog { .. };
    var m2: merkle_log::MerkleLog = merkle_log::MerkleLog { .. };
    var m3: merkle_log::MerkleLog = merkle_log::MerkleLog { .. };
    var m4: merkle_log::MerkleLog = merkle_log::MerkleLog { .. };

    let cfg = gfork_core::CoreConfig { n_workers: 1, wal_zone_bytes: 32768, disk_cap_bytes: 131072, .. };
    let m_now = time::clock_mono(clk);
    gfork_vsr::replica_init(r0, 0, 5, 2, false, m_now);
    gfork_vsr::replica_init(r1, 1, 5, 2, false, m_now);
    gfork_vsr::replica_init(r2, 2, 5, 2, false, m_now);
    gfork_vsr::replica_init(r3, 3, 5, 2, false, m_now);
    gfork_vsr::replica_init(r4, 4, 5, 2, false, m_now);
    if !gfork_core::open_sim(c0, d0, s, cfg) { return false; }
    if !gfork_core::open_sim(c1, d1, s, cfg) { return false; }
    if !gfork_core::open_sim(c2, d2, s, cfg) { return false; }
    if !gfork_core::open_sim(c3, d3, s, cfg) { return false; }
    if !gfork_core::open_sim(c4, d4, s, cfg) { return false; }

    // 4-phase loop avoids passing all 5 root-struct replicas into one helper call (TinyCC-friendly).
    for phase in 0..4 {
        if phase == 0 {
            // Block r1 during op 1 so r1 lags behind r2,r3,r4 when r1 wins View 1 (tests 5-node P0-2)!
            gfork_vsr::net_isolate(net, 1, true);
            let _ = gfork_vsr::propose_put(r0, net, s, 0, "quorum5", "v1", tr, m_now);
        } else if phase == 1 {
            if r0.state.commit_no != 1 || r1.state.commit_no != 0 || r2.state.commit_no != 1 { return false; }
            // Heal r1 and simultaneously isolate 2 nodes (n0 primary + n4 backup); n1,n2,n3 form quorum=3!
            gfork_vsr::net_heal_all(net);
            gfork_vsr::net_isolate(net, 0, true);
            gfork_vsr::net_isolate(net, 4, true);
            time::sim_clock_advance_ms(clk, 600);
            gfork_vsr::tick_monotonic(r1, clk, net, s, tr);
            gfork_vsr::tick_monotonic(r2, clk, net, s, tr);
            gfork_vsr::tick_monotonic(r3, clk, net, s, tr);
        } else if phase == 2 {
            if r1.state.view != 1 || !gfork_vsr::is_primary(r1) || r1.state.commit_no != 1 { return false; }
            let _ = gfork_vsr::propose_put(r1, net, s, 0, "quorum5", "v2", tr, time::clock_mono(clk));
        } else {
            if r1.state.commit_no != 2 || r2.state.commit_no != 2 || r3.state.commit_no != 2 { return false; }
            // Heal all 5 nodes -> n0 and n4 catch up to view 1, commit_no 2!
            gfork_vsr::net_heal_all(net);
            for tgt in [0, 4] {
                gfork_vsr::net_send(net, s, gfork_vsr::VsrMsg {
                    kind: gfork_vsr::VsrMsgKind.StartView,
                    from_id: 1,
                    to_id: tgt,
                    view: r1.state.view,
                    op_no: r1.state.op_no,
                    commit_no: r1.state.commit_no,
                    ..
                }, "", "");
            }
        }
        let mono = time::clock_mono(clk);
        var head: i64 = 0;
        while head < net.queue.len && head < 1024 {
            let msg = net.queue[head];
            let k = net.arena[msg.k_off..msg.k_off + msg.k_len];
            let v = net.arena[msg.v_off..msg.v_off + msg.v_len];
            head += 1;
            if msg.to_id == 0 {
                let src = gfork_vsr::handle_msg(r0, c0, d0, m0, net, s, msg, k, v, tr, mono);
                if src == 1 { gfork_vsr::finish_sync_from_peer(r0, r1, c0, d0, m0, net, s, tr, mono); }
                else if src == 2 { gfork_vsr::finish_sync_from_peer(r0, r2, c0, d0, m0, net, s, tr, mono); }
                else if src == 3 { gfork_vsr::finish_sync_from_peer(r0, r3, c0, d0, m0, net, s, tr, mono); }
                else if src == 4 { gfork_vsr::finish_sync_from_peer(r0, r4, c0, d0, m0, net, s, tr, mono); }
            } else if msg.to_id == 1 {
                let src = gfork_vsr::handle_msg(r1, c1, d1, m1, net, s, msg, k, v, tr, mono);
                if src == 0 { gfork_vsr::finish_sync_from_peer(r1, r0, c1, d1, m1, net, s, tr, mono); }
                else if src == 2 { gfork_vsr::finish_sync_from_peer(r1, r2, c1, d1, m1, net, s, tr, mono); }
                else if src == 3 { gfork_vsr::finish_sync_from_peer(r1, r3, c1, d1, m1, net, s, tr, mono); }
                else if src == 4 { gfork_vsr::finish_sync_from_peer(r1, r4, c1, d1, m1, net, s, tr, mono); }
            } else if msg.to_id == 2 {
                let src = gfork_vsr::handle_msg(r2, c2, d2, m2, net, s, msg, k, v, tr, mono);
                if src == 0 { gfork_vsr::finish_sync_from_peer(r2, r0, c2, d2, m2, net, s, tr, mono); }
                else if src == 1 { gfork_vsr::finish_sync_from_peer(r2, r1, c2, d2, m2, net, s, tr, mono); }
                else if src == 3 { gfork_vsr::finish_sync_from_peer(r2, r3, c2, d2, m2, net, s, tr, mono); }
                else if src == 4 { gfork_vsr::finish_sync_from_peer(r2, r4, c2, d2, m2, net, s, tr, mono); }
            } else if msg.to_id == 3 {
                let src = gfork_vsr::handle_msg(r3, c3, d3, m3, net, s, msg, k, v, tr, mono);
                if src == 0 { gfork_vsr::finish_sync_from_peer(r3, r0, c3, d3, m3, net, s, tr, mono); }
                else if src == 1 { gfork_vsr::finish_sync_from_peer(r3, r1, c3, d3, m3, net, s, tr, mono); }
                else if src == 2 { gfork_vsr::finish_sync_from_peer(r3, r2, c3, d3, m3, net, s, tr, mono); }
                else if src == 4 { gfork_vsr::finish_sync_from_peer(r3, r4, c3, d3, m3, net, s, tr, mono); }
            } else if msg.to_id == 4 {
                let src = gfork_vsr::handle_msg(r4, c4, d4, m4, net, s, msg, k, v, tr, mono);
                if src == 0 { gfork_vsr::finish_sync_from_peer(r4, r0, c4, d4, m4, net, s, tr, mono); }
                else if src == 1 { gfork_vsr::finish_sync_from_peer(r4, r1, c4, d4, m4, net, s, tr, mono); }
                else if src == 2 { gfork_vsr::finish_sync_from_peer(r4, r2, c4, d4, m4, net, s, tr, mono); }
                else if src == 3 { gfork_vsr::finish_sync_from_peer(r4, r3, c4, d4, m4, net, s, tr, mono); }
            }
        }
        net.queue.clear();
        net.arena.clear();
    }
    var v0: u8[>..] = [];
    var v4: u8[>..] = [];
    if !gfork_core::get(c0, d0, s, 0, "quorum5", v0) || v0[..] != "v2" { return false; }
    if !gfork_core::get(c4, d4, s, 0, "quorum5", v4) || v4[..] != "v2" { return false; }
    return true;
}

fn main() {
    print("=== Phase 34 (Stage 34A2) Verification Suite ===");
    assert(test_tier_a_core());
    print("PASS 1/8: Tier A-Core (3-way SSE4.2+PCLMUL crc32c, likely/select/prefetch/copy_nt, #align(128) CachePadded/AtomicSnap, 128B soa)");
    assert(test_time_and_holds_note());
    print("PASS 2/8: Core safety bleed-forwards (MonoNs vs WallSec carry & ±60s skew, transitive holds_note redaction)");
    assert(test_merkle_log_and_adversarial());
    print("PASS 3/8: packages/gfork_cluster/merkle_log.goose (RFC 6962 MMR + checkpoint-bound Dual Proof + 64B Signer + 10/10 attacks rejected)");
    assert(test_native_specs());
    print("PASS 4/8: Non-tautological native @spec models (gfork_merkle & gfork_vsr: 0 violations, 0 deadlocks)");
    assert(test_vsr_3node_partition_and_view_change());
    print("PASS 5/8: 3-Node Multi-VSR HA (stale_op>=new_op rollback, lagging DVC sync, post-VC PrepareOk, >64-op catchup)");
    assert(test_scrub_lse_repair_and_safe_halt());
    print("PASS 6/8: Continuous scrubbing + LSE/bit-flip online repair (bad-digest/size rejected) + fail-closed safe halt");
    assert(test_compaction_and_version_fence());
    print("PASS 7/8: Crash-safe bit-identical compaction (.Compactable vs .Forever) + version_fence quorum safety & recover()");
    assert(test_vsr_5node_double_fault_failover());
    print("PASS 8/8: 5-Node Multi-VSR HA (lagging primary sync + 2-node isolation + quorum=3 failover + 5-node convergence)");

    // Official `stdlib/prof.goose` A/B comparison (CRC32C hardware vs scalar + GforkCore WAL/Cold median-of-7)
    var bench_buf: u8[>..] = [];
    bench_buf.resize(65536, 0x5A);
    let t0 = clock_ns();
    var hw_acc: u32 = 0;
    for _ in 0..512 { hw_acc ^= crc32c(bench_buf[..], hw_acc); }
    let t1 = clock_ns();
    var sw_acc: u32 = 0;
    for _ in 0..16 { sw_acc ^= crc32c_scalar_ref(bench_buf[..], sw_acc); }
    let t2 = clock_ns();
    let hw_mbs: f64 = ((32.0 * 1024.0 * 1024.0) * 1000.0) / max(t1 - t0, 1);
    let sw_mbs: f64 = ((1.0 * 1024.0 * 1024.0) * 1000.0) / max(t2 - t1, 1);

    var wal_samples: f64[>..] = [];
    for iter in 0..7 {
        var ps = sim::Sim { .. };
        sim::init_seed(ps, (340299 + iter) as u64, 100000);
        var pcore: gfork_core::GforkCore = gfork_core::GforkCore { .. };
        var pdev: storage_sim::SimBlockDev = storage_sim::SimBlockDev { .. };
        let pcfg = gfork_core::CoreConfig { n_workers: 4, wal_zone_bytes: 262144, disk_cap_bytes: 1048576, .. };
        assert(gfork_core::open_sim(pcore, pdev, ps, pcfg));
        let wt0 = clock_ns();
        for b in 0..32 {
            for w in 0..4 {
                assert(gfork_core::enqueue_put(pcore, w, 0, str("k", b, "_", w)[..], "payload_64_bytes_tier_a_core_mechanical_sympathy_benchmark_data", (b * 4 + w + 1) as u64));
            }
            let cr = gfork_core::commit_batch(pcore, pdev, ps);
            assert(cr.ok);
        }
        gfork_core::freeze_warm(pcore);
        assert(gfork_core::flush_cold(pcore, pdev, ps));
        let wt1 = clock_ns();
        wal_samples.push(max(wt1 - wt0, 1) / 1000000.0);
    }
    let wal_ms = prof::summarize(wal_samples[..]).p50_val;

    let d_crc = prof::compare(sw_mbs, hw_mbs, true, 3.0);
    var rep: u8[>..] = [];
    rep.append("| Metric | Scalar Baseline | Tier A-Core HW | Delta |\n|---|---:|---:|---:|\n");
    prof::format_row(rep, "crc32c_64kib", "MB/s", d_crc);
    print(rep[..]);
    print("GforkCore 128-op WAL+Cold(HW CRC32C, median-of-7): ", wal_ms, " ms (acc=", hw_acc, "/", sw_acc, ")");
    assert(!d_crc.regressed && d_crc.factor >= 10.0);

    let av_all = args();
    var argv_views: (const u8[:])[>..] = [];
    for a in av_all { argv_views.push(a[..]); }
    var base_path: u8[>..] = [];
    var save_path: u8[>..] = [];
    var max_reg: f64 = 5.0;
    prof::parse_baseline_args(argv_views[..], base_path, save_path, max_reg, 20.0);
    let metrics: prof::Metric[2] = [
        prof::Metric { name: "crc32c_64kib_mbs", unit: "MB/s", value: hw_mbs, higher_is_better: true },
        prof::Metric { name: "gfork_core_wal_cold_ms", unit: "ms", value: wal_ms, higher_is_better: false },
    ];
    if save_path.len > 0 {
        assert(prof::save_baseline(save_path[..], metrics[..]));
        print("Saved prof baseline: ", save_path[..]);
    }
    if base_path.len > 0 {
        var brep: u8[>..] = [];
        let bok = prof::check_baseline(base_path[..], metrics[..], max_reg, brep);
        print(brep[..]);
        assert(bok);
    }
    print("ALL 8/8 STAGE 34A2 CHECKS PASSED!");
}
