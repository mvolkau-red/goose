// Stage 51D (`CP-204`) Verification Suite:
//   1. Live `C0` `code_index` `DT_EFFECT` bit-collision fix (`EF_ALLOC` -> `EFF_ALLOC`, NEVER `EFF_PURE`!)
//   2. `web_rt` `32 -> 2` CoDel-preserving batch `clock_ns()` + compact-RSS `64x4K` profile + lazy codec ws
//   3. `trace_ir` portable flat circular flight-recorder ring (0 allocs, native + wasm32) +
//      `emit_flamegraph_folded` + self-diagnosing `p99.9` spike -> tombstone immune loop
//   4. Typed `WorkerRef<M>` `spawn_worker` + standalone tuple `linear ReplyRef<R>` + 1T `SimWorkerQueue<M>`
//   5. Polyglot "Antithesis-in-a-Package" Formal Oracle (`formal_oracle`: Elle + Porcupine + Multiverse DST)
//      + 5/5 planted mutants killed!
import std, os, sim, test, trace_ir, prof, web_rt;
import gfork_mem;
import gfork_bridge.formal_oracle;

struct AddReq {
    a: i64 = 0,
    b: i64 = 0,
}

struct AddResp {
    sum: i64 = 0,
}

thread_fn typed_adder_worker(inb: WorkerInbox<ReqEnvelope<AddReq>>) {
    for _ in 0..3 {
        let req, reply = worker_recv_req<AddReq, AddResp>(inb);
        let _ = worker_reply(reply, AddResp { sum: req.a + req.b });
    }
}

fn test_1_code_index_c0_effect_bit_fix(r: test::Suite&) {
    // Canonical `src/ast.h` bits:
    //   EF_ALLOC = 1<<0, EF_BLOCKING = 1<<1, EF_OS_TIME = 1<<2, EF_FS = 1<<3, EF_NET = 1<<4,
    //   EF_EXTERN = 1<<6, EF_ABORT = 1<<8, EF_PURE_SENTINEL = 1<<31.
    let e_alloc = gfork_mem::map_compiler_ef_to_eff(1 << 0);
    let e_block = gfork_mem::map_compiler_ef_to_eff(1 << 1);
    let e_fs = gfork_mem::map_compiler_ef_to_eff(1 << 3);
    let e_pure = gfork_mem::map_compiler_ef_to_eff(1 << 31);
    let e_impure_pure_bit = gfork_mem::map_compiler_ef_to_eff((1 << 31) | (1 << 0));

    let alloc_ok = (e_alloc & gfork_mem::EFF_ALLOC) != 0 && (e_alloc & gfork_mem::EFF_PURE) == 0;
    let block_ok = (e_block & gfork_mem::EFF_BLOCKING) != 0 && (e_block & gfork_mem::EFF_PURE) == 0;
    let fs_ok = (e_fs & gfork_mem::EFF_IO) != 0 && (e_fs & gfork_mem::EFF_PURE) == 0;
    let pure_ok = e_pure == gfork_mem::EFF_PURE;
    let no_false_pure = (e_impure_pure_bit & gfork_mem::EFF_PURE) == 0 && (e_impure_pure_bit & gfork_mem::EFF_ALLOC) != 0;

    // Also verify `web_rt::compact_ring_dims` L2-fit 64x4K profile & lazy 0-B codec workspaces!
    let c_sl, c_rb, c_rs = web_rt::compact_ring_dims(true, false);
    let d_sl, d_rb, d_rs = web_rt::compact_ring_dims(false, false);
    let ctx0 = web_rt::Ctx {};
    let compact_ok = c_sl == 256 && c_rb == 64 && c_rs == 4096 &&
                     d_sl == 1024 && d_rb == 512 && d_rs == 8192 &&
                     ctx0.zst_ws.len == 0 && ctx0.br_ws.len == 0 && ctx0.gz_ws.len == 0;

    test::check(r, "1_cp204_code_index_c0_ef_mapping_and_web_rt_compact_rss",
                alloc_ok && block_ok && fs_ok && pure_ok && no_false_pure && compact_ok);
}

fn test_2_trace_ir_flight_ring_flamegraph_and_immune_loop(r: test::Suite&) {
    var log = trace_ir::TraceLog {};
    trace_ir::init_flight_ring(log, 32);
    // Record 100 events into a 32-slot flat ring -> 0 growth (`events.len == 32`), 68 dropped, chronological order!
    for i in 0..100 {
        trace_ir::record(log, (i * 1000) as u64, (i + 1) as u64, 1, (i + 1) as u64,
                         trace_ir::EventKind.Commit, "wal_worker", "nvme0", "fsync_batch",
                         0, 0, 0, (500 + (i % 7) * 100) as u64);
    }
    let ring_ok = log.events.len == 32 && trace_ir::event_count(log) == 32 && log.ring_dropped == 68 &&
                  trace_ir::event_at(log, 0).lsn == 69 && trace_ir::event_at(log, 31).lsn == 100;

    // Folded FlameGraph emission + self-diagnosing p99.9 spike -> tombstone immune loop!
    var hist = prof::HdrHist {};
    for _ in 0..200 { prof::hdr_record_co(hist, 200000, 1000000); }
    prof::hdr_record_co(hist, 80000000, 1000000); // 80 ms spike!
    let p999 = prof::hdr_p999(hist);
    var folded: u8[>..] = [];
    var tomb_title: u8[>..] = [];
    let no_spike = !trace_ir::flight_check_spike_immune(log, "wal_commit", 500000, 5000000, folded, tomb_title);
    let fired = trace_ir::flight_check_spike_immune(log, "wal_commit", p999, 5000000, folded, tomb_title);
    let folded_ok = fired && no_spike &&
                    find_bytes(folded[..], "wal_worker;commit;nvme0;fsync_batch ") >= 0 &&
                    tomb_title[..] == "perf_lesson1:-:wal_commit:p999_spike";

    test::check(r, "2_cp204_trace_ir_flat_ring_flamegraph_and_immune_loop",
                ring_ok && folded_ok);
}

fn test_3_typed_worker_ref_reply_ref_and_sim_fallback(r: test::Suite&) {
    // 3a. Native typed `spawn_worker` + standalone tuple `linear ReplyRef<R>`!
    let w = spawn_worker<ReqEnvelope<AddReq>>(typed_adder_worker);
    let r1, ok1 = worker_call<AddReq, AddResp>(w, AddReq { a: 10, b: 32 });
    let r2, ok2 = worker_call<AddReq, AddResp>(w, AddReq { a: 100, b: 23 });
    let r3, ok3 = worker_call<AddReq, AddResp>(w, AddReq { a: -5, b: 5 });
    worker_wait(w);
    let native_ok = ok1 && r1.sum == 42 && ok2 && r2.sum == 123 && ok3 && r3.sum == 0;

    // 3b. Deterministic 1T `SimWorkerQueue<M>` fallback (native + `goose sim` + `wasm32`)!
    var sq = sim::SimWorkerQueue<AddReq> {};
    sim::sim_worker_send(sq, AddReq { a: 7, b: 8 });
    sim::sim_worker_send(sq, AddReq { a: 20, b: 22 });
    var sim_total: i64 = 0;
    let drained = sim::sim_worker_drain(sq) { m => sim_total += m.a + m.b; };
    let sim_ok = drained == 2 && sim::sim_worker_pending(sq) == 0 && sim_total == 57;

    test::check(r, "3_cp204_typed_worker_ref_linear_reply_and_1t_sim_queue",
                native_ok && sim_ok);
}

fn test_4_polyglot_formal_oracle_and_mutants(r: test::Suite&) {
    // 4a. Clean linearizable + durable trace passes (`mask == 0`)!
    let ok_kind: i64[2] = [0, 1];
    let ok_key:  i64[2] = [1, 1];
    let ok_val:  i64[2] = [77, 0];
    let ok_res:  i64[2] = [77, 77];
    let ok_ct:   i64[2] = [1, 3];
    let ok_rt:   i64[2] = [2, 4];
    let ok_dk:   i64[1] = [1];
    let ok_dv:   i64[1] = [77];
    let clean_mask = formal_oracle::gfork_oracle_check_trace(
        ok_kind[..], ok_key[..], ok_val[..], ok_res[..], ok_ct[..], ok_rt[..], 5, ok_dk[..], ok_dv[..]);

    // 4b. In-process Multiverse DST finds deep 1-in-8^6 bug cleanly!
    let mv_steps = formal_oracle::gfork_oracle_multiverse_hunt(51401, 4096);

    // 4c. 5/5 Planted Mutants Killed:
    // M1: Non-linearizable stale read caught (`bit 0 != 0`)!
    let m1_res: i64[2] = [77, 0];
    let m1_mask = formal_oracle::gfork_oracle_check_trace(
        ok_kind[..], ok_key[..], ok_val[..], m1_res[..], ok_ct[..], ok_rt[..], -1, ok_dk[..0], ok_dv[..0]);
    let m1_killed = (m1_mask & 1) != 0;

    // M2: Lost durable write across crash caught (`bit 1 == ANOM_DURABILITY`)!
    let m2_dv: i64[1] = [0];
    let m2_mask = formal_oracle::gfork_oracle_check_trace(
        ok_kind[..], ok_key[..], ok_val[..], ok_res[..], ok_ct[..], ok_rt[..], 5, ok_dk[..], m2_dv[..]);
    let m2_killed = (m2_mask & 2) != 0;

    // M3: Mismatched slice lengths fail closed (`-1`)!
    let m3_killed = formal_oracle::gfork_oracle_check_trace(
        ok_kind[..], ok_key[..1], ok_val[..], ok_res[..], ok_ct[..], ok_rt[..], -1, ok_dk[..0], ok_dv[..0]) == -1;

    // M4: Raw `EF_ALLOC` (1<<0) must NOT map to `EFF_PURE`!
    let m4_killed = (gfork_mem::map_compiler_ef_to_eff(1) & gfork_mem::EFF_PURE) == 0;

    // M5: Under-budget p99.9 must NOT emit false spike tombstone!
    var empty_log = trace_ir::TraceLog {};
    var f_ig: u8[>..] = []; var t_ig: u8[>..] = [];
    let m5_killed = !trace_ir::flight_check_spike_immune(empty_log, "ok", 100, 1000, f_ig, t_ig);

    test::check(r, "4_cp204_polyglot_formal_oracle_multiverse_and_5_mutants",
                clean_mask == 0 && mv_steps > 0 && mv_steps < 4096 &&
                m1_killed && m2_killed && m3_killed && m4_killed && m5_killed);
}

fn main() {
    var r = test::Suite {};
    test_1_code_index_c0_effect_bit_fix(r);
    test_2_trace_ir_flight_ring_flamegraph_and_immune_loop(r);
    test_3_typed_worker_ref_reply_ref_and_sim_fallback(r);
    test_4_polyglot_formal_oracle_and_mutants(r);
    test::finish(r, "phase51d_verify");
    print("phase51d_verify: PASS (4/4 Stage 51D / CP-204 gates verified!)\n");
}
