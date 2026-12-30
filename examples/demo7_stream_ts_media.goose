// Stage 53B — Pack 3 Flagship: Stream + Time-Series + Wide-Column + Media (`examples/demo7_stream_ts_media.goose`).
// Exercises:
//   1. Wide-Column `OP_SCAN_RANGE` (35) + durable `OP_RANGE_DEL` (36) over real `O_DIRECT`
//   2. Time-Series `influx_bridge::ingest_batch` + late-retraction DBSP `TumblingWindowState` rollups
//   3. Multi-group non-destructive `PAC`-backed `OP_STREAM_CLAIM`/`ACK`/`NACK`/`EXTEND`/`DLQ` + zombie-fence rejection
//   4. Media OOB Blob (`BlobUploadSession`) + strict RFC 9110 `206 Partial Content` range check + 10x crash-recovery!
import std, os, fs, sim, binary, web_rt, storage_sim, gfork_core, gfork_kv, gfork_views, gfork_wire, gfork_bridge.influx, spec, app, comptime;

#insert #run app::auto(BUILD_MODE);

@spec::scenario("stream_ts_late_retract_and_drop", "sim", 4)
fn scen_stream_ts_late_retract(ctx: spec::ScenarioCtx&) {
    var win = gfork_views::TumblingWindowState {};
    gfork_views::window_init(win, 1000, 500);
    var deltas: gfork_views::ViewDelta[>..] = [];
    let v1: i64 = 40 + ((ctx.seed % 10) as! i64);
    spec::scenario_given(ctx, "window", "open_1s_500ms_lateness");
    let ok1 = gfork_views::window_apply_delta_emit(win, 1100, 1, v1, 1, deltas);
    let _ = gfork_views::window_advance_watermark(win, 1400);
    spec::scenario_when(ctx, "ingest", "window", "late_event_and_expired_event");
    let ok_late = gfork_views::window_apply_delta_emit(win, 1200, 1, 20, 2, deltas);
    let ok_drop = gfork_views::window_apply_delta_emit(win, 400, 1, 99, 3, deltas);
    let _ = spec::scenario_always(ctx, "late_retract_ok_and_expired_dropped", ok1 && ok_late && !ok_drop && gfork_views::window_get_sum(win, 1) == v1 + 20);
    spec::scenario_sometimes(ctx, "seed_variation", v1 >= 42);
}

fn rpc<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
          sc: gfork_wire::WireScratch&, op: u8, rid: u32, key: const u8[:], val: const u8[:],
          out_val: u8[>..]&) -> u8, u64 {
    out_val.clear();
    var req: u8[>..] = []; var tx: u8[>..] = [];
    gfork_wire::encode_req(op, rid, key, val, req);
    let cons, _ = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, req[..], tx, sc);
    assert(cons == req.len);
    var pos: i64 = 0; var st: u8 = 255; var rrid: u32 = 0; var lsn: u64 = 0; var vo: i64 = 0; var vl: i64 = 0;
    assert(gfork_wire::decode_resp(tx[..], pos, st, rrid, lsn, vo, vl) && rrid == rid);
    if vl > 0 { out_val.append(tx[vo..vo + vl]); }
    return st, lsn;
}

fn main() {
    var td: u8[>..] = []; assert(temp_dir(td));
    let dir = fs::join(td[..], str("gfork_demo7_", pid(), "_", clock_ns())[..]);
    let img = fs::join(dir[..], "pack3.gfc");
    assert(fs::make_dirs(dir[..]));
    defer { let _ = fs::remove_tree(dir[..]); }

    let kcfg = gfork_kv::KvConfig {
        n_shards: 1, durability: gfork_kv::Durability.QuorumSync, ordered: true,
        wal_zone_bytes: 262144, disk_cap_bytes: 2097152, ..
    };
    var s = sim::Sim {}; sim::init_seed(s, 53701, 10000);
    var kv = gfork_kv::GforkKV {};
    var core = gfork_core::GforkCore {};
    var dev = storage_sim::DirectIoRing {};
    assert(gfork_kv::kv_open_direct(kv, core, dev, s, kcfg, dir[..], img[..], true));
    defer storage_sim::direct_close(dev);
    var sc = gfork_wire::WireScratch { stream_max_deliv: 2, .. };
    var resp: u8[>..] = [];

    // 1. Wide-Column `OP_SCAN_RANGE` + `OP_RANGE_DEL` across 10x crash/reopen cycles!
    for i in 0..10 {
        let k = str("wc:row", i);
        let v = str("col_v", i);
        let st, _ = rpc(kv, core, dev, s, sc, gfork_wire::OP_SET, (10 + i) as! u32, k[..], v[..], resp);
        assert(st == gfork_wire::ST_OK);
        storage_sim::direct_close(dev);
        assert(gfork_kv::kv_open_direct(kv, core, dev, s, kcfg, dir, img[..], false));
    }
    let st_rd, _ = rpc(kv, core, dev, s, sc, gfork_wire::OP_RANGE_DEL, 30, "wc:row3", "wc:row7", resp);
    assert(st_rd == gfork_wire::ST_OK && resp.len == 8 && binary::u64le(resp[..], 0) == 4);
    var scan_v: u8[>..] = []; binary::write_u32le(scan_v, 7); scan_v.append("wc:row9"); binary::write_u32le(scan_v, 64);
    let st_sc, _ = rpc(kv, core, dev, s, sc, gfork_wire::OP_SCAN_RANGE, 31, "wc:row0", scan_v[..], resp);
    assert(st_sc == gfork_wire::ST_OK && resp.len >= 4 && binary::u32le(resp[..], 0) == 5); // rows 0,1,2,7,8

    // 2. Time-Series: Influx Line Protocol ingest + late-retraction DBSP TumblingWindowState rollups!
    let lp = "cpu,host=n1 usage=42i,temp=61.5 1000\ncpu,host=n1 usage=58i 1500\ncpu,host=n1 usage=70i 2100\n";
    let pts, _, ok_lp = influx_bridge::ingest_batch(kv, core, dev, s, lp, 0);
    assert(ok_lp && pts == 4);
    var win = gfork_views::TumblingWindowState {};
    gfork_views::window_init(win, 1000, 500); // 1s tumbling window, 500ms allowed lateness
    var deltas: gfork_views::ViewDelta[>..] = [];
    assert(gfork_views::window_apply_delta_emit(win, 1100, 1, 42, 1, deltas));
    let _ = gfork_views::window_advance_watermark(win, 1400);
    // Late event at ts=1200 within allowed_lateness (1400 - 500 = 900 <= 1200) -> accepted as retraction!
    assert(gfork_views::window_apply_delta_emit(win, 1200, 1, 58, 2, deltas));
    assert(win.late_retractions == 1 && gfork_views::window_get_sum(win, 1) == 100);
    // Too-late event at ts=500 (< 900) -> dropped fail-closed!
    assert(!gfork_views::window_apply_delta_emit(win, 500, 1, 99, 3, deltas) && win.late_dropped == 1);

    // 3. Multi-group non-destructive PAC Stream (`OP_STREAM_PUB/CLAIM/ACK/EXTEND/DLQ` + zombie-fence!)
    let st_p1, _ = rpc(kv, core, dev, s, sc, gfork_wire::OP_STREAM_PUB, 40, "orders", "order-A", resp);
    let st_p2, _ = rpc(kv, core, dev, s, sc, gfork_wire::OP_STREAM_PUB, 41, "orders", "order-B", resp);
    assert(st_p1 == gfork_wire::ST_OK && st_p2 == gfork_wire::ST_OK);

    // Group "billing" claims seq 1, extends lease, acks with valid fence; stale zombie fence REJECTED!
    var cl_b: u8[>..] = [];
    binary::write_u64le(cl_b, 1000); binary::write_u64le(cl_b, 500); binary::write_u16le(cl_b, 7); cl_b.append("billing");
    let st_c1, _ = rpc(kv, core, dev, s, sc, gfork_wire::OP_STREAM_CLAIM, 42, "orders", cl_b[..], resp);
    assert(st_c1 == gfork_wire::ST_OK && resp.len >= 20 && resp[20..] == "order-A");
    let seq1 = binary::u64le(resp[..], 0); let f1 = binary::u64le(resp[..], 8);
    // Extend lease with valid fence
    var ext_b: u8[>..] = [];
    binary::write_u64le(ext_b, seq1); binary::write_u64le(ext_b, f1); binary::write_u64le(ext_b, 2500);
    binary::write_u16le(ext_b, 7); ext_b.append("billing");
    let st_ex, _ = rpc(kv, core, dev, s, sc, gfork_wire::OP_STREAM_EXTEND, 43, "orders", ext_b[..], resp);
    assert(st_ex == gfork_wire::ST_OK);
    // Zombie ack with stale fence f1 + 99 MUST fail with FENCE_MISMATCH!
    var bad_ack: u8[>..] = [];
    binary::write_u64le(bad_ack, seq1); binary::write_u64le(bad_ack, f1 + 99);
    binary::write_u16le(bad_ack, 7); bad_ack.append("billing");
    let st_zb, _ = rpc(kv, core, dev, s, sc, gfork_wire::OP_STREAM_ACK, 44, "orders", bad_ack[..], resp);
    assert(st_zb == gfork_wire::ST_ERR && resp[..] == "FENCE_MISMATCH");
    // Valid ack marks billing PAC without deleting immutable stream log!
    var ok_ack: u8[>..] = [];
    binary::write_u64le(ok_ack, seq1); binary::write_u64le(ok_ack, f1);
    binary::write_u16le(ok_ack, 7); ok_ack.append("billing");
    let st_ak, _ = rpc(kv, core, dev, s, sc, gfork_wire::OP_STREAM_ACK, 45, "orders", ok_ack[..], resp);
    assert(st_ak == gfork_wire::ST_OK);

    // Independent group "analytics" STILL sees seq 1 ("order-A") because ack is non-destructive!
    var cl_a: u8[>..] = [];
    binary::write_u64le(cl_a, 1000); binary::write_u64le(cl_a, 100); binary::write_u16le(cl_a, 9); cl_a.append("analytics");
    let st_ca, _ = rpc(kv, core, dev, s, sc, gfork_wire::OP_STREAM_CLAIM, 46, "orders", cl_a[..], resp);
    assert(st_ca == gfork_wire::ST_OK && resp.len >= 20 && resp[20..] == "order-A");
    // Expire lease twice (`stream_max_deliv = 2`) -> auto-routes seq 1 to analytics DLQ -> inspect & redrive!
    var cl_a2: u8[>..] = []; binary::write_u64le(cl_a2, 2000); binary::write_u64le(cl_a2, 100); binary::write_u16le(cl_a2, 9); cl_a2.append("analytics");
    let st_ca2, _ = rpc(kv, core, dev, s, sc, gfork_wire::OP_STREAM_CLAIM, 47, "orders", cl_a2[..], resp);
    assert(st_ca2 == gfork_wire::ST_OK && binary::u32le(resp[..], 16) == 2);
    var cl_a3: u8[>..] = []; binary::write_u64le(cl_a3, 3000); binary::write_u64le(cl_a3, 100); binary::write_u16le(cl_a3, 9); cl_a3.append("analytics");
    let st_ca3, _ = rpc(kv, core, dev, s, sc, gfork_wire::OP_STREAM_CLAIM, 48, "orders", cl_a3[..], resp);
    assert(st_ca3 == gfork_wire::ST_OK && resp[20..] == "order-B"); // seq 1 moved to DLQ!
    var dlq_q: u8[>..] = [0]; binary::write_u16le(dlq_q, 9); dlq_q.append("analytics");
    let st_dq, _ = rpc(kv, core, dev, s, sc, gfork_wire::OP_STREAM_DLQ, 49, "orders", dlq_q[..], resp);
    assert(st_dq == gfork_wire::ST_OK && resp.len == 4 && binary::u32le(resp[..], 0) == 1);

    // 4. Media OOB Blob (`BlobUploadSession` + RFC 9110 `206 Range` parser verification!)
    var up = web_rt::blob_upload_begin(77, 1048576);
    assert(web_rt::blob_upload_part(up, 0, "0123456789ABCDEF"));
    assert(web_rt::blob_upload_part(up, 1, "GHIJKLMNOPQRSTUV"));
    var etag: u8[>..] = [];
    assert(web_rt::blob_upload_commit(up, etag));
    let rs, re, rok = web_rt::parse_http_range("BYTES=4-15", up.data.len);
    assert(rok && rs == 4 && re == 15 && up.data[rs..re + 1] == "456789ABCDEF");
    let _, _, rbad = web_rt::parse_http_range("bytes=+4-15", up.data.len);
    assert(!rbad); // unsigned ASCII digit strictness (WireLab M6!)

    #if !BUILD_RELEASE { assert(::spec_run_scenarios()); }
    print("demo7_stream_ts_media: PASS (rdel=4 influx_pts=", pts, " late_retract=1 groups=2 dlq=1 range206=ok crashes=10/10)\n");
}
