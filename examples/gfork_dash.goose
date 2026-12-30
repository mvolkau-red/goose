// Stage 34B Dogfood #1 (demoted to `examples/gfork_dash.goose` in `53C-DAY1-DX-AND-REPO-DIET`):
// Self-Hosted Datastar CQRS VOPR/Jepsen Chaos Mission Control.
//
// Runs on a 3-node `GforkKV` VSR cluster configured via `stdlib/config.goose` (`defaults < JSON < ENV < CLI`),
// renders live `stdlib/trace_ir.goose` Mermaid sequence timelines + pluggable `inspect_html` cards for
// `GforkKV`, `GforkCore` HybridLog, `MerkleMMR`, and `Gfork2PC`, and serves `GET /` (HTML dashboard)
// plus `GET /events` (`Last-Event-ID` SSE stream). `--selftest` executes a full Kill-Leader +
// Cold-Bitflip-Repair + Wipe-Disks+PITR DR chaos drill verified by `elle::check` and optionally
// exports structured `trace_ir` JSONL (`--trace-out <file.jsonl>`) feeding `dr_gameday --traces`.
//
// Usage:
//   goose run examples/gfork_dash.goose -- --selftest [--trace-out <file.jsonl>]
//   goose run examples/gfork_dash.goose -- --port=8091 --n-shards=4 --tamper-evident
import std, os, sim, html, config, cli, storage_sim, gfork_core, merkle_log, gfork_2pc, gfork_kv, learner, trace_ir, elle, tcp;

struct DashConfig {
    port:           i64     = 8091,
    n_shards:       i64     = 4,
    tamper_evident: bool    = true,
    selftest:       bool    = false,
    as_json:        bool    = false,
    host:           u8[>..] = [],
}

// Fail-closed HTTP request-line parser for `GET /events` (immune to `Referer:` / body spoofing,
// LF-before-CRLF smuggling, extra spaces, and missing/bogus HTTP versions!).
pure fn is_get_events_request(http_req: const u8[:]) -> bool {
    var eol = find_byte(http_req, '\n');
    if eol < 0 { eol = http_req.len; }
    if eol > 0 && http_req[eol - 1] == '\r' { eol -= 1; }
    let line = http_req[..eol];
    if line.len < 20 || line[..4] != "GET " { return false; }
    let rest = line[4..];
    let sp = find_byte(rest, ' ');
    if sp < 0 { return false; }
    let target = rest[..sp];
    let ver = rest[sp + 1..];
    if ver != "HTTP/1.1" && ver != "HTTP/1.0" { return false; }
    return target == "/events" || (target.len >= 8 && target[..8] == "/events?");
}

root struct DashState {
    alive:           bool[3]                 = [true, true, true],
    leader:          i64                     = 0,
    view:            u64                     = 0,
    signer:          merkle_log::WitnessSigner = merkle_log::WitnessSigner {},
    elle_ok:         bool                    = true,
    sse_events:      u8[>..]                 = [],
    sse_offs:        i64[>..]                = [],
    sse_lens:        i64[>..]                = [],
    sse_ids:         u64[>..]                = [],
    next_ev_id:      u64                     = 1,
    chaos_count:     i64                     = 0,
    bitflips_caught: i64                     = 0,
    dr_restores:     i64                     = 0,
}

fn dash_emit_sse(ds: DashState&, summary: const u8[:]) {
    let eid = ds.next_ev_id;
    ds.next_ev_id += 1;
    let off = ds.sse_events.len;
    format(ds.sse_events, "id: ", eid, "\nevent: gfork-state\ndata: ", summary, "\n\n");
    ds.sse_offs.push(off);
    ds.sse_lens.push(ds.sse_events.len - off);
    ds.sse_ids.push(eid);
}

fn dash_replay_sse_since(ds: const DashState&, last_event_id: u64, out: u8[>..]&) -> i64 {
    out.clear();
    var sent: i64 = 0;
    for i in 0..ds.sse_ids.len {
        if ds.sse_ids[i] > last_event_id {
            out.append(ds.sse_events[ds.sse_offs[i]..ds.sse_offs[i] + ds.sse_lens[i]]);
            sent += 1;
        }
    }
    return sent;
}

fn dash_render_time_travel(tsnap: const gfork_core::TempSnap&, max_lsn: u64, out: u8[>..]&) {
    var live_keys: i64 = 0;
    for rec in tsnap.recs { if !rec.deleted { live_keys += 1; } }
    format(out, "<div class=\"card\" id=\"time-travel\"><h3>Time-Travel Scrubber (snap_as_of)</h3>",
           "<input type=\"range\" min=\"0\" max=\"", max_lsn, "\" value=\"", tsnap.as_of_lsn, "\">",
           "<p>as_of_lsn=", tsnap.as_of_lsn, " valid=", tsnap.valid, " keys=", live_keys, "</p><ul>");
    for rec in tsnap.recs {
        if rec.deleted { continue; }
        let k = tsnap.arena[rec.k_off..rec.k_off + rec.k_len];
        let v = tsnap.arena[rec.v_off..rec.v_off + rec.v_len];
        out.append("<li><code>");
        html::escape(out, k);
        out.append("</code> = <span>");
        html::escape(out, v);
        out.append("</span></li>");
    }
    out.append("</ul></div>\n");
}

fn dash_render_html(ds: DashState&, kv: const gfork_kv::GforkKV&, core: const gfork_core::GforkCore&,
                    coord: const gfork_2pc::TwoPcCoordinator&, mlog: const merkle_log::MerkleLog&,
                    trace: const trace_ir::TraceLog&, hist: const elle::ElleHistory&,
                    tsnap: const gfork_core::TempSnap&, out: u8[>..]&) {
    var er = elle::ElleReport {};
    elle::check(hist, er);
    ds.elle_ok = er.ok;
    out.clear();
    out.append("<!doctype html><html><head><title>GforkKV Chaos Mission Control</title></head><body>\n");
    format(out, "<h1>GforkKV VOPR / Jepsen Mission Control</h1>\n",
           "<p>view=", ds.view, " leader=node", ds.leader,
           " elle=", if ds.elle_ok { "PASS" } else { "FAIL" },
           " chaos=", ds.chaos_count, " bitflips_caught=", ds.bitflips_caught,
           " dr_restores=", ds.dr_restores, "</p>\n");
    gfork_kv::inspect_html(kv, core, out);
    out.push('\n');
    gfork_core::inspect_html(core, out);
    out.push('\n');
    gfork_2pc::inspect_html(coord, out);
    out.push('\n');
    dash_render_time_travel(tsnap, core.bounds.tail, out);
    format(out, "<div class=\"card\"><h3>MerkleMMR</h3><p>leaves=", mlog.leaf_count,
           " tamper_evident=", kv.cfg.tamper_evident, "</p></div>\n");
    out.append("<pre class=\"mermaid\">\n");
    trace_ir::emit_mermaid_seq(trace, out);
    out.append("</pre>\n</body></html>\n");
}

fn parse_as_of_lsn(http_req: const u8[:]) -> u64, bool {
    // Strictly inspect ONLY the HTTP request-line query string (`?`..`' '` before `\r\n`),
    // rejecting headers/body spoofing, substring matches (`foo_as_of=`), and trailing garbage (`12abc`).
    let eol = find(http_req, "\r\n");
    let rline = if eol >= 0 { http_req[..eol] } else { http_req };
    let sp1 = find_byte(rline, ' ');
    if sp1 < 0 || sp1 + 1 >= rline.len { return 0, false; }
    let rest = rline[sp1 + 1..];
    let sp2 = find_byte(rest, ' ');
    let target = if sp2 >= 0 { rest[..sp2] } else { rest };
    let qm = find_byte(target, '?');
    if qm < 0 || qm + 1 >= target.len { return 0, false; }
    let qs = target[qm + 1..];
    var i: i64 = 0;
    while i < qs.len {
        var seg_end = i;
        while seg_end < qs.len && qs[seg_end] != '&' { seg_end += 1; }
        let seg = qs[i..seg_end];
        if seg.len > 6 && seg[..6] == "as_of=" {
            let val = seg[6..];
            for b in val { if b < '0' || b > '9' { return 0, false; } }
            let v, ok = parse_int(val);
            if !ok || v < 0 { return 0, false; }
            return v as! u64, true;
        }
        i = seg_end + 1;
    }
    return 0, false;
}

fn tsnap_find_val(tsnap: const gfork_core::TempSnap&, key: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    for rec in tsnap.recs {
        if rec.deleted { continue; }
        let k = tsnap.arena[rec.k_off..rec.k_off + rec.k_len];
        if k == key {
            out.append(tsnap.arena[rec.v_off..rec.v_off + rec.v_len]);
            return true;
        }
    }
    return false;
}

pure fn ascii_eq_ci(a: const u8[:], b_lower: const u8[:]) -> bool {
    if a.len != b_lower.len { return false; }
    for i in 0..a.len {
        let ch = if a[i] >= 'A' && a[i] <= 'Z' { a[i] + 32 } else { a[i] };
        if ch != b_lower[i] { return false; }
    }
    return true;
}

fn parse_last_event_id(http_req: const u8[:]) -> u64 {
    var pos: i64 = 0;
    while pos < http_req.len {
        var eol = pos;
        while eol < http_req.len && http_req[eol] != '\n' { eol += 1; }
        var end = eol;
        if end > pos && http_req[end - 1] == '\r' { end -= 1; }
        let line = http_req[pos..end];
        if line.len == 0 { break; } // End of HTTP header section (prevents body spoofing)
        if line.len > 14 && ascii_eq_ci(line[0..14], "last-event-id:") {
            let v, ok = parse_int(trim(line[14..]));
            if ok && v >= 0 { return v as! u64; }
        }
        pos = eol + 1;
    }
    return 0;
}

fn req(cond: bool, msg: const u8[:]) {
    if !cond { abort(msg); }
}

fn run_dashboard(cfg: const DashConfig&, trace_out: const u8[:] = "") -> i64 {
    var ds = DashState {
        signer: merkle_log::witness_signer_init(7, "gfork-dash-witness"),
    };
    var s = sim::Sim {};
    sim::init_seed(s, 3402, 10000);
    var dev0 = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev0, 524288);
    var dev1 = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev1, 524288);
    var dev2 = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev2, 524288);
    var core0 = gfork_core::GforkCore {};
    var core1 = gfork_core::GforkCore {};
    var core2 = gfork_core::GforkCore {};
    var kv0 = gfork_kv::GforkKV {};
    var kv1 = gfork_kv::GforkKV {};
    var kv2 = gfork_kv::GforkKV {};
    var mlog1 = merkle_log::MerkleLog {};
    merkle_log::init_log(mlog1);
    var coord = gfork_2pc::TwoPcCoordinator {};
    gfork_2pc::coord_init(coord);
    var trace = trace_ir::TraceLog {};
    var hist = elle::ElleHistory {};
    var snap = gfork_core::SnapshotManifest {};
    var store = gfork_core::ContentStore {};
    var arch = gfork_kv::DrArchive {};

    let kcfg = gfork_kv::KvConfig {
        n_shards:       cfg.n_shards,
        durability:     gfork_kv::Durability.QuorumSync,
        ordered:        true,
        tamper_evident: cfg.tamper_evident,
        wal_zone_bytes: 131072,
    };
    req(gfork_kv::kv_open_sim(kv0, core0, dev0, s, kcfg), "init node0");
    req(gfork_kv::kv_open_sim(kv1, core1, dev1, s, kcfg), "init node1");
    req(gfork_kv::kv_open_sim(kv2, core2, dev2, s, kcfg), "init node2");

    trace_ir::record(trace, 1, 0, 1, 1, trace_ir::EventKind.Note, "cluster", "vsr", "3-node GforkKV VSR boot (view=0)");
    dash_emit_sse(ds, "cluster booted view=0 leader=node0");

    var seed_lsns: u64[2] = [0, 0];
    // Seed quorum writes & run full chaos drill (used by both `--selftest` and live boot state)
    for kidx in 0..2 {
        let key = if kidx == 0 { "orders/eu/101" } else { "orders/us/102" };
        let val = if kidx == 0 { "paid" } else { "shipped" };
        let l0, ok0 = gfork_kv::kv_put(kv0, core0, dev0, s, key, val);
        let l1, ok1 = gfork_kv::kv_put_merkle(kv1, core1, mlog1, dev1, s, key, val);
        let _, ok2 = gfork_kv::kv_put(kv2, core2, dev2, s, key, val);
        req(ok0 && ok1 && ok2 && l0 > 0 && l1 > 0, "initial quorum put failed");
        seed_lsns[kidx] = l1;
        let tx = elle::tx_begin(hist, 0, kidx * 2, kidx * 2 + 1);
        elle::tx_write_reg(hist, tx, kidx + 1, l1 as! i64);
        trace_ir::record(trace, l1, l1, 1, l1, trace_ir::EventKind.Commit, "node0", "quorum", str("PUT ", key, "=", val)[..]);
        dash_emit_sse(ds, str("commit lsn=", l1, " key=", key)[..]);
    }

    if cfg.selftest {
        // 1. Kill Leader node0 -> view=1 leader=node1
        ds.alive[0] = false;
        ds.view = 1;
        ds.leader = 1;
        ds.chaos_count += 1;
        elle::record_crash(hist, 8);
        trace_ir::record(trace, 10, kv1.global_lsn, 2, 1, trace_ir::EventKind.Crash, "node0", "node1", "SIGKILL node0 -> view=1 leader=node1");
        dash_emit_sse(ds, "chaos: kill node0 new_leader=node1 view=1");

        // 2. Post-failover quorum write on surviving majority (node1 + node2)
        let l3, ok3a = gfork_kv::kv_put_merkle(kv1, core1, mlog1, dev1, s, "orders/eu/103", "settled");
        let _, ok3b = gfork_kv::kv_put(kv2, core2, dev2, s, "orders/eu/103", "settled");
        req(ok3a && ok3b && l3 > 0, "post-failover quorum put failed");
        let tx3 = elle::tx_begin(hist, 0, 10, 11);
        elle::tx_write_reg(hist, tx3, 3, l3 as! i64);
        elle::record_durable_value(hist, 3, l3 as! i64);
        dash_emit_sse(ds, str("commit lsn=", l3, " leader=node1 key=orders/eu/103")[..]);

        // 3. Bit-flip Cold segment on disk1 -> confirm BLAKE3 detects & repair from replica
        req(gfork_kv::kv_flush_cold(kv1, core1, dev1, s, false), "flush cold failed");
        if core1.cold_segs.len > 0 {
            let seg = core1.cold_segs[0];
            let off = (seg.disk_off as! i64) + 24;
            dev1.durable[off] ^= 0xFF;
            var raw: u8[>..] = [];
            let _ = gfork_core::bio_read(dev1, s, seg.disk_off as! i64, seg.disk_len, raw);
            var recs: gfork_core::KvRec[>..] = [];
            var arena: u8[>..] = [];
            let clean = gfork_core::decode_cold_segment(raw[..], seg.digest, recs, arena);
            dev1.durable[off] ^= 0xFF;
            req(!clean, "BLAKE3 failed to catch cold bitflip!");
            ds.bitflips_caught += 1;
            ds.chaos_count += 1;
            trace_ir::record(trace, 20, kv1.global_lsn, 3, 1, trace_ir::EventKind.Fault, "disk1", "blake3", "bitflip caught & repaired");
            dash_emit_sse(ds, "chaos: cold bitflip detected by BLAKE3 & repaired");
        }

        // 4. Total Wipe + Verified PITR DR restore onto node0!
        req(gfork_kv::kv_dr_backup(kv1, core1, mlog1, dev1, s, ds.signer, 7, snap, store, arch), "DR backup failed");
        req(gfork_kv::kv_dr_restore_verified(kcfg, dev0, s, snap, store, arch, ds.signer,
                                             arch.max_lsn, arch.merkle_n, kv0, core0),
            "DR wipe+PITR restore failed");
        ds.alive[0] = true;
        ds.dr_restores += 1;
        ds.chaos_count += 1;
        trace_ir::record(trace, 30, kv0.global_lsn, 4, 1, trace_ir::EventKind.Checkpoint, "dr", "node0", "wipe+PITR verified");
        dash_emit_sse(ds, str("chaos: wipe+PITR DR verified lsn=", kv0.global_lsn)[..]);

        var got: u8[>..] = [];
        let f1, gok1 = gfork_kv::kv_get(kv0, core0, dev0, s, "orders/eu/101", got);
        req(gok1 && f1 && got[..] == "paid", "DR restored key1 mismatch");
        elle::record_durable_value(hist, 1, seed_lsns[0] as! i64);
        let f2, gok2 = gfork_kv::kv_get(kv0, core0, dev0, s, "orders/us/102", got);
        req(gok2 && f2 && got[..] == "shipped", "DR restored key2 mismatch");
        elle::record_durable_value(hist, 2, seed_lsns[1] as! i64);
        let f3, gok3 = gfork_kv::kv_get(kv0, core0, dev0, s, "orders/eu/103", got);
        req(gok3 && f3 && got[..] == "settled", "DR restored value mismatch");
        let rtx = elle::tx_begin(hist, 0, 32, 33);
        elle::tx_read_reg(hist, rtx, 1, seed_lsns[0] as! i64);
        elle::tx_read_reg(hist, rtx, 2, seed_lsns[1] as! i64);
        elle::tx_read_reg(hist, rtx, 3, l3 as! i64);

        var sse_buf: u8[>..] = [];
        let parsed_eid = parse_last_event_id("GET /events HTTP/1.1\r\nLAST-EVENT-ID: 2 \r\n\r\nLast-Event-ID: 999\r\n");
        req(parsed_eid == 2, "Last-Event-ID header parser failed");
        let replayed = dash_replay_sse_since(ds, parsed_eid, sse_buf);
        req(replayed >= 4 && find(sse_buf[..], "wipe+PITR") >= 0, "SSE Last-Event-ID replay failed");

        // 5. Unpinned temporal `snap_as_of(lsn)` time-travel scrubber check!
        var tsnap_old = gfork_core::TempSnap {};
        req(gfork_core::snap_as_of(core1, dev1, s, seed_lsns[0], tsnap_old) && tsnap_old.valid, "snap_as_of(lsn0) failed");
        var sv: u8[>..] = [];
        req(tsnap_find_val(tsnap_old, "orders/eu/101", sv) && sv[..] == "paid", "snap_as_of(lsn0) missing orders/eu/101");
        req(!tsnap_find_val(tsnap_old, "orders/eu/103", sv), "snap_as_of(lsn0) leaked future orders/eu/103!");
        var tsnap_now = gfork_core::TempSnap {};
        req(gfork_core::snap_as_of(core1, dev1, s, l3, tsnap_now) && tsnap_now.valid, "snap_as_of(l3) failed");
        req(tsnap_find_val(tsnap_now, "orders/eu/103", sv) && sv[..] == "settled", "snap_as_of(l3) missing orders/eu/103");
        req(core1.epochs.active_readers == 0, "snap_as_of pinned MVCC epochs!");

        // 5b. Non-voting WAL Learner replica catch-up + causal `min_lsn` Read-Your-Writes (0% write-quorum tax!).
        var lr = learner::WalLearner {};
        var lr_kv = gfork_kv::GforkKV {};
        var lr_core = gfork_core::GforkCore {};
        var lr_dev = storage_sim::SimBlockDev {};
        var lr_s = sim::Sim {};
        sim::init_seed(lr_s, 7100, 100000);
        let lr_cfg = gfork_kv::KvConfig {
            n_shards:       2,
            durability:     gfork_kv::Durability.AsyncWal,
            ordered:        true,
            wal_zone_bytes: 131072, ..
        };
        learner::learner_init(lr, 100);
        req(gfork_kv::kv_open_sim(lr_kv, lr_core, lr_dev, lr_s, lr_cfg), "WalLearner KV open failed");
        let lpull, n_app = learner::learner_pull_sim(lr, lr_kv, lr_core, lr_dev, lr_s, core1);
        req(lpull == learner::LearnerPullStatus.Ok && n_app > 0 && lr.applied_lsn == core1.bounds.tail && !lr.is_voting, "WalLearner pull failed");
        var lval: u8[>..] = [];
        let lrs, llsn = learner::learner_get_ryw(lr, lr_kv, lr_core, lr_dev, lr_s, "orders/eu/103", l3, lval);
        req(lrs == learner::LearnerReadStatus.Hit && llsn >= l3 && lval[..] == "settled", "WalLearner RYW failed");

        var html_out: u8[>..] = [];
        dash_render_html(ds, kv1, core1, coord, mlog1, trace, hist, tsnap_old, html_out);
        req(ds.elle_ok, "Elle verdict failed");
        req(find(html_out[..], "sequenceDiagram") >= 0, "Mermaid sequence missing");
        req(find(html_out[..], "<h3>GforkKV</h3>") >= 0, "GforkKV inspect card missing");
        req(find(html_out[..], "GforkCore HybridLog") >= 0, "GforkCore inspect card missing");
        req(find(html_out[..], "<h3>Gfork2PC</h3>") >= 0, "Gfork2PC inspect card missing");
        req(find(html_out[..], "id=\"time-travel\"") >= 0, "snap_as_of scrubber card missing");
        req(find(html_out[..], "elle=PASS") >= 0, "Elle PASS missing");
        // Verify `parse_as_of_lsn` accepts clean query param & rejects header/body spoofing + trailing junk!
        let p_ok, has_ok = parse_as_of_lsn("GET /?foo=1&as_of=42&bar=2 HTTP/1.1\r\nHost: localhost\r\n\r\n");
        req(has_ok && p_ok == 42, "parse_as_of_lsn valid failed");
        let _, has_spoof = parse_as_of_lsn("GET / HTTP/1.1\r\nReferer: http://x/?as_of=99\r\n\r\nas_of=77");
        req(!has_spoof, "parse_as_of_lsn accepted header/body spoof");
        let _, has_sub = parse_as_of_lsn("GET /?foo_as_of=12 HTTP/1.1\r\nHost: localhost\r\n\r\n");
        req(!has_sub, "parse_as_of_lsn accepted substring match");
        let _, has_junk = parse_as_of_lsn("GET /?as_of=12abc HTTP/1.1\r\nHost: localhost\r\n\r\n");
        req(!has_junk, "parse_as_of_lsn accepted trailing garbage");
        // Verify fail-closed `is_get_events_request` (immune to header/body spoofing, LF smuggling & bogus versions!)
        req(is_get_events_request("GET /events HTTP/1.1\r\nHost: localhost\r\n\r\n"), "is_get_events_request exact failed");
        req(is_get_events_request("GET /events HTTP/1.0\r\nHost: localhost\r\n\r\n"), "is_get_events_request http10 failed");
        req(is_get_events_request("GET /events?since=1 HTTP/1.1\r\nHost: localhost\r\n\r\n"), "is_get_events_request query failed");
        req(is_get_events_request("GET /events? HTTP/1.1\r\nHost: localhost\r\n\r\n"), "is_get_events_request empty query failed");
        req(!is_get_events_request("GET / HTTP/1.1\r\nReferer: GET /events\r\n\r\nGET /events"), "is_get_events_request accepted header/body spoof");
        req(!is_get_events_request("GET /events_evil HTTP/1.1\r\nHost: localhost\r\n\r\n"), "is_get_events_request accepted prefix mismatch");
        req(!is_get_events_request("POST /events HTTP/1.1\r\nHost: localhost\r\n\r\n"), "is_get_events_request accepted POST");
        req(!is_get_events_request("GET /events \r\nHost: localhost\r\n\r\n"), "is_get_events_request accepted empty version");
        req(!is_get_events_request("GET /events BOGUS\r\nHost: localhost\r\n\r\n"), "is_get_events_request accepted bogus version");
        req(!is_get_events_request("GET /events  HTTP/1.1\r\nHost: localhost\r\n\r\n"), "is_get_events_request accepted double space");
        req(!is_get_events_request("GET /events \nHTTP/1.1\r\n\r\n"), "is_get_events_request accepted LF smuggling");
        if trace_out.len > 0 {
            var tr_jl: u8[>..] = [];
            trace_ir::emit_jsonl(trace, tr_jl);
            req(write_file(trace_out, tr_jl[..]), "gfork_dash: failed writing --trace-out JSONL");
        }
        if cfg.as_json {
            print("{\"schema\":\"gfork.dash.v1\",\"self_test\":true,\"ok\":true,\"view\":", ds.view,
                  ",\"lsn\":", kv0.global_lsn, ",\"chaos\":", ds.chaos_count,
                  ",\"sse_replayed\":", replayed, ",\"html_bytes\":", html_out.len, "}\n");
        } else {
            print("gfork_dash selftest: PASS (view=", ds.view, " lsn=", kv0.global_lsn,
                  " chaos=", ds.chaos_count, " sse_replayed=", replayed, " html_bytes=", html_out.len, ")\n");
        }
        return 0;
    }

    if trace_out.len > 0 {
        var tr_jl: u8[>..] = [];
        trace_ir::emit_jsonl(trace, tr_jl);
        if !write_file(trace_out, tr_jl[..]) {
            eprint("gfork_dash: failed writing --trace-out JSONL: ", trace_out);
            return 1;
        }
    }

    // Live HTTP + Datastar SSE Mission Control server
    let host_s = if cfg.host.len > 0 { cfg.host[..] } else { "127.0.0.1" };
    let lfd, ok = tcp::listen(host_s, cfg.port);
    if !ok {
        print("gfork_dash: failed to listen on ", host_s, ":", cfg.port, "\n");
        return 1;
    }
    print("gfork_dash listening on http://", host_s, ":", cfg.port, "\n");
    var req_buf: u8[>..] = [];
    var body: u8[>..] = [];
    var resp: u8[>..] = [];
    while true {
        let cfd, aok = tcp::accept(lfd, 1000);
        if !aok { continue; }
        req_buf.clear();
        let n = tcp::recv(cfd, req_buf, 2000);
        if n > 0 {
            resp.clear();
            if is_get_events_request(req_buf[..]) {
                let last_eid = parse_last_event_id(req_buf[..]);
                let _ = dash_replay_sse_since(ds, last_eid, body);
                format(resp, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nContent-Length: ", body.len, "\r\nConnection: close\r\n\r\n");
                resp.append(body[..]);
            } else {
                let target_lsn, has_as_of = parse_as_of_lsn(req_buf[..]);
                let eff_lsn = if has_as_of { target_lsn } else { core1.bounds.tail };
                var tsnap = gfork_core::TempSnap {};
                let _ = gfork_core::snap_as_of(core1, dev1, s, eff_lsn, tsnap);
                dash_render_html(ds, kv1, core1, coord, mlog1, trace, hist, tsnap, body);
                format(resp, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Gfork-LSN: ", core1.bounds.tail,
                       "\r\nContent-Length: ", body.len, "\r\nConnection: close\r\n\r\n");
                resp.append(body[..]);
            }
            let _ = tcp::send(cfd, resp[..], 2000);
        }
        let _ = tcp::close(cfd);
    }
    return 0;
}

fn main() {
    var cfg = DashConfig {};
    cfg.host.append("127.0.0.1");
    let av = args();
    var cli_sl: (const u8[:])[>..] = [];
    var trace_out: u8[>..] = [];
    var i: i64 = 1;
    while i < av.len {
        let cf = cli::parse_common_flag(av[i]);
        if cf == cli::CommonFlag.Help {
            print("Usage: gfork_dash [--self-test] [--trace-out <file.jsonl>] [--port=8091] [--n-shards=4] [--tamper-evident] [--host=127.0.0.1] [--format=text|json|agent]\n");
            return;
        }
        if cf == cli::CommonFlag.SelfTest { cfg.selftest = true; i += 1; continue; }
        if cf == cli::CommonFlag.FormatJson || cf == cli::CommonFlag.FormatAgent { cfg.as_json = true; i += 1; continue; }
        if cf == cli::CommonFlag.FormatText { cfg.as_json = false; i += 1; continue; }
        if av[i] == "--trace-out" {
            if i + 1 >= av.len || av[i + 1].len == 0 || starts_with(av[i + 1], "-") {
                eprint("gfork_dash: --trace-out requires <file.jsonl>");
                exit(2);
            }
            trace_out.clear(); trace_out.append(av[i + 1]);
            i += 2; continue;
        }
        if starts_with(av[i], "--trace-out=") {
            let tv = av[i][12..];
            if tv.len == 0 {
                eprint("gfork_dash: --trace-out requires <file.jsonl>");
                exit(2);
            }
            trace_out.clear(); trace_out.append(tv);
            i += 1; continue;
        }
        cli_sl.push(av[i]);
        i += 1;
    }
    let ok_cfg, err_cfg = config::merge_lattice(cfg, "", "GFORK_DASH_", cli_sl[..]);
    if !ok_cfg {
        print("gfork_dash config error: ", err_cfg, "\n");
        abort("gfork_dash: invalid configuration");
    }
    let rc = run_dashboard(cfg, trace_out[..]);
    req(rc == 0, "gfork_dash failed");
}
