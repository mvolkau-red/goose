// Stage 53B: Thin InfluxDB Line Protocol Bridge (`packages/gfork_bridge/influx.goose`, ~80 LOC, 0 new stdlib!).
// Parses `measurement[,tag1=v1,...] field1=123i,field2=4.5 [timestamp_ns]` lines and writes
// ordered time-series keys `ts:<measurement>:<tags>:<field>:<ts_be64>` into `GforkKV` in one WAL batch!
namespace influx_bridge;

import std, binary, sim, gfork_core, gfork_kv;

struct InfluxLine {
    meas_off:   i64  = 0, meas_len:   i64 = 0,
    tags_off:   i64  = 0, tags_len:   i64 = 0,
    fields_off: i64  = 0, fields_len: i64 = 0,
    ts_ns:      i64  = 0,
    has_ts:     bool = false,
}

// Parses one InfluxDB Line Protocol line (rejects empty lines/comments/missing measurement or fields).
fn parse_line(line: const u8[:], out: InfluxLine&) -> bool {
    out = InfluxLine {};
    var s: i64 = 0;
    var e = line.len;
    while e > s && (line[e - 1] == '\r' || line[e - 1] == '\n' || line[e - 1] == ' ' || line[e - 1] == '\t') { e -= 1; }
    while s < e && (line[s] == ' ' || line[s] == '\t') { s += 1; }
    if s >= e || line[s] == '#' { return false; }

    // 1. Measurement[,tags] until unescaped space.
    var p = s;
    var comma: i64 = -1;
    while p < e && line[p] != ' ' {
        if line[p] == ',' && comma < 0 { comma = p; }
        p += 1;
    }
    if p >= e || p == s { return false; }
    if comma >= 0 {
        if comma == s { return false; }
        out.meas_off = s; out.meas_len = comma - s;
        out.tags_off = comma + 1; out.tags_len = p - (comma + 1);
    } else {
        out.meas_off = s; out.meas_len = p - s;
    }
    while p < e && line[p] == ' ' { p += 1; }
    if p >= e { return false; }

    // 2. Field set (quote-aware scan until unescaped space or end-of-line).
    let f_start = p;
    var in_q = false;
    while p < e {
        let b = line[p];
        if b == '\\' && in_q && p + 1 < e { p += 2; continue; }
        if b == '"' { in_q = !in_q; p += 1; continue; }
        if b == ' ' && !in_q { break; }
        p += 1;
    }
    if in_q || p == f_start { return false; }
    out.fields_off = f_start; out.fields_len = p - f_start;

    // 3. Optional integer timestamp in ns.
    while p < e && line[p] == ' ' { p += 1; }
    if p < e {
        let ts, ok_t = parse_int(line[p..e]);
        if !ok_t || ts < 0 { return false; }
        out.ts_ns = ts;
        out.has_ts = true;
    }
    return true;
}

// Ingests a newline-delimited Influx Line Protocol payload into `GforkKV` in one atomic WAL batch!
// Returns `(points_written, lsn, ok)`.
fn ingest_batch<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                   payload: const u8[:], default_ts_ns: i64 = 0) -> i64, u64, bool {
    if default_ts_ns < 0 { return 0, kv.global_lsn, false; }
    var batch = gfork_kv::KvBatch {};
    var pos: i64 = 0;
    var pts: i64 = 0;
    var last_lsn = kv.global_lsn;
    var kbuf: u8[>..] = [];
    var ln = InfluxLine {};
    while pos < payload.len {
        var nl = pos;
        while nl < payload.len && payload[nl] != '\n' { nl += 1; }
        let line = payload[pos..nl];
        pos = if nl < payload.len { nl + 1 } else { payload.len };
        var ts0: i64 = 0;
        var te0 = line.len;
        while te0 > ts0 && (line[te0 - 1] == '\r' || line[te0 - 1] == '\n' || line[te0 - 1] == ' ' || line[te0 - 1] == '\t') { te0 -= 1; }
        while ts0 < te0 && (line[ts0] == ' ' || line[ts0] == '\t') { ts0 += 1; }
        if ts0 >= te0 || line[ts0] == '#' { continue; }
        if !parse_line(line, ln) { return 0, kv.global_lsn, false; }
        let meas = line[ln.meas_off..ln.meas_off + ln.meas_len];
        let tags = line[ln.tags_off..ln.tags_off + ln.tags_len];
        let flds = line[ln.fields_off..ln.fields_off + ln.fields_len];
        let ts = if ln.has_ts { ln.ts_ns } else { default_ts_ns };
        var fp: i64 = 0;
        var line_pts: i64 = 0;
        while fp < flds.len {
            var fe = fp;
            var iq = false;
            while fe < flds.len {
                if flds[fe] == '\\' && iq && fe + 1 < flds.len { fe += 2; continue; }
                if flds[fe] == '"' { iq = !iq; fe += 1; continue; }
                if flds[fe] == ',' && !iq { break; }
                fe += 1;
            }
            let eq = find_byte(flds[fp..fe], '=');
            if eq <= 0 || fp + eq + 1 >= fe { return 0, kv.global_lsn, false; }
            let fnm = flds[fp..fp + eq];
            let fvl = flds[fp + eq + 1..fe];
            kbuf.clear();
            kbuf.append("ts:"); kbuf.append(meas); kbuf.push(':');
            if tags.len > 0 { kbuf.append(tags); kbuf.push(':'); }
            kbuf.append(fnm); kbuf.push(':');
            gfork_kv::tuple_append_u64(kbuf, ts as! u64);
            gfork_kv::batch_put(batch, kbuf[..], fvl);
            pts += 1;
            line_pts += 1;
            if batch.ops.len >= gfork_core::WORKER_RING_CAP {
                let lsn_c, ok_c = gfork_kv::kv_batch_commit(kv, core, dev, s, batch);
                if !ok_c { return 0, kv.global_lsn, false; }
                last_lsn = lsn_c;
                batch.ops.clear();
                batch.buf.clear();
            }
            fp = if fe < flds.len { fe + 1 } else { flds.len };
        }
        if line_pts == 0 { return 0, kv.global_lsn, false; }
    }
    if batch.ops.len > 0 {
        let lsn, ok = gfork_kv::kv_batch_commit(kv, core, dev, s, batch);
        if !ok { return 0, kv.global_lsn, false; }
        last_lsn = lsn;
    }
    return pts, last_lsn, true;
}
