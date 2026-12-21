// Stage 43E Verification Suite: `43E-0` (`CP-128..132`, `CP-135`, `CP-140`, `CP-214..217`)
// + MEVE Core (`BitPackedSoA`, `#mono` Elias-Fano, 40-field `SplitSoA`, `DT_FIELD_ACCESS`,
// USL beta auto-throttling, `tools/sympathy.goose`).
import std, os, math, time, comptime, vsimd, swar, binary, bits, zstd, gzip, regex, search, json, http, http_client, csv,
       parquet, arrow_ipc, ilp, sse, cap, law, spec, prof, sim, storage_sim, gfork_core, gfork_kv, gfork_columns,
       pgwire, checks;
import gfork_pack from "../packages/gfork_pack";
import gfork_crdt.gfork_crdt, gfork_cluster.gfork_wire, gfork_opt.gfork_opt, gfork_evolve.smoothe;

// ---- Baked scanners (`CP-217`) ----
#insert #run emit(search::bake_teddy("baked_scan_kw", ["ERROR", "FATAL", "PANIC", "ALERT"]));
#insert #run emit(regex::bake("baked_iso_date", "[0-9]{4}-[0-9]{2}-[0-9]{2}"));
#insert #run emit(regex::bake("baked_lit_word", "GFORK_MEVE"));
#insert #run emit(regex::bake("baked_alt_words", "alpha|beta|gamma|delta"));
#insert #run emit(regex::bake("baked_empty_anchor", "^$"));
#insert #run {
    var d_out: u8[>..] = [];
    let _ = emit_static_dispatch(d_out, "baked_cmd_swar", ["GET", "SET", "DEL"], false);
    let _ = emit_static_dispatch(d_out, "baked_nul_keys", ["a\0b", "cd"], false);
    emit(d_out[..]);
};

// ---- Z3-Invariant `BitPackedSoA` (`MetricRow`) ----
sealed struct MetricRow invariant self.status <= 15 &&
                                  self.region <= 255 &&
                                  self.tier <= 3 &&
                                  self.price >= 100 && self.price <= 355 {
    status: u32 = 0,
    region: u32 = 0,
    tier:   u32 = 0,
    price:  u32 = 100,
}
#insert #run gfork_pack::emit_bitpacked_soa("MetricRow");

// Uncompressed `soa struct` baseline for 10M-row RAM & speed comparison.
soa struct UncompMetricRow {
    status: u32 = 0,
    region: u32 = 0,
    tier:   u32 = 0,
    price:  u32 = 100,
}

// Non-linear, unsatisfiable, and block-scoped invariants MUST fail closed to full 32-bit width!
sealed struct NonLinRow invariant self.x * self.x <= 100 || self.y <= 5 {
    x: u32 = 0,
    y: u32 = 0,
}
#insert #run gfork_pack::emit_bitpacked_soa("NonLinRow");

sealed struct UnsatRow invariant self.x >= 10 && self.x == 5 {
    x: u32 = 0,
}
#insert #run gfork_pack::emit_bitpacked_soa("UnsatRow");

sealed struct CondInvRow invariant { if self.flag == 1 { self.x <= 7 } else { true } } {
    flag: u32 = 0,
    x:    u32 = 0,
}
#insert #run gfork_pack::emit_bitpacked_soa("CondInvRow");

sealed struct WideIntPackedRow invariant self.a <= 15 && self.b >= 0 && self.b <= 15 {
    a: u64 = 0,
    b: i64 = 0,
}
#insert #run gfork_pack::emit_bitpacked_soa("WideIntPackedRow");

// ---- 40-Field `#record`-style `SplitSoA` (20 hot + 20 `#cold`, lifting 32-field `soa struct` cap!) ----
struct WideRecord40 {
    h0:  i64 = 0, h1:  i64 = 0, h2:  i64 = 0, h3:  i64 = 0, h4:  i64 = 0,
    h5:  i64 = 0, h6:  i64 = 0, h7:  i64 = 0, h8:  i64 = 0, h9:  i64 = 0,
    h10: i32 = 0, h11: i32 = 0, h12: i32 = 0, h13: i32 = 0, h14: i32 = 0,
    h15: i32 = 0, h16: i32 = 0, h17: i32 = 0, h18: i32 = 0, h19: i32 = 0,
    #cold c0:  i64 = 0, #cold c1:  i64 = 0, #cold c2:  i64 = 0, #cold c3:  i64 = 0, #cold c4:  i64 = 0,
    #cold c5:  i64 = 0, #cold c6:  i64 = 0, #cold c7:  i64 = 0, #cold c8:  i64 = 0, #cold c9:  i64 = 0,
    #cold c10: i32 = 0, #cold c11: i32 = 0, #cold c12: i32 = 0, #cold c13: i32 = 0, #cold c14: i32 = 0,
    #cold c15: i32 = 0, #cold c16: i32 = 0, #cold c17: i32 = 0, #cold c18: i32 = 0, #cold c19: i32 = 0,
}
#insert #run gfork_pack::emit_split_soa("WideRecord40");

fn hot_sum_wide(hot: const WideRecord40HotSlab&) -> i64 {
    var acc: i64 = 0;
    for i in 0..hot.len { acc += hot.h0[i] + hot.h1[i] + hot.h19[i]; }
    return acc;
}
#check #run gfork_pack::check_split_soa("hot_");
#check #run gfork_pack::check_sympathy(64, false);

// ---- Verdi `@spec::refines` auto-ensures commuting diagram (`CP-140b`) ----
struct CounterAbs { v: i64 = 0 }
struct CounterImpl { a: i64 = 0, b: i64 = 0 }
pure fn counter_view(c: CounterImpl) -> CounterAbs { return CounterAbs { v: c.a + c.b }; }
pure fn counter_abs_inc(s: CounterAbs) -> CounterAbs { return CounterAbs { v: s.v + 1 }; }

@spec::refines("counter_abs_inc", "counter_view")
pure fn counter_impl_inc(c: CounterImpl) -> CounterImpl {
    return CounterImpl { a: c.a + 1, b: c.b };
}
#check #run spec::check_annotations();

// ---- Acyclic actor topology check (`CP-135c`) ----
struct PingMsg { v: i64 = 0 }
@actor
thread_fn worker_echo(reply_tid: i64) {
    var m = PingMsg {};
    var got = false;
    while !got {
        let p, ok = mpoll<PingMsg>();
        if ok { m = p; got = true; }
    }
    let _ = mput(reply_tid, m.v + 41);
}
#check #run checks::actor_topology();

// ---- CSV / JSON / Parquet / Arrow structs (`CP-132`, `CP-216`) ----
struct CsvOrder {
    id:     i64         = 0,
    symbol: const u8[:] = "",
    price:  f64         = 0.0,
    active: bool        = false,
}

root struct JsonCfg {
    host: u8[>..] = [],
    port: i64     = 0,
    tls:  bool    = false,
}

soa struct TradeRow {
    id:    i64  = 0,
    qty:   i32  = 0,
    price: f64  = 0.0,
    buy:   bool = false,
}

root struct TradeCols {
    id:    i64[>..]  = [],
    qty:   i32[>..]  = [],
    price: f64[>..]  = [],
    buy:   bool[>..] = [],
}

soa struct UnsignedTradeRow {
    uid: u32 = 0,
    ts:  u64 = 0,
}

root struct UnsignedTradeCols {
    uid: u32[>..] = [],
    ts:  u64[>..] = [],
}

var g_pass: i64 = 0;
var g_fail: i64 = 0;
fn check(name: const u8[:], ok: bool) {
    if ok { print("PASS: ", name); g_pass += 1; }
    else  { print("FAIL: ", name); g_fail += 1; }
}

fn test_cp128_copy_from_vsimd_swar() -> bool {
    var xs: u64[16] = [0; 16];
    for i in 0..16 { xs[i] = (i + 1) as! u64 * 100; }
    var ys: u64[16] = [0; 16];
    copy_from(ys[..], xs[..]);
    for i in 0..16 { if ys[i] != xs[i] { return false; } }
    // Overlapping memmove correctness
    copy_from(xs[2..14], xs[0..12]);
    if xs[2] != 100 || xs[13] != 1200 { return false; }

    var a: f32[32] = [0.0; 32];
    var b: f32[32] = [0.0; 32];
    var ref_dot: f64 = 0.0;
    var ref_nsq: f64 = 0.0;
    for i in 0..32 {
        a[i] = (i + 1) * 0.5;
        b[i] = (32 - i) * 0.25;
        ref_dot += (a[i] as f64) * b[i];
        ref_nsq += (a[i] as f64) * a[i];
    }
    let d = vsimd::dot_f32(a[..], b[..]);
    let nsq = vsimd::norm_sq_f32(a[..]);
    if abs(d - ref_dot) > 1e-3 || abs(nsq - ref_nsq) > 1e-3 { return false; }

    var buf64: u8[64] = ['x'; 64];
    buf64[3] = ','; buf64[17] = '\n'; buf64[63] = ',';
    let mp = vsimd::mask64_pair(buf64[..], 0, ',', '\n');
    if mp != (((1 as u64) << 3) | ((1 as u64) << 17) | ((1 as u64) << 63)) { return false; }

    let h1 = swar::hash_ascii_lower("Content-Type: Application/JSON");
    let h2 = swar::hash_ascii_lower("content-type: application/json");
    let h3 = swar::hash_ascii_lower("content-type: text/plain");
    return h1 == h2 && h1 != h3;
}

fn test_cp129_130_131_132_sympathy() -> bool {
    // CP-129a: SimdBTree16 lookup & range
    var bt = gfork_kv::SimdBTree16 {};
    gfork_kv::bt16_init(bt);
    for i in 0..200 {
        let k = ((i * 37) % 200) + 1;
        gfork_kv::bt16_insert(bt, k, k * 10);
    }
    for i in 1..201 {
        let v, ok = gfork_kv::bt16_get(bt, i);
        if !ok || v != i * 10 { print("  FAIL sub: bt16_get i=", i); return false; }
    }
    var rks: i64[>..] = [];
    var rvs: i64[>..] = [];
    gfork_kv::bt16_range(bt, 50, 75, 100, false, rks, rvs);
    if rks.len != 26 || rks[0] != 50 || rks[25] != 75 { print("  FAIL sub: bt16_range len=", rks.len); return false; }

    // CP-129b: gfork_crdt `simd fn` + cloud_len == 0 in-place fast path
    var ga = gfork_crdt::GCounter {};
    var gb = gfork_crdt::GCounter {};
    var gd = gfork_crdt::GCounter {};
    let _ = gfork_crdt::gcounter_inc(ga, 0, 5, gd);
    let _ = gfork_crdt::gcounter_inc(gb, 1, 7, gd);
    let _ = gfork_crdt::gcounter_inc(gb, 0, 9, gd);
    gfork_crdt::gcounter_join(ga, gb);
    if gfork_crdt::gcounter_value(ga) != 16 { print("  FAIL sub: gcounter"); return false; }

    // CP-129d: bits radix_sort_u64 + bf16_encode/decode
    var keys: u64[>..] = [];
    for i in 0..512 { keys.push(((i * 2654435761) & 0xFFFF) as! u64 + 1); }
    var bf = bits::BinaryFuse16 {};
    if !bits::bf16_build(bf, keys[..]) { print("  FAIL sub: bf16_build"); return false; }
    var enc: u8[>..] = [];
    bits::bf16_encode(bf, enc);
    var bf2 = bits::BinaryFuse16 {};
    var bf_pos: i64 = 0;
    if !bits::bf16_decode(enc[..], bf_pos, bf2) { print("  FAIL sub: bf16_decode"); return false; }
    for k in keys { if !bits::bf16_contains(bf2, k) { print("  FAIL sub: bf16_contains"); return false; } }

    // CP-130: Zstd + Gzip `.rodata` roundtrips + ZstdWorkspace reuse
    var payload: u8[>..] = [];
    for i in 0..4096 { payload.push(((i * 7 + (i >> 4)) & 63) as! u8 + 'A'); }
    var zws = zstd::ZstdWorkspace { .. };
    var zcomp: u8[>..] = [];
    var zdec: u8[>..] = [];
    zstd::compress_with(zws, payload[..], zcomp);
    if !zstd::decompress(zcomp[..], zdec) || zdec[..] != payload[..] { print("  FAIL sub: zstd"); return false; }
    var gcomp: u8[>..] = [];
    var gdec: u8[>..] = [];
    gzip::compress(payload[..], gcomp);
    if !gzip::decompress(gcomp[..], gdec) || gdec[..] != payload[..] { print("  FAIL sub: gzip"); return false; }

    // CP-131: RESP SWAR switch & 0-alloc RespScratch pipeline
    if gfork_wire::resp_cmd_id("SET") != 0 ||
       gfork_wire::resp_cmd_id("PING") != 3 ||
       gfork_wire::resp_cmd_id("GET") != 6 ||
       gfork_wire::resp_cmd_id("get") != 6 ||
       gfork_wire::resp_cmd_id("GET\0") != -1 ||
       baked_cmd_swar("GET") != 0 ||
       baked_cmd_swar("GET\0") != -1 ||
       baked_nul_keys("a\0b") != 0 ||
       baked_nul_keys("a\0c") != -1 ||
       gfork_wire::resp_cmd_id("MGET") != 22 ||
       gfork_wire::resp_cmd_id("UNKNOWN") != -1 { print("  FAIL sub: resp_cmd_id"); return false; }
    var sm = sim::Sim { .. };
    sim::init_seed(sm, 43, 50000);
    var dev = storage_sim::SimBlockDev { .. };
    var core = gfork_core::GforkCore { .. };
    var kv = gfork_kv::GforkKV { .. };
    if !gfork_kv::kv_open_sim(kv, core, dev, sm, gfork_kv::KvConfig { .. }) { print("  FAIL sub: kv_open_sim"); return false; }
    var rsc = gfork_wire::RespScratch {};
    var resp_out: u8[>..] = [];
    var rver: i64 = 2;
    let req = "*3\r\n$3\r\nSET\r\n$2\r\nk1\r\n$2\r\nv1\r\n*2\r\n$3\r\nGET\r\n$2\r\nk1\r\n";
    let used, closed = gfork_wire::dispatch_resp_pipeline_ver_with(kv, core, dev, sm, req, rver, 1000, resp_out, rsc);
    if closed || used != req.len || resp_out[..] != "+OK\r\n$2\r\nv1\r\n" {
        print("  FAIL sub: resp used=", used, " closed=", closed, " out=", resp_out[..]);
        return false;
    }

    // CP-132: json::decode<T> fast path & error-path exactness
    var jcfg = JsonCfg {};
    let jok, _ = json::decode<JsonCfg>("{\"host\":\"127.0.0.1\",\"port\":8080,\"tls\":true}", jcfg);
    if !jok || jcfg.host[..] != "127.0.0.1" || jcfg.port != 8080 || !jcfg.tls { print("  FAIL sub: json ok"); return false; }
    var jbad = JsonCfg {};
    let jok2, jerr2 = json::decode<JsonCfg>("{\"host\":\"x\",\"port\":\"bad\",\"tls\":true}", jbad);
    if jok2 || find_bytes(jerr2[..], "$.port") < 0 { print("  FAIL sub: json err=", jerr2[..]); return false; }

    return true;
}

fn test_cp214_216_217_projections_and_bakers() -> bool {
    // CP-214: binary::append_hex + ilp::RollingSetFixed<64>
    var hx: u8[>..] = [];
    let raw4: u8[4] = [0xDE, 0xAD, 0xBE, 0xEF];
    binary::append_hex(hx, raw4[..]);
    if hx[..] != "deadbeef" { return false; }
    var rsf = ilp::RollingSetFixed<64> { .. };
    ilp::rolling_fixed_init(rsf, 60, time::MonoNs { ns: 100 });
    if !ilp::rolling_fixed_insert(rsf, 42, time::MonoNs { ns: 100 }) { return false; }
    if ilp::rolling_fixed_insert(rsf, 42, time::MonoNs { ns: 110 }) { return false; }
    if !ilp::rolling_fixed_insert(rsf, 42, time::MonoNs { ns: 250 }) { return false; }

    // CP-217: HPACK 128B `.rodata` PtrHash verified for all 52 unique RFC 7541 header names!
    for idx in 1..62 {
        let nm, _ = http::hpack_static_entry(idx);
        let got = http::hpack_static_index(nm);
        if got <= 0 { return false; }
        let gnm, _ = http::hpack_static_entry(got);
        if gnm != nm { return false; }
    }
    if http::hpack_static_index("x-custom-not-static") != 0 { return false; }

    // CP-216: csv::decode_rows<T>
    let csv_in = "id,symbol,price,active\n101,AAPL,192.5,true\n102,\"GOOG\",178.25,false\n";
    var cnt: i64 = 0;
    var sum_id: i64 = 0;
    var sum_px: f64 = 0.0;
    let err_off = csv::decode_rows<CsvOrder>(csv_in, ',', true) { r =>
        cnt += 1;
        sum_id += r.id;
        sum_px += r.price;
    };
    if err_off != -1 || cnt != 2 || sum_id != 203 || abs(sum_px - 370.75) > 1e-6 { return false; }
    // Quoted extra column containing `\n` & `""` must skip cleanly; invalid bool must fail closed!
    let csv_extra = "id,symbol,price,active,extra\n1,A,1.5,true,\"line1\n\"\"quoted\"\"\nline2\"\n2,B,2.5,false,ok\n";
    var ecnt: i64 = 0;
    let e_off = csv::decode_rows<CsvOrder>(csv_extra, ',', true) { _ => ecnt += 1; };
    if e_off != -1 || ecnt != 2 { return false; }
    let csv_bad_bool = "id,symbol,price,active\n1,A,1.5,maybe\n";
    let bb_off = csv::decode_rows<CsvOrder>(csv_bad_bool, ',', true) { _ => {}; };
    if bb_off < 0 { return false; }

    // CP-216: parquet::write_soa & write_cols + arrow_ipc::write_soa_file & write_cols_stream (incl. u32/u64!)
    var urows: UnsignedTradeRow[>..] = [];
    var ucols = UnsignedTradeCols {};
    for i in 0..16 {
        let ur = UnsignedTradeRow { uid: (1000 + i) as! u32, ts: (1000000 + i) as! u64 };
        urows.push(ur);
        ucols.uid.push(ur.uid); ucols.ts.push(ur.ts);
    }
    let pq_usoa = parquet::write_soa(urows, false);
    var upt1 = gfork_columns::Table {};
    if !parquet::read_table(pq_usoa[..], upt1) || upt1.total_rows != 16 { return false; }
    let pq_ucols = parquet::write_cols(ucols, false);
    var upt2 = gfork_columns::Table {};
    if !parquet::read_table(pq_ucols[..], upt2) || upt2.total_rows != 16 { return false; }
    var rows: TradeRow[>..] = [];
    var cols = TradeCols {};
    for i in 0..64 {
        let r = TradeRow { id: 1000 + i, qty: (i * 3) as! i32, price: 10.5 + i * 0.25, buy: (i & 1) == 0 };
        rows.push(r);
        cols.id.push(r.id); cols.qty.push(r.qty); cols.price.push(r.price); cols.buy.push(r.buy);
    }
    let pq_soa = parquet::write_soa(rows, true);
    var pt1 = gfork_columns::Table {};
    if !parquet::read_table(pq_soa[..], pt1) || pt1.total_rows != 64 || pt1.schema.len != 4 { return false; }

    let pq_cols = parquet::write_cols(cols, true);
    var pt2 = gfork_columns::Table {};
    if !parquet::read_table(pq_cols[..], pt2) || pt2.total_rows != 64 || pt2.schema.len != 4 { return false; }

    let ar_soa = arrow_ipc::write_soa_file(rows, false);
    var at1 = gfork_columns::Table {};
    if !arrow_ipc::read_file(ar_soa[..], at1) || at1.total_rows != 64 || at1.schema.len != 4 { return false; }

    let ar_cols = arrow_ipc::write_cols_stream(cols, false);
    var at2 = gfork_columns::Table {};
    if !arrow_ipc::read_stream(ar_cols[..], at2) || at2.total_rows != 64 || at2.schema.len != 4 { return false; }

    // CP-217: Baked Teddy & Baked Regex bit-exact vs runtime engines
    let hay = "2026-12-21 INFO boot ok; 2027-01-15 FATAL GFORK_MEVE gamma hit";
    let tp, tpid = baked_scan_kw(hay, 0);
    let rt = search::teddy_build(["ERROR", "FATAL", "PANIC", "ALERT"]);
    let rtp, rtpid = search::teddy_find_ref(rt, hay, 0);
    if tp != rtp || tpid != rtpid || tp < 0 { return false; }

    let ds, de = baked_iso_date_find(hay, 0);
    var pat_buf: u8[>..] = [];
    pat_buf.append("[0-9]{4}-[0-9]{2}-[0-9]{2}");
    let rx_iso = regex::compile(pat_buf[..]);
    var hay_mut: u8[>..] = [];
    hay_mut.append(hay);
    let rds, rde = regex::find(rx_iso, hay_mut[..]);
    if ds != rds || de != rde || hay[ds..de] != "2026-12-21" { return false; }
    if !baked_iso_date_is_match(hay) || baked_iso_date_is_match("no-date-here") { return false; }

    let ls, le = baked_lit_word_find(hay, 0);
    if ls < 0 || hay[ls..le] != "GFORK_MEVE" { return false; }
    let as0, ae0 = baked_alt_words_find(hay, 0);
    if as0 < 0 || hay[as0..ae0] != "gamma" { return false; }
    let es0, ee0 = baked_empty_anchor_find("", 0);
    if es0 != 0 || ee0 != 0 || baked_empty_anchor_is_match("x") { return false; }

    // CP-216: pgwire::collect_query_rows_with zero-copy `const for` decoding over PG wire frames
    var pgc = pgwire::PgConn { open: true };
    // Append 'T' (4 cols), 'D' (101, "AAPL", 192.5, "t"), 'D' (102, "GOOG", 178.25, "f"), 'Z' (ReadyForQuery)
    pgc.rx.push('T'); binary::write_u32be(pgc.rx, 6); binary::write_u16be(pgc.rx, 4);
    // DataRow 1
    var dr1: u8[>..] = [];
    binary::write_u16be(dr1, 4);
    binary::write_u32be(dr1, 3); dr1.append("101");
    binary::write_u32be(dr1, 4); dr1.append("AAPL");
    binary::write_u32be(dr1, 5); dr1.append("192.5");
    binary::write_u32be(dr1, 1); dr1.append("t");
    pgc.rx.push('D'); binary::write_u32be(pgc.rx, (dr1.len + 4) as! u32); pgc.rx.append(dr1[..]);
    // DataRow 2
    var dr2: u8[>..] = [];
    binary::write_u16be(dr2, 4);
    binary::write_u32be(dr2, 3); dr2.append("102");
    binary::write_u32be(dr2, 4); dr2.append("GOOG");
    binary::write_u32be(dr2, 6); dr2.append("178.25");
    binary::write_u32be(dr2, 1); dr2.append("f");
    pgc.rx.push('D'); binary::write_u32be(pgc.rx, (dr2.len + 4) as! u32); pgc.rx.append(dr2[..]);
    // ReadyForQuery 'Z'
    pgc.rx.push('Z'); binary::write_u32be(pgc.rx, 5); pgc.rx.push('I');
    var nt = pgwire::NoTls {};
    var pg_sum_id: i64 = 0;
    var pg_sum_px: f64 = 0.0;
    var pg_act: i64 = 0;
    let pg_n, pg_ok = pgwire::collect_query_rows_with<CsvOrder>(pgc, nt) { r =>
        pg_sum_id += r.id;
        pg_sum_px += r.price;
        if r.active { pg_act += 1; }
    };
    if !pg_ok || pg_n != 2 || pg_sum_id != 203 || abs(pg_sum_px - 370.75) > 1e-6 || pg_act != 1 { return false; }

    // Regression: pgwire NULL (`-1`) keeps default, invalid bool fails closed, col mismatch fails closed!
    var pgc_null = pgwire::PgConn { open: true };
    pgc_null.rx.push('T'); binary::write_u32be(pgc_null.rx, 6); binary::write_u16be(pgc_null.rx, 4);
    var drn: u8[>..] = [];
    binary::write_u16be(drn, 4);
    binary::write_u32be(drn, 0xFFFFFFFF); // NULL id -> 0
    binary::write_u32be(drn, 0xFFFFFFFF); // NULL symbol -> ""
    binary::write_u32be(drn, 0xFFFFFFFF); // NULL price -> 0.0
    binary::write_u32be(drn, 0xFFFFFFFF); // NULL active -> false
    pgc_null.rx.push('D'); binary::write_u32be(pgc_null.rx, (drn.len + 4) as! u32); pgc_null.rx.append(drn[..]);
    pgc_null.rx.push('Z'); binary::write_u32be(pgc_null.rx, 5); pgc_null.rx.push('I');
    var null_ok = false;
    let pgn2, pgok2 = pgwire::collect_query_rows_with<CsvOrder>(pgc_null, nt) { r =>
        if r.id == 0 && r.symbol.len == 0 && r.price == 0.0 && !r.active { null_ok = true; }
    };
    if !pgok2 || pgn2 != 1 || !null_ok { return false; }

    var pgc_badb = pgwire::PgConn { open: true };
    var drb: u8[>..] = [];
    binary::write_u16be(drb, 4);
    binary::write_u32be(drb, 1); drb.append("1");
    binary::write_u32be(drb, 1); drb.append("A");
    binary::write_u32be(drb, 1); drb.append("1");
    binary::write_u32be(drb, 5); drb.append("maybe");
    pgc_badb.rx.push('D'); binary::write_u32be(pgc_badb.rx, (drb.len + 4) as! u32); pgc_badb.rx.append(drb[..]);
    pgc_badb.rx.push('Z'); binary::write_u32be(pgc_badb.rx, 5); pgc_badb.rx.push('I');
    let _, pgok_bb = pgwire::collect_query_rows_with<CsvOrder>(pgc_badb, nt) { _ => {}; };
    if pgok_bb || find_bytes(pgc_badb.last_err[..], "malformed") < 0 { return false; }

    var pgc_mis = pgwire::PgConn { open: true };
    pgc_mis.rx.push('T'); binary::write_u32be(pgc_mis.rx, 6); binary::write_u16be(pgc_mis.rx, 3);
    pgc_mis.rx.push('Z'); binary::write_u32be(pgc_mis.rx, 5); pgc_mis.rx.push('I');
    let _, pgok_mis = pgwire::collect_query_rows_with<CsvOrder>(pgc_mis, nt) { _ => {}; };
    if pgok_mis || find_bytes(pgc_mis.last_err[..], "RowDescription") < 0 { return false; }

    // Regression: cap::resolve_path rejects NTFS ADS (`:`) & Windows trailing dot/space
    var cap_rc = cap::root();
    var cap_root = cap::Fs {};
    cap::sub_fs(cap_rc, "test", false, cap_root);
    var cap_out: u8[>..] = [];
    if cap::resolve_path(cap_root, "file.txt:$DATA", cap_out) { return false; }
    if TARGET_OS == "windows" {
        if cap::resolve_path(cap_root, "file.", cap_out) { return false; }
        if cap::resolve_path(cap_root, "file ", cap_out) { return false; }
    }

    // Regression: http_client must NOT fold `Content\rLength` into `Content-Length`!
    var fi = http_client::FramingInfo {};
    var ferr: u8[>..] = [];
    let smuggle = "HTTP/1.1 200 OK\r\nContent\rLength: 0\r\n\r\n";
    let got_hdr = http_client::inspect_response_headers(smuggle, "GET", 1048576, fi, ferr);
    if !got_hdr || fi.has_cl { return false; }

    return true;
}

fn test_cp135_cp140_pony_coq_pack() -> bool {
    // CP-135a: os::build_shared + gfork_core/sse/gfork_crdt shared builders
    let sp, ok_sp = build_shared<u8>(16) { pb => page_write_bytes(pb, 0, "0123456789abcdef") };
    defer shared_release(sp);
    if !ok_sp || shared_view(sp) != "0123456789abcdef" { return false; }
    let cr_sp, ok_cr = gfork_crdt::freeze_delta_shared(1, 0, 7, "delta-body");
    defer shared_release(cr_sp);
    if !ok_cr || shared_bytes(cr_sp) != 22 { return false; }

    // CP-135b: WorkerRef<M> typed actor send/recv
    let w = worker_from_tid<PingMsg>(thread_spawn(worker_echo, worker_id()));
    if !worker_send(w, PingMsg { v: 1 }) { return false; }
    let ans = mget<i64>();
    worker_wait(w);
    if ans != 42 { return false; }

    // CP-140a: Exhaustive finite-domain reflection (`check_all_u8`, `check_all_u16`, `check_all_u8_pair`)
    let ok8, _ = law::check_all_u8("bitpack_u8_rt") { x =>
        var v: u32[1] = [x as u32];
        var pc = gfork_pack::PackedU32Col {};
        gfork_pack::packed_u32_build(v[..], 0, 8, pc) && gfork_pack::packed_u32_get(pc, 0) == (x as u32)
    };
    if !ok8 { return false; }
    let ok16, _ = law::check_all_u16("u16_roundtrip") { x =>
        let lo = (x & 0xFF) as u16;
        let hi = (x >> 8) as u16;
        ((hi << 8) | lo) == x
    };
    if !ok16 { return false; }
    let okp, _ = law::check_all_u8_pair("u8_add_comm") { a, b => (a as u32) + (b as u32) == (b as u32) + (a as u32) };
    if !okp { return false; }

    // CP-140b: Verdi commuting diagram at runtime too
    let ci = CounterImpl { a: 3, b: 4 };
    if counter_view(counter_impl_inc(ci)).v != counter_abs_inc(counter_view(ci)).v { return false; }

    // CP-140c: SmoothE `NUM_EGRAPH_OPS == 23`
    if gfork_evolve::NUM_EGRAPH_OPS != 23 { return false; }
    return true;
}

fn test_meve_bitpacked_soa_10m() -> bool {
    // 1. Verify inferred bitwidths & non-linear fail-closed
    if MetricRowPackedSoA_bw_status() != 4 || MetricRowPackedSoA_bw_region() != 8 ||
       MetricRowPackedSoA_bw_tier() != 2 || MetricRowPackedSoA_bw_price() != 8 { return false; }
    if NonLinRowPackedSoA_bw_x() != 32 || NonLinRowPackedSoA_bw_y() != 32 { return false; }
    if UnsatRowPackedSoA_bw_x() != 32 || CondInvRowPackedSoA_bw_x() != 32 { return false; }
    // Regression: `_build` on packed u64/i64 must fail closed (not truncate via `as! u32`) and reset `out.len = 0`!
    let bad_u64: WideIntPackedRow[1] = [WideIntPackedRow { a: 0x100000005, b: 1 }];
    var wp = WideIntPackedRowPackedSoA {};
    if WideIntPackedRowPackedSoA_build(bad_u64[..], wp) || wp.len != 0 { return false; }
    let bad_i64: WideIntPackedRow[1] = [WideIntPackedRow { a: 1, b: -1 }];
    if WideIntPackedRowPackedSoA_build(bad_i64[..], wp) || wp.len != 0 { return false; }
    let ok_wide: WideIntPackedRow[1] = [WideIntPackedRow { a: 7, b: 9 }];
    if !WideIntPackedRowPackedSoA_build(ok_wide[..], wp) || wp.len != 1 { return false; }

    // 2. 10,000,000-row RAM cut (`>= 3.0x`) & compressed-domain scan speedup (`>= 2.5x`) vs `soa struct`
    let N: i64 = 10000000;
    var uncomp: UncompMetricRow[>..] = [];
    uncomp.resize(N, UncompMetricRow {});
    var s_vals: u32[>..] = [];
    var r_vals: u32[>..] = [];
    var t_vals: u32[>..] = [];
    var p_vals: u32[>..] = [];
    s_vals.resize(N, 0);
    r_vals.resize(N, 0);
    t_vals.resize(N, 0);
    p_vals.resize(N, 0);
    for i in 0..N {
        let st = ((i * 7) & 15) as! u32;
        let rg = ((i * 13) & 255) as! u32;
        let tr = (i & 3) as! u32;
        let pr = (100 + ((i * 29) & 255)) as! u32;
        uncomp[i] = UncompMetricRow { status: st, region: rg, tier: tr, price: pr };
        s_vals[i] = st;
        r_vals[i] = rg;
        t_vals[i] = tr;
        p_vals[i] = pr;
    }
    var packed = MetricRowPackedSoA {};
    if !MetricRowPackedSoA_pack_status(packed, s_vals[..]) { return false; }
    if !MetricRowPackedSoA_pack_region(packed, r_vals[..]) { return false; }
    if !MetricRowPackedSoA_pack_tier(packed, t_vals[..]) { return false; }
    if !MetricRowPackedSoA_pack_price(packed, p_vals[..]) { return false; }

    let uncomp_bytes = N * 16; // 4 x u32 = 160 MB
    let packed_bytes = MetricRowPackedSoA_ram_bytes(packed);
    let ram_cut = (uncomp_bytes as f64) / packed_bytes;

    // Spot-check O(1) random access parity
    for k in 0..1000 {
        let idx = (k * 9973) % N;
        if MetricRowPackedSoA_get_status(packed, idx) != uncomp[idx].status ||
           MetricRowPackedSoA_get_region(packed, idx) != uncomp[idx].region ||
           MetricRowPackedSoA_get_tier(packed, idx) != uncomp[idx].tier ||
           MetricRowPackedSoA_get_price(packed, idx) != uncomp[idx].price {
            return false;
        }
    }

    // Measure uncompressed `soa struct` scan vs AVX2 compressed-domain `BitPackedSoA` scan (best of 5)!
    var best_uncomp_ns: i64 = 9223372036854775807;
    var best_packed_ns: i64 = 9223372036854775807;
    var ref_eq: i64 = 0;
    var pk_eq: i64 = 0;
    var ref_rng: i64 = 0;
    var pk_rng: i64 = 0;
    for _ in 0..5 {
        let t0 = clock_ns();
        var c_eq: i64 = 0;
        var c_rg: i64 = 0;
        for i in 0..N {
            if uncomp[i].status == 7 { c_eq += 1; }
            let pv = uncomp[i].price;
            if pv >= 150 && pv <= 210 { c_rg += 1; }
        }
        let dt = clock_ns() - t0;
        ref_eq = prof::black_box(c_eq);
        ref_rng = prof::black_box(c_rg);
        if dt < best_uncomp_ns { best_uncomp_ns = dt; }

        let p0 = clock_ns();
        let pe = MetricRowPackedSoA_count_eq_status(packed, 7);
        let pr = MetricRowPackedSoA_count_range_price(packed, 150, 210);
        let pdt = clock_ns() - p0;
        pk_eq = prof::black_box(pe);
        pk_rng = prof::black_box(pr);
        if pdt < best_packed_ns { best_packed_ns = pdt; }
    }
    let pk_min = MetricRowPackedSoA_count_eq_status(packed, 0);
    let pk_max = MetricRowPackedSoA_count_eq_status(packed, 15);
    let speedup = (best_uncomp_ns as f64) / max(1, best_packed_ns);
    let pk_brows = (2.0 * N) / max(1, best_packed_ns);
    print("  [MEVE BitPackedSoA 10M] ram_cut=", ram_cut, "x (", uncomp_bytes / 1048576, " MiB -> ",
          packed_bytes / 1048576, " MiB) speedup=", speedup, "x (", pk_brows, " B rows/s)");
    return pk_eq == ref_eq && pk_rng == ref_rng && pk_min == N / 16 && pk_max == N / 16 && ram_cut >= 3.0 && speedup >= 2.5;
}

fn test_meve_elias_fano() -> bool {
    let N: i64 = 262144;
    var offs: u64[>..] = [];
    offs.resize(N, 0);
    var acc: u64 = 1000;
    for i in 0..N {
        acc += ((i * 17 + 3) & 15) as! u64;
        offs[i] = acc;
    }
    var ef = gfork_pack::EliasFano {};
    if !gfork_pack::ef_build(offs[..], ef) { return false; }

    // Non-monotonic input MUST fail closed!
    let bad: u64[3] = [10, 20, 15];
    var ef_bad = gfork_pack::EliasFano {};
    if gfork_pack::ef_build(bad[..], ef_bad) { return false; }

    let raw_bytes = N * 8;
    let ef_bytes = gfork_pack::ef_ram_bytes(ef);
    let ram_cut = (raw_bytes as f64) / ef_bytes;
    print("  [MEVE Elias-Fano 256K CSR] ram_cut=", ram_cut, "x (", gfork_pack::ef_bits_per_entry(ef), " bits/entry)");
    if ram_cut < 2.5 { return false; }

    for i in 0..N {
        if gfork_pack::ef_get(ef, i) != offs[i] { return false; }
    }
    // Verify `ef_next_geq`
    let idx0, v0 = gfork_pack::ef_next_geq(ef, offs[0] - 5);
    if idx0 != 0 || v0 != offs[0] { return false; }
    let idxm, vm = gfork_pack::ef_next_geq(ef, offs[123456]);
    if idxm != 123456 || vm != offs[123456] { return false; }
    let idx_hi, _ = gfork_pack::ef_next_geq(ef, offs[N - 1] + 1);
    if idx_hi != -1 { return false; }

    // Edge-case regressions: empty, singleton, and >512 duplicate cluster `ef_next_geq`!
    var ef_empty = gfork_pack::EliasFano {};
    let empty_u: u64[>..] = [];
    if !gfork_pack::ef_build(empty_u[..], ef_empty) { return false; }
    let ei, _ = gfork_pack::ef_next_geq(ef_empty, 0);
    if ei != -1 { return false; }

    let single_u: u64[1] = [42];
    var ef_single = gfork_pack::EliasFano {};
    if !gfork_pack::ef_build(single_u[..], ef_single) || gfork_pack::ef_get(ef_single, 0) != 42 { return false; }
    let si, sv = gfork_pack::ef_next_geq(ef_single, 42);
    if si != 0 || sv != 42 { return false; }

    var dup_u: u64[>..] = [];
    for _ in 0..700 { dup_u.push(500); }
    for i in 0..64 { dup_u.push(501 + (i as! u64)); }
    var ef_dup = gfork_pack::EliasFano {};
    if !gfork_pack::ef_build(dup_u[..], ef_dup) { return false; }
    let di0, dv0 = gfork_pack::ef_next_geq(ef_dup, 500);
    let di1, dv1 = gfork_pack::ef_next_geq(ef_dup, 501);
    if di0 != 0 || dv0 != 500 || di1 != 700 || dv1 != 501 { return false; }
    return true;
}

fn test_meve_split_soa_40_fields() -> bool {
    if WideRecord40SplitSoA_hot_field_count() != 20 || WideRecord40SplitSoA_cold_field_count() != 20 {
        return false;
    }
    var hot = WideRecord40HotSlab {};
    var cold = WideRecord40ColdSlab {};
    for i in 0..256 {
        let r = WideRecord40 {
            h0: i, h1: i * 2, h19: (i * 3) as! i32,
            c0: i * 100, c19: (i * 7) as! i32, ..
        };
        WideRecord40SplitSoA_push(hot, cold, r);
    }
    let got = WideRecord40SplitSoA_get(hot, cold, 123);
    if got.h0 != 123 || got.h1 != 246 || got.h19 != 369 || got.c0 != 12300 || got.c19 != 861 { return false; }
    let s = hot_sum_wide(hot);
    var expected: i64 = 0;
    for i in 0..256 { expected += i + i * 2 + i * 3; }
    return s == expected && WideRecord40SplitSoA_hot_bytes(hot) > 0 && WideRecord40SplitSoA_cold_bytes(cold) > 0;
}

fn test_meve_usl_beta_throttle() -> bool {
    // Retrograde scaling curve peaking at N* ~ 4 (alpha = 0.05, beta = 0.06 => sqrt(0.95/0.06) = 3.98)
    let ns: f64[5] = [1.0, 2.0, 4.0, 8.0, 16.0];
    var ts: f64[5] = [0.0; 5];
    for i in 0..5 {
        let n = ns[i];
        ts[i] = (1000.0 * n) / (1.0 + 0.05 * (n - 1.0) + 0.06 * n * (n - 1.0));
    }
    var ctrl = gfork_opt::safety_ctrl_init(gfork_opt::RuntimeKnobs { par_max_workers: 16, .. }, 10.0, 2, 0.05);
    let tok = gfork_opt::issue_actuation_token(1);
    let fit, proposed = gfork_opt::safety_ctrl_apply_usl(ctrl, ns[..], ts[..], 16, tok);
    if !fit.ok || !fit.retrograde || !proposed { return false; }
    let capped = gfork_opt::safety_ctrl_read(ctrl).par_max_workers;
    if capped < 3 || capped > 4 { return false; }
    // Verify `safety_ctrl_par_map` executes cleanly under the capped worker count!
    var out_slots: i64[16] = [0; 16];
    let nw_used = gfork_opt::safety_ctrl_par_map<i64>(ctrl, 1000, out_slots[..]) { lo, hi =>
        var acc: i64 = 0;
        for j in lo..hi { acc += j; }
        acc
    };
    if nw_used < 1 || nw_used > capped { return false; }
    var total: i64 = 0;
    for wi in 0..nw_used { total += out_slots[wi]; }
    if total != (999 * 1000) / 2 { return false; }
    // Trigger SLA breach -> verify instant `<3 ns` AtomicSnap rollback to `par_max_workers = 16`!
    let res = gfork_opt::safety_ctrl_observe(ctrl, 50.0, 5.0, 4);
    if res != -1 || gfork_opt::safety_ctrl_read(ctrl).par_max_workers != 16 { return false; }
    // Regression: huge `n_peak` (>= 2^63) must clamp to `hw` without float-to-int UB!
    let huge_fit = prof::UslFit { ok: true, retrograde: true, n_peak: 1.0e30, .. };
    if gfork_opt::usl_optimal_workers(huge_fit, 16) != 16 { return false; }
    return true;
}

fn main() {
    let t0 = clock_ns();
    check("cp128_copy_from_vsimd_swar", test_cp128_copy_from_vsimd_swar());
    check("cp129_130_131_132_sympathy", test_cp129_130_131_132_sympathy());
    check("cp214_216_217_projections_and_bakers", test_cp214_216_217_projections_and_bakers());
    check("cp135_cp140_pony_coq_pack", test_cp135_cp140_pony_coq_pack());
    check("meve_bitpacked_soa_10m_ram_and_speed", test_meve_bitpacked_soa_10m());
    check("meve_elias_fano_csr_ram_and_queries", test_meve_elias_fano());
    check("meve_split_soa_40_fields_and_dt_field_access", test_meve_split_soa_40_fields());
    check("meve_usl_beta_auto_throttle_and_rollback", test_meve_usl_beta_throttle());
    let ms = (clock_ns() - t0) / 1000000;
    print("\nphase43e_verify summary: ", g_pass, "/", g_pass + g_fail, " passed (", ms, " ms)");
    if g_fail > 0 { exit(1); }
}
