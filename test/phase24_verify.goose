// Phase 24 verification: #if/#for/#assert/#requires, stdlib/search.goose nibble-LUTs,
// Kestrel KnownHeaders, ChunkPort, H2Req, sqlite::query_into<T>, Datastar parser,
// http_io slot-direct backend, and Fourneau server.goose <= 150 LOC gate.
import std, os, fs, search, http, sse, gzip, sqlite, http_io, test;

// 1. Phase 24.0: `#if` / `else if`, `#for`, file-scope `#assert`, `#requires`
#if TARGET_OS == "windows" {
    const P24_OS: const u8[:] = "win";
} else if TARGET_OS == "linux" {
    const P24_OS: const u8[:] = "lin";
} else {
    const P24_OS: const u8[:] = "other";
}

struct CompactSlot {
    fd:    i64,
    gen:   i64,
    flags: u32,
    #if TARGET_PTR_BITS == 64 {
        tag: u32,
    }
}
#assert sizeof<CompactSlot> == 24, "CompactSlot packed layout must be 24 bytes";

struct RowRec {
    id:    i64,
    score: f64,
    name:  u8[>..],
}

fn sum_int_fields<T>(v: const T&) -> i64
    #requires is_struct<T>, "sum_int_fields requires struct"
{
    var total: i64 = 0;
    #for <N, A, Ty> in fields<T> {
        #if is_int<Ty> { total += v.A as i64; }
    }
    return total;
}

fn main() {
    var r = test::begin();

    // 24.0: `#if` / `#for` / `#assert` / `#requires`
    let cs = CompactSlot { fd: 10, gen: 20, flags: 5, tag: 7 };
    test::check(r, "24_0_hash_comptime_syntax",
                (TARGET_OS == "windows" && P24_OS == "win") ||
                (TARGET_OS == "linux" && P24_OS == "lin") ||
                (TARGET_OS != "windows" && TARGET_OS != "linux" && P24_OS == "other"));
    test::check(r, "24_0_hash_for_and_requires", sum_int_fields(cs) == 42);

    // 24.1: `stdlib/search.goose` 2x16B `pshufb` nibble-LUT 256-byte exact equivalence
    var html_eq = true;
    var csv_eq = true;
    var hdelim_eq = true;
    var json_eq = true;
    var ctl_eq = true;
    for b in 0..256 {
        let u = b as! u8;
        let want_html = u == '&' || u == '<' || u == '>' || u == '"' || u == 39;
        let want_csv = u == ',' || u == '\r' || u == '\n' || u == '"';
        let want_hd = u == '\r' || u == '\n' || u == ':';
        let want_json = b < 32 || u == '"' || u == '\\';
        let want_ctl = b < 32 || u == ':' || b == 127;
        if search::lut_has(search::LUT_HTML, u) != want_html { html_eq = false; }
        if search::lut_has(search::LUT_CSV, u) != want_csv { csv_eq = false; }
        if search::lut_has(search::LUT_HTTP_DELIM, u) != want_hd { hdelim_eq = false; }
        if search::lut_has(search::LUT_JSON_ESC, u) != want_json { json_eq = false; }
        if search::lut_has(search::LUT_HTTP_CTL, u) != want_ctl { ctl_eq = false; }
    }
    let hay = "0123456789abcdef0123456789abcdef<tag>tail";
    test::check(r, "24_1_search_nibble_lut_256_exact",
                html_eq && csv_eq && hdelim_eq && json_eq && ctl_eq &&
                search::find_any(search::LUT_HTML, hay) == 32 &&
                search::find_any(search::LUT_HTML, "0123456789abcdef0123456789abcdef") == -1);

    // 24.2: Kestrel `KnownHeaders` bitmask (0 `r.hdrs` pushes for standard headers!)
    let raw_req = "GET /catalog?x=1 HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\nAccept-Encoding: br, gzip\r\nCookie: sid=abc\r\nX-Custom: hi\r\n\r\n";
    var req = http::Req { .. };
    let consumed = http::parse_request(raw_req, req);
    test::check(r, "24_2_known_headers_zero_push_fast_path",
                consumed == raw_req.len &&
                req.hdrs.len == 1 &&
                http::req_has_header(req, http::KH_HOST) &&
                http::req_known_header(raw_req, req, http::KH_HOST) == "example.com" &&
                http::req_header(raw_req, req, "Host") == "example.com" &&
                http::req_header(raw_req, req, "Cookie") == "sid=abc" &&
                http::req_header(raw_req, req, "X-Custom") == "hi" &&
                http::accepts_gzip(raw_req, req));

    // 24.3: Single-pass zero-copy `linear http::ChunkPort` + `end_response` pairs LUT
    var cb: u8[>..] = [];
    let cp = http::begin_chunk(cb);
    cb.append("hello world!");
    http::end_chunk(cp, cb);
    let cp_empty = http::begin_chunk(cb);
    http::end_chunk(cp_empty, cb);
    var rb: u8[>..] = [];
    let bp = http::begin_response(http::open_response(1), rb, 200, "text/html; charset=utf-8", true);
    rb.append("<h1>ok</h1>");
    http::end_response(bp, rb);
    test::check(r, "24_3_chunk_port_and_body_port_pairs",
                cb[..] == "0000000c\r\nhello world!\r\n" &&
                find(rb[..], "Content-Length:         11\r\n") >= 0 &&
                find(rb[..], "<h1>ok</h1>") >= 0);

    // 24.4: Single-pass `http::H2Req` + static HPACK response prefixes + missing pseudo-header rejection
    var htab = http::HpackTable { .. };
    var enc: u8[>..] = [];
    http::hpack_encode_request(enc, "POST", "/echo?a=1");
    var h2r = http::H2Req { .. };
    let h2ok = http::hpack_decode_req(htab, enc[..], h2r);
    var h2bad = http::H2Req { .. };
    var only_meth: u8[1] = [0x82];
    let h2missing = http::hpack_decode_req(htab, only_meth[..], h2bad);
    var hresp: u8[>..] = [];
    http::hpack_encode_response(hresp, 200, "text/plain", 13);
    test::check(r, "24_4_h2_req_and_static_hpack_prefix",
                h2ok && !h2missing &&
                http::h2_req_method(h2r) == "POST" &&
                http::h2_req_path(h2r) == "/echo" &&
                http::h2_req_query(h2r) == "a=1" &&
                hresp.len > 14 && hresp[0] == 0x88);

    // 24.5: Datastar query parser (including nested-quote & truncated JSON) + byte-exact 988-byte SSE stream
    var qsc: u8[>..] = [];
    let c1, ok1 = sse::datastar_parse_count("datastar=%7B%22count%22%3A41%7D", qsc);
    let c2, ok2 = sse::datastar_parse_count("x=1&datastar=%7B+%22count%22%3A+7%2C+%22other%22%3Atrue%7D", qsc);
    let c3, ok3 = sse::datastar_parse_count("datastar=%7B%22meta%22%3A%7B%22a%22%3A%22%7D%22%7D%2C%22count%22%3A19%7D", qsc);
    let _, bad1 = sse::datastar_parse_count("datastar=%7B%22count%22%3A-1%7D", qsc);
    let _, bad2 = sse::datastar_parse_count("datastar=%7B%22count%22%3A1.5%7D", qsc);
    let _, bad3 = sse::datastar_parse_count("datastar=%7B%22count%22%3A41", qsc);
    let _, bad4 = sse::datastar_parse_count("datastar=%7B%22count%22%3A1%2C%22x%22%3A%5B1", qsc);
    var sse_raw: u8[>..] = [];
    sse::datastar_write_dragrace_stream(sse_raw, c1 + 1, false);
    var sse_ch: u8[>..] = [];
    sse::datastar_write_dragrace_stream(sse_ch, c1 + 1, true);
    test::check(r, "24_5_datastar_parse_and_dragrace_sse_988b",
                ok1 && c1 == 41 && ok2 && c2 == 7 && ok3 && c3 == 19 &&
                !bad1 && !bad2 && !bad3 && !bad4 &&
                sse_raw.len == 988 &&
                find(sse_raw[..], "data: signals {\"count\":42}\n\n") >= 0 &&
                find(sse_raw[..], "<li>Event 8 of 8</li>\n\n") >= 0 &&
                sse::DATASTAR_LOG_EVENTS.len == 856 && sse::DATASTAR_LOG_EVENTS_CHUNKED.len == 863 &&
                find(sse_ch[..], "358\r\nevent: datastar-patch-elements") >= 0);

    // 24.6: `sqlite::query_into<T>` with `#for <N, A, Ty> in fields<T>` + `stmt_reset` + empty-text non-NULL
    let db = sqlite::open(":memory:");
    assert(db != 0);
    assert(sqlite::exec(db, "CREATE TABLE t (id INTEGER, score REAL, name TEXT NOT NULL) STRICT;"));
    assert(sqlite::exec(db, "INSERT INTO t VALUES (7, 3.5, 'goose'), (9, 4.25, 'fourneau');"));
    let ins_empty = sqlite::prepare(db, "INSERT INTO t VALUES (11, 0.0, ?1)");
    var empty_s: u8[>..] = [];
    let bind_empty_ok = sqlite::bind_text_static(ins_empty, 1, empty_s[..]) && sqlite::step(ins_empty) >= 0;
    sqlite::stmt_reset(ins_empty);
    let st = sqlite::prepare(db, "SELECT id, score, name FROM t ORDER BY id");
    var row1 = RowRec { id: 0, score: 0.0, name: [] };
    var row2 = RowRec { id: 0, score: 0.0, name: [] };
    var row3 = RowRec { id: 0, score: 0.0, name: [] };
    let qok1 = sqlite::query_into(st, row1);
    let qok2 = sqlite::query_into(st, row2);
    let qok3 = sqlite::query_into(st, row3);
    let qok_eof = sqlite::query_into(st, row3);
    sqlite::stmt_reset(st);
    var row1b = RowRec { id: 0, score: 0.0, name: [] };
    let qok4 = sqlite::query_into(st, row1b);
    sqlite::close(db);
    test::check(r, "24_6_sqlite_query_into_and_stmt_reset",
                bind_empty_ok && qok1 && qok2 && qok3 && !qok_eof && qok4 &&
                row1.id == 7 && row1.score == 3.5 && row1.name[..] == "goose" &&
                row2.id == 9 && row2.name[..] == "fourneau" &&
                row3.id == 11 && row3.name.len == 0 &&
                row1b.id == 7 && row1b.name[..] == "goose");

    // 24.7: `http_io` loop backend probe (io_uring/epoll on Linux, WSAPoll on Windows)
    let lp = http_io::loop_new(64);
    let bname = http_io::backend_name(lp);
    http_io::loop_free(lp);
    test::check(r, "24_7_http_io_backend_active",
                lp > 0 && (find(bname, "iouring") >= 0 || find(bname, "epoll") >= 0 || find(bname, "wsapoll") >= 0));

    // 24.8: Gate check: `bench/fourneau/server.goose` <= 150 lines!
    let srv_src, srv_ok = read_file("bench/fourneau/server.goose");
    var srv_lines: i64 = 0;
    for b in srv_src { if b == '\n' { srv_lines += 1; } }
    test::check(r, "24_8_server_goose_under_150_loc",
                srv_ok && srv_lines > 50 && srv_lines <= 150,
                str("lines=", srv_lines));

    if test::finish(r, "phase24") != 0 { exit(1); }
}
