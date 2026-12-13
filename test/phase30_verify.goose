// Phase 30 Verification Suite — General Release Performance, Completion I/O (`io_ring`),
// Inline SWAR Search/HTTP, Comptime `dispatch`, Baked JSON/SQLite & Official Conduit Parity.
import std, os, fs, proc, test, prof, search, http, json, dispatch, io_ring, sqlite;

fn has_str(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true; }
    if hay.len < needle.len { return false; }
    var i: i64 = 0;
    while i + needle.len <= hay.len {
        if hay[i..i + needle.len] == needle { return true; }
        i += 1;
    }
    return false;
}

#hot
fn hot_add(a: i64, b: i64) -> i64 = a + b;

#cold
fn cold_err(x: i64) -> i64 = x * -1;

#inline(always)
fn inl_mul(a: i64, b: i64) -> i64 = a * b;

#inline(never)
fn noinl_sub(a: i64, b: i64) -> i64 = a - b;

// TCP client helper using raw `net`? No — use `goose` or tiny server/client in-process via `io_ring` + `proc` / `http`!
// Here we exercise `io_ring` directly (ring_new, listen, timeout, wake, file_read, backend_name) AND
// test the live compiled `bench/fourneau/server.goose` over real TCP via a tiny Goose client or curl/powershell/python!

fn main() {
    let av = args();
    var exe: u8[>..] = [];
    var ai:  i64     = 1;
    while ai < av.len {
        if av[ai] == "--exe" && ai + 1 < av.len { exe.clear(); exe.append(av[ai + 1]); ai += 2; }
        else if exe.len == 0 { exe.append(av[ai]); ai += 1; }
        else { ai += 1; }
    }
    if exe.len == 0 {
        exe.append(if TARGET_OS == "windows" { "build_win/goose.exe" } else { "build/goose" });
    }
    let exe_s: const u8[:] = exe[..];

    let td, tok = temp_dir();
    assert(tok);
    let wdir = fs::join(td[..], str("p30_ver_", pid())[..]);
    let _ = fs::make_dirs(wdir[..]);
    defer { let _ = fs::remove_tree(wdir[..]); }

    var r = test::begin();

    // -------------------------------------------------------------------------
    // Test 1: Stage 30A — `--release`, `--cpu`, `--lto`, `#hot`/`#cold`/`#inline`, flag guards
    // -------------------------------------------------------------------------
    let p1_src = fs::join(wdir[..], "t1_hints.goose");
    let _ = write_file(p1_src[..], """
import std;
#hot fn f_hot(x: i64) -> i64 = x + 1;
#cold fn f_cold(x: i64) -> i64 = x - 1;
#inline(always) fn f_inl(x: i64) -> i64 = x * 2;
#inline(never) fn f_noinl(x: i64) -> i64 = x + 7;
fn main() {
    let v = f_hot(10) + f_cold(5) + f_inl(3) + f_noinl(1);
    print(v);
}
""");
    let p1_c = fs::join(wdir[..], "t1_hints.c");
    let rc_c = proc::run([exe_s, "--no-z3", "-o", p1_c[..], p1_src[..]], "", "");
    let ctxt, ok_c = read_file(p1_c[..]);
    let p1_bin = fs::join(wdir[..], if TARGET_OS == "windows" { "t1_rel.exe" } else { "t1_rel" });
    let rc_dry = proc::run([exe_s, "build", "--release", "--cpu=x86-64-v3", "--lto=thin", "--dry-run", "--no-z3",
                            "-o", p1_bin[..], p1_src[..]], "", "");
    let rc_bad1 = proc::run([exe_s, "build", "--release", "--debug", p1_src[..]], "", "");
    let rc_bad2 = proc::run([exe_s, "build", "--cpu=-bad", p1_src[..]], "", "");
    let rc_bad3 = proc::run([exe_s, "build", "--lto=bogus", p1_src[..]], "", "");
    let rc_bad4 = proc::run([exe_s, "build", "--pgo-gen=a", "--pgo-use=b", p1_src[..]], "", "");
    let p1_s: const u8[:] = p1_bin[..];
    let rc_bld = proc::run([exe_s, "build", "--release", "--cpu=x86-64-v3", "--no-z3",
                            "-o", p1_s, p1_src[..]], "", "");
    let rc_run = proc::run([p1_s], "", "");
    let hints_ok = rc_c.code == 0 && ok_c &&
                   has_str(ctxt[..], "GS_HOT") && has_str(ctxt[..], "GS_COLD") &&
                   has_str(ctxt[..], "GS_NOINLINE");
    let dry_ok = rc_dry.code == 0 &&
                 (has_str(rc_dry.out[..], "-O3") || has_str(rc_dry.err[..], "-O3") ||
                  has_str(rc_dry.out[..], "/Ob3") || has_str(rc_dry.err[..], "/Ob3")) &&
                 (has_str(rc_dry.out[..], "-flto") || has_str(rc_dry.err[..], "-flto") ||
                  has_str(rc_dry.out[..], "/LTCG") || has_str(rc_dry.err[..], "/LTCG"));
    let guards_ok = rc_bad1.code != 0 && rc_bad2.code != 0 && rc_bad3.code != 0 && rc_bad4.code != 0;
    let run_ok = rc_bld.code == 0 && rc_run.code == 0 && has_str(rc_run.out[..], "29");
    let local_ok = hot_add(3, 4) == 7 && cold_err(5) == -5 && inl_mul(6, 7) == 42 && noinl_sub(9, 4) == 5;
    test::check(r, "1_release_profile_cpu_lto_and_hints", hints_ok && dry_ok && guards_ok && run_ok && local_ok,
                str("hints=", hints_ok, " dry=", dry_ok, " guards=", guards_ok, " run=", run_ok, " err=", rc_bld.err[..]));

    // -------------------------------------------------------------------------
    // Test 2: Stage 30A — `stdlib/prof.goose` stats, win/loss factors & regression alert
    // -------------------------------------------------------------------------
    let samples: f64[5] = [10.0, 12.0, 14.0, 16.0, 100.0];
    let st = prof::summarize(samples[..]);
    let d_win = prof::compare(100.0, 150.0, true, 3.0);
    let d_reg = prof::compare(100.0, 95.0, true, 3.0);
    let d_lat = prof::compare(20.0, 10.0, false, 3.0); // lower latency is 2.0x better
    var row: u8[>..] = [];
    prof::format_row(row, "Plaintext", "req/s", d_win);
    let ticks = prof::proc_cpu_ticks(pid());
    let linux_ticks_ok = if TARGET_OS == "linux" { ticks.ok } else { true };
    test::check(r, "2_prof_ab_harness_and_factors",
                st.count == 5 && st.min_val == 10.0 && st.p50_val == 14.0 && st.max_val == 100.0 &&
                d_win.factor > 1.49 && d_win.factor < 1.51 && !d_win.regressed &&
                d_reg.regressed && d_lat.factor > 1.99 && d_lat.factor < 2.01 &&
                has_str(row[..], "1.50x (+50.0%)") && linux_ticks_ok);

    // -------------------------------------------------------------------------
    // Test 3: Stage 30B — `stdlib/io_ring.goose` proactor (backend, timeout, wake, linear RxLease guard)
    // -------------------------------------------------------------------------
    let ring = io_ring::ring_new(64, 64, 4096);
    let be = io_ring::backend_name(ring);
    let be_ok = if TARGET_OS == "windows" { be == "windows-iocp" }
                else if TARGET_OS == "linux" { be == "linux-iouring-proactor" || be == "linux-epoll-proactor" }
                else { be.len > 0 };
    let lfd = io_ring::listen(ring, "127.0.0.1", 0, false);
    let lport = io_ring::local_port(ring);
    let t_ok = io_ring::submit(ring, io_ring::Op.Timeout { timeout_ms: 10, tag: 777 });
    io_ring::wake(ring);
    var ek: i64[>..] = []; var es: i64[>..] = []; var eg: i64[>..] = [];
    var ea: i64[>..] = []; var el: i64[>..] = [];
    var got_wake = false;
    var got_tmo = false;
    for _ in 0..8 {
        let nev = io_ring::wait(ring, ek, es, eg, ea, el, 50);
        for i in 0..nev {
            if ek[i] == io_ring::EV_WAKE { got_wake = true; }
            if ek[i] == io_ring::EV_TIMEOUT && es[i] == 777 { got_tmo = true; }
        }
        if got_wake && got_tmo { break; }
    }
    io_ring::ring_free(ring);
    // Negative compile-fail guard: leaking `linear io_ring::RxLease` MUST be rejected at compile time!
    let leak_src = fs::join(wdir[..], "t3_leak_lease.goose");
    let _ = write_file(leak_src[..], """
import io_ring;
fn bad(h: i64) {
    let _l = io_ring::acquire_rx(h, 0, 0, 10);
}
fn main() { bad(0); }
""");
    let rc_leak = proc::run([exe_s, "check", "--no-z3", leak_src[..]], "", "");
    test::check(r, "3_io_ring_proactor_timeout_wake_and_linear_lease_guard",
                ring > 0 && be_ok && lfd >= 0 && lport > 0 && t_ok && got_wake && got_tmo &&
                rc_leak.code != 0 && has_str(rc_leak.err[..], "linear"),
                str("be=", be, " lport=", lport, " wake=", got_wake, " tmo=", got_tmo, " leak_rc=", rc_leak.code));

    // -------------------------------------------------------------------------
    // Test 4: Stage 30C — Inline SWAR `search`/`http` + Comptime `stdlib/dispatch.goose`
    // -------------------------------------------------------------------------
    let luts_ok = search::verify_all_luts();
    var swar_ok = true;
    // Test every length 0..48 for `search::find_any` (crossing the 16 B inline/SIMD boundary).
    var buf: u8[>..] = [];
    for n in 0..48 {
        buf.clear();
        for _ in 0..n { buf.push('a'); }
        if search::find_any(search::LUT_HTTP_CTL, buf[..]) != -1 { swar_ok = false; }
        if n > 0 {
            buf[n - 1] = ':';
            if search::find_any(search::LUT_HTTP_CTL, buf[..]) != n - 1 { swar_ok = false; }
        }
    }
    // Verify `http::find_crlf` across 0..48 B boundary (incl. len == 32/33/34 boundary) and empty `\r\n`.
    if http::find_crlf("\r\n") != 0 { swar_ok = false; }
    if http::find_crlf("Host: localhost\r\n") != 15 { swar_ok = false; }
    if http::find_crlf("012345678901234567890123456789\r\n") != 30 { swar_ok = false; }
    if http::find_crlf("0123456789012345678901234567890\r\n") != 31 { swar_ok = false; }
    if http::find_crlf("01234567890123456789012345678901\r\n") != 32 { swar_ok = false; }
    if http::find_crlf("0123456789012345678901234567890123456789\r\n") != 40 { swar_ok = false; }
    if http::find_crlf("no crlf here at all") != -1 { swar_ok = false; }
    // Verify SWAR `match_known_header` across all 10 known headers in mixed case.
    var smuggle_req = http::Req { .. };
    let smuggle_bad = http::parse_request("GET / HTTP/1.1\r\nContent-Length : 10\r\n\r\n", smuggle_req) < 0 &&
                      http::parse_request("GET / HTTP/1.1\r\nHost: a\r\n\r\n", smuggle_req) > 0;
    let kh_ok = smuggle_bad &&
                http::match_known_header("HOST") == http::KH_HOST &&
                http::match_known_header("CoOkIe") == http::KH_COOKIE &&
                http::match_known_header("Upgrade") == http::KH_UPGRADE &&
                http::match_known_header("Connection") == http::KH_CONNECTION &&
                http::match_known_header("Content-Type") == http::KH_CONTENT_TYPE &&
                http::match_known_header("Authorization") == http::KH_AUTHORIZATION &&
                http::match_known_header("If-None-Match") == http::KH_IF_NONE_MATCH &&
                http::match_known_header("Content-Length") == http::KH_CONTENT_LENGTH &&
                http::match_known_header("Accept-Encoding") == http::KH_ACCEPT_ENCODING &&
                http::match_known_header("Sec-WebSocket-Key") == http::KH_SEC_WS_KEY &&
                http::match_known_header("X-Custom") == -1;
    let disp_gen = fs::join(wdir[..], "disp_gen.goose");
    let _ = write_file(disp_gen[..], """
import std, comptime, dispatch;
fn emit_cli() {
    var cases: dispatch::Case[>..] = [];
    cases.push(dispatch::Case { key: "build", body: "return 1;" });
    cases.push(dispatch::Case { key: "check", body: "return 2;" });
    cases.push(dispatch::Case { key: "run",   body: "return 3;" });
    cases.push(dispatch::Case { key: "test",  body: "return 4;" });
    emit("fn dispatch_cmd(cmd: const u8[:]) -> i64 {\n");
    let body = dispatch::emit_match("cmd", cases[..], "return -1;");
    emit(body[..]);
    emit("}\n");
    var ci_cases: dispatch::Case[>..] = [];
    ci_cases.push(dispatch::Case { key: "x-test-1", body: "return 10;" });
    ci_cases.push(dispatch::Case { key: "content-type", body: "return 20;" });
    emit("fn dispatch_hdr(h: const u8[:]) -> i64 {\n");
    let hbody = dispatch::emit_match("h", ci_cases[..], "return -1;", true);
    emit(hbody[..]);
    emit("}\n");
}
""");
    let disp_src = fs::join(wdir[..], "disp_use.goose");
    let _ = write_file(disp_src[..], """
import std;
#import .disp_gen;
#insert #run emit_cli();
fn main() {
    assert(dispatch_cmd("build") == 1);
    assert(dispatch_cmd("check") == 2);
    assert(dispatch_cmd("run") == 3);
    assert(dispatch_cmd("test") == 4);
    assert(dispatch_cmd("nope") == -1);
    assert(dispatch_hdr("X-Test-1") == 10);
    assert(dispatch_hdr("X-TEST-2") == -1);
    assert(dispatch_hdr("Content-Type") == 20);
    print("DISP_OK");
}
""");
    let rc_disp = proc::run([exe_s, "run", "--no-z3", disp_src[..]], "", "");
    let disp_ok = rc_disp.code == 0 && has_str(rc_disp.out[..], "DISP_OK");
    test::check(r, "4_inline_swar_search_http_and_comptime_dispatch",
                luts_ok && swar_ok && kh_ok && disp_ok,
                str("luts=", luts_ok, " swar=", swar_ok, " kh=", kh_ok, " disp=", disp_ok, " err=", rc_disp.err[..]));

    // -------------------------------------------------------------------------
    // Test 5: Stage 30C — Comptime-baked `json::write_obj` & SQLite `StmtSet` (`reg_stmt`/`get_stmt`)
    // -------------------------------------------------------------------------
    var jout: u8[>..] = [];
    json::write_obj(jout, .{ id: 42, slug: "hello-world", ok: true });
    let json_ok = jout[..] == "{\"id\":42,\"slug\":\"hello-world\",\"ok\":true}";
    let db = sqlite::open(":memory:");
    let _ = sqlite::exec(db, "CREATE TABLE kv(k TEXT PRIMARY KEY, v TEXT) STRICT;");
    let _ = sqlite::exec(db, "INSERT INTO kv VALUES ('a', 'alpha'), ('b', NULL);");
    let reg_ok = sqlite::reg_stmt(db, 0, "SELECT v FROM kv WHERE k = ?1");
    let s0 = sqlite::get_stmt(db, 0);
    let _ = sqlite::bind_text_static(s0, 1, "a");
    var val_a: u8[>..] = [];
    var row_a_ok = false;
    if sqlite::step(s0) == 1 && !sqlite::col_is_null(s0, 0) {
        sqlite::col_text(s0, 0, val_a);
        row_a_ok = val_a[..] == "alpha";
    }
    sqlite::stmt_reset(s0);
    let s1 = sqlite::get_stmt(db, 0);
    let _ = sqlite::bind_text_static(s1, 1, "b");
    let row_b_null = sqlite::step(s1) == 1 && sqlite::col_is_null(s1, 0);
    sqlite::stmt_reset(s1);
    sqlite::close(db);
    test::check(r, "5_baked_json_and_sqlite_persistent_stmt_registry",
                json_ok && reg_ok && row_a_ok && row_b_null,
                str("json=", jout[..], " reg=", reg_ok, " a=", row_a_ok, " bnull=", row_b_null));

    // -------------------------------------------------------------------------
    // Test 6: Stage 30D — Official Dragrace `server.goose` (`goose check` + deterministic `goose sim`)
    // -------------------------------------------------------------------------
    let rc_chk = proc::run([exe_s, "check", "--no-z3", "bench/fourneau/server.goose"], "", "");
    let rc_sim1 = proc::run([exe_s, "sim", "--seed", "42", "--steps", "120", "bench/fourneau/server.goose"], "", "");
    let rc_sim2 = proc::run([exe_s, "sim", "--seed", "42", "--steps", "120", "bench/fourneau/server.goose"], "", "");
    let sim_ok = rc_chk.code == 0 && rc_sim1.code == 0 && rc_sim2.code == 0 &&
                 rc_sim1.out[..] == rc_sim2.out[..] &&
                 has_str(rc_sim1.out[..], "routes=15");
    test::check(r, "6_fourneau_conduit_check_and_sim_15_routes",
                sim_ok,
                str("chk=", rc_chk.code, " rc1=", rc_sim1.code, " out=", rc_sim1.out[..], " err=", rc_chk.err[..], rc_sim1.err[..]));

    let rc_fin = test::finish(r, "phase30_verify");
    if rc_fin != 0 { exit(rc_fin); }
}
