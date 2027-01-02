// Phase 35 / Stage 35C Track 1 Verification Suite (`test/phase35c_track1_verify.goose`):
//   1. `io_ring` v2: 65,536 slots, 2 KiB `rx_buf_size`, `rx_bufs == 256` net-buffer regression,
//      `set_skb_clamp`, `active_slots`, pooled 4 MiB TX slab reuse over live loopback keep-alive,
//      & `DirectIoRing` pre-registered 4 MiB aligned file slab + multi-SQE `direct_write_batch` /
//      `direct_read_batch` (incl. >64 chunking, 256 KiB batch_cap, OOB/mismatch/EOF fail-closed!)
//   2. `crypto::HmacSha256Key` precomputed midstate (0B/short/64B/>64B) + stack zero-alloc
//      `jwt_verify_hs256_key` + strict JSON header anti-spoofing vectors + `password_hash`
//   3. `cli::parse_into` Stage 32D `StrPat` zero-alloc dispatch (incl. `--=v`, `--no-`, `no_*` field)
//   4. `sqlite::with_row` & `sqlite::each_row` scoped zero-intermediate-copy `row_text_*` & NULL safety
//   5. `goose build --static-lib --header` + 4-thread foreign C host calling
//      `goose_init` / `goose_thread_attach` / `gfork_kv_*` (incl. double-open, ABA, del, last_found)
//      / `goose_thread_detach` / `goose_exit`!
import std, os, fs, proc, test, io_ring, tcp, storage_sim, crypto, base64, cli, sqlite;

struct CliSample {
    port:     i64     = 8080,
    verbose:  bool    = false,
    dry_run:  bool    = true,
    no_color: bool    = false,
    host:     u8[>..] = [],
}

fn sign_raw_jwt(hdr_json: const u8[:], payload_json: const u8[:], hk: const crypto::HmacSha256Key&, out: u8[>..]&) {
    out.clear();
    base64::encode_url(out, hdr_json);
    out.push('.');
    base64::encode_url(out, payload_json);
    let mac = crypto::hmac_sha256_with_key(hk, out[..]);
    out.push('.');
    base64::encode_url(out, mac[..]);
}

fn test_1_io_ring_v2_and_direct_batch(s: test::Suite&) {
    // 1a. 65,536-slot ring + 2 KiB `rx_buf_size` + `rx_bufs == 256` regression + SKB clamp + pooled TX slab!
    let rh = io_ring::ring_new(65536, 256, 2048);
    test::check(s, "ior_v2_65536_slots_256buf_2k_rx", rh > 0);
    if rh <= 0 { return; }
    defer io_ring::ring_free(rh);

    let lfd = io_ring::listen(rh, "127.0.0.1", 0, false);
    let port = io_ring::local_port(rh);
    let clamp_ok = io_ring::set_skb_clamp(rh, 16384, 16384);
    test::check(s, "ior_v2_listen_and_skb_clamp", lfd >= 0 && port > 0 && clamp_ok);

    let cfd, ok_c = tcp::connect("127.0.0.1", port, 3000);
    test::check(s, "ior_v2_connect", ok_c);
    if !ok_c { return; }

    var ek: i64[>..] = []; var es: i64[>..] = []; var eg: i64[>..] = [];
    var ea: i64[>..] = []; var el: i64[>..] = [];
    var srv_slot: i64 = -1;
    var srv_gen: i64 = 0;
    for _ in 0..32 {
        let n = io_ring::wait(rh, ek, es, eg, ea, el, 200);
        for i in 0..n {
            if ek[i] == io_ring::EV_ACCEPT {
                srv_slot = es[i];
                srv_gen = eg[i];
            } else if ek[i] == io_ring::EV_RECV && ea[i] >= 0 {
                let lease = io_ring::acquire_rx(rh, es[i], ea[i], el[i]);
                io_ring::release(lease);
            }
        }
        if srv_slot >= 0 { break; }
    }
    let active_after_accept = io_ring::active_slots(rh);

    // 16 sequential keep-alive echo rounds -> exercises multishot RECV + 4 MiB pooled TX slab return!
    var rounds_ok = srv_slot >= 0;
    var rbuf: u8[>..] = [];
    var cbuf: u8[>..] = [];
    for r in 0..16 {
        if !rounds_ok { break; }
        let msg = str("PING-", r, "-STAGE35C");
        if !tcp::send(cfd, msg[..], 3000) { rounds_ok = false; break; }
        var got_req = false;
        rbuf.clear();
        for _ in 0..32 {
            let n = io_ring::wait(rh, ek, es, eg, ea, el, 200);
            for i in 0..n {
                if ek[i] == io_ring::EV_RECV && es[i] == srv_slot && ea[i] >= 0 {
                    let lease = io_ring::acquire_rx(rh, es[i], ea[i], el[i]);
                    let _ = io_ring::consume_into(lease, rbuf);
                    if rbuf.len >= msg.len { got_req = true; }
                } else if ek[i] == io_ring::EV_RECV && ea[i] >= 0 {
                    let lease = io_ring::acquire_rx(rh, es[i], ea[i], el[i]);
                    io_ring::release(lease);
                }
            }
            if got_req { break; }
        }
        if !got_req || rbuf[..] != msg[..] { rounds_ok = false; break; }
        if !io_ring::submit_send_recv(rh, srv_slot, srv_gen, rbuf[..]) { rounds_ok = false; break; }
        let n_pump = io_ring::wait(rh, ek, es, eg, ea, el, 50);
        for i in 0..n_pump {
            if ek[i] == io_ring::EV_RECV && ea[i] >= 0 {
                let lease = io_ring::acquire_rx(rh, es[i], ea[i], el[i]);
                io_ring::release(lease);
            }
        }
        cbuf.clear();
        while cbuf.len < msg.len {
            let nr = tcp::recv(cfd, cbuf, 3000);
            if nr <= 0 { break; }
        }
        if cbuf.len != msg.len || cbuf[..] != msg[..] { rounds_ok = false; break; }
    }
    let _ = tcp::close(cfd);
    if srv_slot >= 0 {
        io_ring::submit_close(rh, srv_slot, srv_gen);
        for _ in 0..16 {
            let n = io_ring::wait(rh, ek, es, eg, ea, el, 50);
            for i in 0..n {
                if ek[i] == io_ring::EV_RECV && ea[i] >= 0 {
                    let lease = io_ring::acquire_rx(rh, es[i], ea[i], el[i]);
                    io_ring::release(lease);
                }
            }
            if io_ring::active_slots(rh) == 0 { break; }
        }
    }
    test::check(s, "ior_v2_multishot_tx_pool_and_active_slots",
                rounds_ok && active_after_accept == 1 && io_ring::active_slots(rh) == 0);

    // 1b. `DirectIoRing` pre-registered >=4 MiB aligned file slab + multi-SQE batch (>64 chunking,
    //     256 KiB batch_cap, empty/OOB/mismatch/EOF fail-closed)!
    var wdir: u8[>..] = [];
    format(wdir, ".work/p35c1_io_", TARGET_OS, "_", clock_ns());
    let _ = fs::remove_tree(wdir[..]);
    assert(fs::make_dirs(wdir[..]));
    var fpath: u8[>..] = [];
    fs::join(fpath, wdir[..], "direct_batch.dat");

    var d = storage_sim::DirectIoRing {};
    let opened = storage_sim::direct_open(d, fpath[..], true, true, 65536, 4096);
    test::check(s, "direct_io_registered_slab_open", opened);
    if opened {
        // 70 x 4096 B pages -> exercises multi-chunk (>64 SQE) pipelining!
        let npages: i64 = 70;
        var payload: u8[>..] = [];
        payload.resize(npages * 4096, 0);
        var offs: i64[>..] = [];
        var doffs: i64[>..] = [];
        var lens: i64[>..] = [];
        for p in 0..npages {
            offs.push(p * 4096);
            doffs.push(p * 4096);
            lens.push(4096);
            for b in 0..4096 {
                payload[p * 4096 + b] = ((p * 37 + b * 13 + 7) & 0xFF) as! u8;
            }
        }
        let wr = storage_sim::direct_write_batch(d, offs[..], payload[..], doffs[..], lens[..]);
        let fsr = storage_sim::direct_fsync(d, true);
        var read_back: u8[>..] = [];
        let rr = storage_sim::direct_read_batch(d, offs[..], lens[..], read_back);
        let exact = storage_sim::io_ok(wr) && wr.bytes == npages * 4096 &&
                    storage_sim::io_ok(fsr) && storage_sim::io_ok(rr) &&
                    rr.bytes == npages * 4096 && read_back[..] == payload[..];

        // Edge cases: empty batch, mismatched lens, OOB data_offs, and EOF short read fail-closed!
        var empty_i: i64[>..] = [];
        let er_ok = storage_sim::direct_write_batch(d, empty_i[..], payload[..], empty_i[..], empty_i[..]);
        let er_mis = storage_sim::direct_write_batch(d, empty_i[..], payload[..], offs[..], empty_i[..]);
        let bad_off: i64[1] = [0];
        let bad_doff: i64[1] = [payload.len];
        let bad_len: i64[1] = [4096];
        let er_oob = storage_sim::direct_write_batch(d, bad_off[..], payload[..], bad_doff[..], bad_len[..]);
        let eof_off: i64[1] = [npages * 4096 + 4096];
        var eof_buf: u8[>..] = [];
        let er_eof = storage_sim::direct_read_batch(d, eof_off[..], bad_len[..], eof_buf);
        storage_sim::direct_close(d);

        // 256 KiB `max_io_bytes` (slab_bufs = 16) with 24-page batch (> slab_bufs) must chunk cleanly!
        var d2 = storage_sim::DirectIoRing {};
        let open2 = storage_sim::direct_open(d2, fpath[..], true, true, 262144, 4096);
        var rb2: u8[>..] = [];
        let r24 = if open2 { storage_sim::direct_read_batch(d2, offs[0..24], lens[0..24], rb2) }
                  else { storage_sim::IoResult { status: storage_sim::IoStatus.Eio, bytes: -1 } };
        storage_sim::direct_close(d2);

        test::check(s, "direct_io_multi_sqe_batch_rw_and_edges",
                    exact && storage_sim::io_ok(er_ok) && er_ok.bytes == 0 &&
                    !storage_sim::io_ok(er_mis) && er_oob.status == storage_sim::IoStatus.OutOfBounds &&
                    !storage_sim::io_ok(er_eof) && eof_buf.len == 0 &&
                    open2 && storage_sim::io_ok(r24) && rb2[..] == payload[0..24 * 4096]);
    }
    let _ = fs::remove_tree(wdir[..]);
}

fn test_2_crypto_hmac_midstate_and_jwt(s: test::Suite&) {
    // 2a. Empty (0B), short, exact-64B, and long (>64B) key midstate parity with `hmac_sha256`
    let empty_k: const u8[:] = "";
    let short_k = "super-secret-jwt-key-35c";
    var exact64: u8[>..] = [];
    for i in 0..64 { exact64.push((65 + (i % 26)) as! u8); }
    var long_k: u8[>..] = [];
    for i in 0..100 { long_k.push((97 + (i % 26)) as! u8); }
    let msg = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1aWQiOjQyfQ";

    let hk_e = crypto::hmac_sha256_key(empty_k);
    let hk_s = crypto::hmac_sha256_key(short_k);
    let hk_64 = crypto::hmac_sha256_key(exact64[..]);
    let hk_l = crypto::hmac_sha256_key(long_k[..]);
    let m_ok = crypto::ct_eq(crypto::hmac_sha256(empty_k, msg)[..], crypto::hmac_sha256_with_key(hk_e, msg)[..]) &&
               crypto::ct_eq(crypto::hmac_sha256(short_k, msg)[..], crypto::hmac_sha256_with_key(hk_s, msg)[..]) &&
               crypto::ct_eq(crypto::hmac_sha256(exact64[..], msg)[..], crypto::hmac_sha256_with_key(hk_64, msg)[..]) &&
               crypto::ct_eq(crypto::hmac_sha256(long_k[..], msg)[..], crypto::hmac_sha256_with_key(hk_l, msg)[..]);
    var pw1: u8[>..] = [];
    crypto::password_hash("hunter2", "salt35c", 5, pw1);
    let pw_ok = crypto::password_verify("hunter2", pw1[..], 5) && !crypto::password_verify("wrong", pw1[..], 5);
    test::check(s, "hmac_sha256_key_midstate_and_pwhash_exact", m_ok && pw_ok);

    // 2b. Zero-alloc `jwt_verify_hs256_key` (canonical, non-canonical whitespace, tamper, & 5 alg-spoof vectors!)
    var tok: u8[>..] = [];
    crypto::jwt_sign_hs256_key("{\"sub\":7,\"role\":\"admin\"}", hk_s, tok);
    var pay: u8[>..] = [];
    let ok_v = crypto::jwt_verify_hs256_key(tok[..], hk_s, pay);
    var bad_tok: u8[>..] = [];
    bad_tok.append(tok[..]);
    bad_tok[bad_tok.len - 1] = if bad_tok[bad_tok.len - 1] == 'A' { 'B' } else { 'A' };
    var pay_bad: u8[>..] = [];
    let bad_v = crypto::jwt_verify_hs256_key(bad_tok[..], hk_s, pay_bad);

    var nc_tok: u8[>..] = [];
    sign_raw_jwt("{\"typ\": \"JWT\", \"alg\": \"HS256\"}", "{\"ok\":true}", hk_s, nc_tok);
    var pay_nc: u8[>..] = [];
    let ok_nc = crypto::jwt_verify_hs256_key(nc_tok[..], hk_s, pay_nc);

    // 6 JWT header spoofing vectors that MUST all be rejected!
    var sp1: u8[>..] = []; sign_raw_jwt("{\"alg\":\"none\"}", "{\"x\":1}", hk_s, sp1);
    var sp2: u8[>..] = []; sign_raw_jwt("{\"kid\":\"\\\"alg\\\":\\\"HS256\\\"\",\"alg\":\"none\"}", "{\"x\":1}", hk_s, sp2);
    var sp3: u8[>..] = []; sign_raw_jwt("{\"jwk\":{\"alg\":\"HS256\"},\"alg\":\"RS256\"}", "{\"x\":1}", hk_s, sp3);
    var sp4: u8[>..] = []; sign_raw_jwt("{\"alg\":\"HS256\",\"alg\":\"none\"}", "{\"x\":1}", hk_s, sp4);
    var sp5: u8[>..] = []; sign_raw_jwt("\"alg\":\"HS256\"", "{\"x\":1}", hk_s, sp5);
    var sp6: u8[>..] = []; sign_raw_jwt("{\"alg\":\"HS256\",\"\\u0061lg\":\"none\"}", "{\"x\":1}", hk_s, sp6);
    var sp_out: u8[>..] = [];
    let all_spoofs_rejected =
        !crypto::jwt_verify_hs256_key(sp1[..], hk_s, sp_out) &&
        !crypto::jwt_verify_hs256_key(sp2[..], hk_s, sp_out) &&
        !crypto::jwt_verify_hs256_key(sp3[..], hk_s, sp_out) &&
        !crypto::jwt_verify_hs256_key(sp4[..], hk_s, sp_out) &&
        !crypto::jwt_verify_hs256_key(sp5[..], hk_s, sp_out) &&
        !crypto::jwt_verify_hs256_key(sp6[..], hk_s, sp_out);

    test::check(s, "jwt_verify_hs256_key_fast_and_anti_spoof",
                ok_v && pay[..] == "{\"sub\":7,\"role\":\"admin\"}" && !bad_v &&
                ok_nc && pay_nc[..] == "{\"ok\":true}" && all_spoofs_rejected);
}

fn test_3_cli_strpat_and_sqlite_with_row(s: test::Suite&) {
    // 3a. `stdlib/cli.goose` Stage 32D `StrPat` dispatch + malformed/edge flags
    let argv1: (const u8[:])[6] = ["--port=9090", "--verbose", "--no-dry-run", "--no-color", "--host", "127.0.0.1"];
    var cfg1 = CliSample {};
    let err1 = cli::parse_into(cfg1, argv1[..]);
    let a_noport: (const u8[:])[1] = ["--no-port"];
    let a_unk:    (const u8[:])[1] = ["--bogus=1"];
    let a_eqemp:  (const u8[:])[1] = ["--=foo"];
    let a_noemp:  (const u8[:])[1] = ["--no-"];
    let a_miss:   (const u8[:])[1] = ["--port"];
    let a_badb:   (const u8[:])[1] = ["--verbose=maybe"];
    var c_tmp = CliSample {};
    let e_noport = cli::parse_into(c_tmp, a_noport[..]);
    let e_unk    = cli::parse_into(c_tmp, a_unk[..]);
    let e_eqemp  = cli::parse_into(c_tmp, a_eqemp[..]);
    let e_noemp  = cli::parse_into(c_tmp, a_noemp[..]);
    let e_miss   = cli::parse_into(c_tmp, a_miss[..]);
    let e_badb   = cli::parse_into(c_tmp, a_badb[..]);
    test::check(s, "cli_strpat_parse_and_errors",
                err1.len == 0 && cfg1.port == 9090 && cfg1.verbose && !cfg1.dry_run && cfg1.no_color &&
                cfg1.host[..] == "127.0.0.1" && e_noport.len > 0 && e_unk.len > 0 &&
                e_eqemp.len > 0 && e_noemp.len > 0 && e_miss.len > 0 && e_badb.len > 0);

    // 3b. `sqlite::with_row` & `sqlite::each_row` scoped zero-intermediate-copy views & NULL safety
    let db = sqlite::open(":memory:");
    test::check(s, "sqlite_open_mem", db != 0);
    if db == 0 { return; }
    defer sqlite::close(db);
    assert(sqlite::exec(db, "CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT, score REAL);"));
    assert(sqlite::exec(db, "INSERT INTO items VALUES (1, 'alpha', 1.5), (2, NULL, 2.5), (3, 'gamma-\"utf8\"', 3.5), (4, '', 4.5);"));

    // `with_row` auto-resets `st1` via `defer` so it can be re-stepped immediately!
    let st1 = sqlite::prepare(db, "SELECT id, name, score FROM items WHERE id = 1");
    var got_id: i64 = 0;
    var got_name: u8[>..] = [];
    var got_into: u8[>..] = [];
    got_into.append("stale");
    var got_eq = false;
    var got_sc: f64 = 0.0;
    let hit1 = sqlite::with_row(st1) { r =>
        got_id = sqlite::row_i64(r, 0);
        got_eq = sqlite::row_text_eq(r, 1, "alpha");
        sqlite::row_text_append(r, 1, got_name);
        sqlite::row_text_into(r, 1, got_into);
        got_sc = sqlite::row_f64(r, 2);
    };
    // Re-running `with_row` on `st1` without manual `stmt_reset` proves `defer stmt_reset(st)` worked!
    let hit1_again = sqlite::with_row(st1) { _ => {}; };
    let st_empty = sqlite::prepare(db, "SELECT id FROM items WHERE id = 999");
    let hit_empty = sqlite::with_row(st_empty) { _ => {}; };

    let st2 = sqlite::prepare(db, "SELECT id, name FROM items ORDER BY id ASC");
    var total_len: i64 = 0;
    var null_cnt: i64 = 0;
    var null_eq_empty = true;
    var empty_eq_empty = false;
    var jout: u8[>..] = [];
    let n_rows = sqlite::each_row(st2) { r =>
        let rid = sqlite::row_i64(r, 0);
        if sqlite::row_is_null(r, 1) {
            null_cnt += 1;
            null_eq_empty = sqlite::row_text_eq(r, 1, "");
        } else {
            total_len += sqlite::row_text_len(r, 1);
            if rid == 4 { empty_eq_empty = sqlite::row_text_eq(r, 1, ""); }
        }
        if jout.len > 0 { jout.push(','); }
        sqlite::row_text_json(r, 1, jout);
    };
    test::check(s, "sqlite_scoped_with_row_and_each_row_zero_copy",
                hit1 && hit1_again && !hit_empty && got_id == 1 && got_eq &&
                got_name[..] == "alpha" && got_into[..] == "alpha" &&
                got_sc > 1.4 && got_sc < 1.6 && n_rows == 4 && null_cnt == 1 &&
                !null_eq_empty && empty_eq_empty && total_len == 17 &&
                jout[..] == "\"alpha\",null,\"gamma-\\\"utf8\\\"\",\"\"");
}

fn test_4_static_lib_and_goose_thread_attach(s: test::Suite&) {
    var exe: u8[>..] = [];
    if !env("GOOSE_BIN", exe) || exe.len == 0 {
        exe.append("goose");
    }
    var wdir: u8[>..] = [];
    format(wdir, ".work/p35c1_bridge_", TARGET_OS, "_", clock_ns());
    let _ = fs::remove_tree(wdir[..]);
    assert(fs::make_dirs(wdir[..]));

    let lib_name = if TARGET_OS == "windows" { "gfork_bridge.lib" } else { "libgfork_bridge.a" };
    var lib_path: u8[>..] = [];
    fs::join(lib_path, wdir[..], lib_name);
    var hdr_path: u8[>..] = [];
    fs::join(hdr_path, wdir[..], "gfork_bridge.h");
    var host_c: u8[>..] = [];
    fs::join(host_c, wdir[..], "host.c");
    var host_exe: u8[>..] = [];
    fs::join(host_exe, wdir[..], if TARGET_OS == "windows" { "host.exe" } else { "host" });

    fn cs(x: const u8[:]) -> const u8[:] = x;
    let env_s: const u8[:] = "";

    // 4a. Build `packages/gfork_bridge/gfork_bridge.goose` via `--static-lib --header`!
    let r_lib = proc::run([cs(exe[..]), "build", "--release", "--static-lib",
                           "--header", cs(hdr_path[..]), "-o", cs(lib_path[..]),
                           "packages/gfork_bridge/gfork_bridge.goose"], "", env_s);
    var hdr_txt: u8[>..] = [];
    let hdr_ok = read_file(hdr_path[..], hdr_txt);
    let lib_ok = r_lib.code == 0 && file_exists(lib_path[..]) && hdr_ok &&
                 find_bytes(hdr_txt[..], "goose_thread_attach") >= 0 &&
                 find_bytes(hdr_txt[..], "goose_thread_detach") >= 0 &&
                 find_bytes(hdr_txt[..], "gfork_kv_put") >= 0;
    if !lib_ok {
        print("static-lib build failed rc=", r_lib.code, " out=", r_lib.out[..], " err=", r_lib.err[..]);
    }
    test::check(s, "static_lib_and_header_emit", lib_ok);
    if !lib_ok {
        let _ = fs::remove_tree(wdir[..]);
        return;
    }

    // 4b. Compile & execute a real 4-thread C host exercising attach/detach, double-open,
    //     ABA monotonic handles, empty-val vs missing-key, `last_found` invariance, del & lsn!
    let host_src = """
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "gfork_bridge.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <process.h>
typedef HANDLE th_t;
#define TH_RET unsigned __stdcall
#else
#include <pthread.h>
typedef pthread_t th_t;
#define TH_RET void *
#endif

typedef struct { int tid; int ok; } worker_arg;

static TH_RET worker_fn(void *arg) {
    worker_arg *wa = (worker_arg *)arg;
    goose_thread_attach();
    int64_t h = gfork_kv_open(2);
    if (h != 1) { wa->ok = 0; goose_thread_detach(); return 0; }
    /* Double-open while active must return 0! */
    if (gfork_kv_open(2) != 0) { wa->ok = 0; gfork_kv_close(h); goose_thread_detach(); return 0; }
    int ok = 1;
    char kbuf[32], vbuf[64];
    for (int i = 0; i < 50; i++) {
        int kl = snprintf(kbuf, sizeof(kbuf), "t%d/k%d", wa->tid, i);
        int vl = snprintf(vbuf, sizeof(vbuf), "val-%d-%d", wa->tid, i * 7);
        sl_u8 ks = { (uint8_t *)kbuf, (gs_i64)kl };
        sl_u8 vs = { (uint8_t *)vbuf, (gs_i64)vl };
        if (gfork_kv_put(h, ks, vs) == 0) { ok = 0; break; }
    }
    /* Empty value vs missing key + `last_found()` invariance across `exists`/`put` */
    sl_u8 ek = { (uint8_t *)"empty-k", 7 };
    sl_u8 ev = { (uint8_t *)"", 0 };
    sl_u8 mk = { (uint8_t *)"missing-k", 9 };
    if (gfork_kv_put(h, ek, ev) == 0) ok = 0;
    gs_i64 gl = -1;
    (void)gfork_kv_get(h, ek, &gl);
    if (!gfork_kv_last_found() || gl != 0) ok = 0;
    if (gfork_kv_exists(h, mk)) ok = 0;
    /* `exists(missing)` must NOT clobber `last_found()`! */
    if (!gfork_kv_last_found()) ok = 0;
    (void)gfork_kv_get(h, mk, &gl);
    if (gfork_kv_last_found() || gl != 0) ok = 0;
    if (!gfork_kv_exists(h, ek)) ok = 0;
    /* `exists(present)` must NOT clobber `last_found()`! */
    if (gfork_kv_last_found()) ok = 0;

    for (int i = 0; i < 50 && ok; i++) {
        int kl = snprintf(kbuf, sizeof(kbuf), "t%d/k%d", wa->tid, i);
        int vl = snprintf(vbuf, sizeof(vbuf), "val-%d-%d", wa->tid, i * 7);
        sl_u8 ks = { (uint8_t *)kbuf, (gs_i64)kl };
        gs_i64 got_len = 0;
        const uint8_t *got = gfork_kv_get(h, ks, &got_len);
        if (!gfork_kv_last_found() || got_len != vl || memcmp(got, vbuf, (size_t)vl) != 0) {
            ok = 0;
        }
    }
    if (gfork_kv_count(h) != 51) ok = 0;
    if (gfork_kv_del(h, ek) == 0) ok = 0;
    if (gfork_kv_count(h) != 50 || gfork_kv_lsn(h) == 0) ok = 0;
    gfork_kv_close(h);

    /* Stale handle rejected; reopen yields monotonic handle 2 (anti-ABA)! */
    if (gfork_kv_exists(h, ek)) ok = 0;
    int64_t h2 = gfork_kv_open(1);
    if (h2 != 2 || gfork_kv_put(h, ek, ev) != 0 || gfork_kv_count(h2) != 0) ok = 0;
    gfork_kv_close(h2);
    goose_thread_detach();
    wa->ok = ok;
    return 0;
}

int main(void) {
    goose_init(0, NULL);
    /* Calling attach/detach on main thread must be a safe no-op! */
    goose_thread_attach();
    if (gfork_bridge_version() != 3503) return 2;
    goose_thread_detach();

    worker_arg args[4];
    th_t ths[4];
    for (int i = 0; i < 4; i++) {
        args[i].tid = i;
        args[i].ok = 0;
#ifdef _WIN32
        ths[i] = (HANDLE)_beginthreadex(NULL, 0, worker_fn, &args[i], 0, NULL);
#else
        pthread_create(&ths[i], NULL, worker_fn, &args[i]);
#endif
    }
    int all_ok = 1;
    for (int i = 0; i < 4; i++) {
#ifdef _WIN32
        WaitForSingleObject(ths[i], INFINITE);
        CloseHandle(ths[i]);
#else
        pthread_join(ths[i], NULL);
#endif
        if (!args[i].ok) all_ok = 0;
    }
    goose_exit();
    if (!all_ok) return 3;
    printf("HOST_4THREADS_OK\\n");
    return 0;
}
""";
    assert(write_file(host_c[..], host_src));

    var cc_ok = false;
    if TARGET_OS == "windows" {
        let r_cc = proc::run(["clang", "-O2", "-I", cs(wdir[..]), cs(host_c[..]), cs(lib_path[..]),
                              "-lws2_32", "-o", cs(host_exe[..])], "", env_s);
        cc_ok = r_cc.code == 0;
        if !cc_ok { print("win host cc err: ", r_cc.out[..], r_cc.err[..]); }
    } else {
        let r_cc = proc::run(["cc", "-O2", "-pthread", "-I", cs(wdir[..]), cs(host_c[..]), cs(lib_path[..]),
                              "-lm", "-ldl", "-o", cs(host_exe[..])], "", env_s);
        cc_ok = r_cc.code == 0;
        if !cc_ok { print("posix host cc err: ", r_cc.out[..], r_cc.err[..]); }
    }
    var run_ok = false;
    if cc_ok {
        let r_run = proc::run([cs(host_exe[..])], "", env_s);
        run_ok = r_run.code == 0 && find_bytes(r_run.out[..], "HOST_4THREADS_OK") >= 0;
        if !run_ok { print("host run failed rc=", r_run.code, " out=", r_run.out[..], " err=", r_run.err[..]); }
    }
    test::check(s, "foreign_4thread_attach_detach_static_lib_e2e", cc_ok && run_ok);
    let _ = fs::remove_tree(wdir[..]);
}

fn main() {
    var s = test::begin();
    test_1_io_ring_v2_and_direct_batch(s);
    test_2_crypto_hmac_midstate_and_jwt(s);
    test_3_cli_strpat_and_sqlite_with_row(s);
    test_4_static_lib_and_goose_thread_attach(s);
    if test::finish(s, "phase35c_track1") != 0 { exit(1); }
}
