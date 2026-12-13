// Phase 15 verification & benchmark suite (Full Stack, Hypermedia, Crypto, DX & Sim Replay):
//   1. Compiled streaming `#html"""..."""` templates ($for, $if/$else, XSS escaping,
//      compile-time <script> rejection, + 96-row 8.7 KB catalog benchmark!)
//   2. SSE + Datastar + dmax frame writers + 10-event SSE throughput + Hub slow-client eviction
//   3. Crypto (NIST SHA-256, RFC 4231 HMAC-SHA256, Base64URL, HS256 JWT, password hash, ETag, ACME JWS)
//   4. Stage 2 `#check #run checks::forbid_blocking_in_handlers` lint
//   5. `goose dev --once` hot-reload CLI smoke test
//   6. Full-stack `goose sim` HTTP/SSE/SQLite replay with `sim::sometimes` & `sim::monitor_expect`
#import html;
#import checks;
import std;
import os;
import proc;
import fs;
import html;
import sse;
import base64;
import crypto;
import sim;
import test;

#check #run checks::forbid_blocking_in_handlers("handle_");

struct CatalogItem {
    id:       i64,
    sku:      u8[],
    name:     u8[],
    desc:     u8[],
    price:    i64,
    in_stock: bool,
}

fn handle_render_catalog(w: u8[>..]&, title: const u8[:], items: const CatalogItem[:]) {
    #html"""<section id="catalog"><h1>${title}</h1><table>$for it in items { <tr><td>${it.id}</td><td>${it.sku}</td><td>${it.name}</td><td>${it.desc}</td><td>${it.price}</td>$if it.in_stock { <td class="ok" style="a{color:green}">In Stock</td> }$else if it.price > 2500 { <td class="hi">Backorder</td> }$else { <td class="out">Out</td> }</tr> }</table></section>""";
}

fn test_compiled_html_templates(t: test::Suite&, goose: const u8[:]) {
    var items: CatalogItem[>..] = [];
    for i in 0..96 {
        items.push(CatalogItem {
            id:       i + 1,
            sku:      str("SKU-", 1000 + i),
            name:     str("Widget #", i, " <A&B>"),
            desc:     str("Fast compiled Goose template item ", i),
            price:    1999 + i * 10,
            in_stock: (i % 3) != 0,
        });
    }
    var w: u8[>..] = [];
    handle_render_catalog(w, "Catalog <2026>", items);
    test::check(t, "compiled_html_escapes_title", test::contains(w, "<h1>Catalog &lt;2026&gt;</h1>"));
    test::check(t, "compiled_html_for_and_if_else",
                test::contains(w, "SKU-1000") && test::contains(w, "SKU-1095")
                && test::contains(w, "Widget #0 &lt;A&amp;B&gt;")
                && test::contains(w, "class=\"ok\"") && test::contains(w, "class=\"hi\"")
                && test::contains(w, "class=\"out\"") && test::contains(w, "a{color:green}"));

    // Benchmark 96-row (~12 KB) compiled template renders/sec
    let t0 = clock();
    let iters: i64 = 1000;
    for k in 0..iters {
        w.clear();
        handle_render_catalog(w, "Fourneau Catalog", items);
    }
    let dt = clock() - t0;
    let rps = if dt > 0.0 { (iters / dt) as! i64 } else { 0 };
    print("  [bench] compiled #html 96-row (", w.len, " B): ", rps, " renders/s (", (dt * 1000.0) as! i64, " ms for ", iters, ")");
    test::check(t, "compiled_html_bench_size", w.len > 8000);

    // Verify compile-time XSS rejection on `<script>` inside `#html"""..."""`
    var td:  u8[>..] = []; let _ = temp_dir(td);
    var bad: u8[>..] = []; fs::join(bad, td, "phase15_bad_html.goose");
    let _ = write_file(bad, "#import html;\nimport html;\nfn f(w: u8[>..]&) {\n    #html\"\"\"<div><script>alert(1)</script></div>\"\"\";\n}\nfn main() { var b: u8[>..] = []; f(b); }\n");
    var out: u8[>..] = []; var err: u8[>..] = [];
    let rc = proc::run3(goose, "check", bad, out, err);
    test::check(t, "compiled_html_rejects_script_at_comptime",
                rc != 0 && test::contains(err, "disallows <script>"), str("rc=", rc, " err=", err));
    let _ = delete_file(bad);
}

fn test_sse_datastar_dmax(t: test::Suite&) {
    var out: u8[>..] = [];
    sse::datastar_patch_elements(out, "<div id=\"a\">hi</div>\n<span>2</span>", "#a", "outer");
    sse::datastar_patch_signals(out, "{\"count\":42}", true);
    sse::dmax_swap(out, "#list", "<li>item</li>");
    sse::dmax_trigger(out, "toast", "{\"ok\":true}");
    test::check(t, "datastar_patch_elements_wire",
                test::contains(out, "event: datastar-patch-elements\ndata: selector #a\ndata: mode outer\ndata: elements <div id=\"a\">hi</div>\ndata: elements <span>2</span>\n\n"));
    test::check(t, "datastar_patch_signals_wire",
                test::contains(out, "event: datastar-patch-signals\ndata: onlyIfMissing true\ndata: signals {\"count\":42}\n\n"));
    test::check(t, "dmax_swap_and_trigger_wire",
                test::contains(out, "event: dmax-swap\ndata: target #list\n") && test::contains(out, "event: dmax-trigger\n"));

    var sigs: u8[>..] = [];
    test::check(t, "datastar_query_signals_decode",
                sse::datastar_query_signals("foo=1&datastar=%7B%22n%22%3A7%7D", sigs) && sigs == "{\"n\":7}");

    // Benchmark 10-event Datastar SSE stream generation
    let t0 = clock();
    let streams: i64 = 5000;
    for s in 0..streams {
        out.clear();
        for ev in 0..10 {
            sse::datastar_patch_elements(out, "<div id=\"t\">tick</div>");
        }
    }
    let dt = clock() - t0;
    let sps = if dt > 0.0 { (streams / dt) as! i64 } else { 0 };
    print("  [bench] Datastar 10-event SSE streams: ", sps, " streams/s (", (dt * 1000.0) as! i64, " ms for ", streams, ")");

    // Pub/sub hub slow-client eviction test
    var hub = sse::Hub { max_pending_bytes: 100, .. };
    let fast = sse::hub_subscribe(hub, 1);
    let slow = sse::hub_subscribe(hub, 2);
    test::eq_i64(t, "sse_hub_pub1", sse::hub_publish(hub, 60), 2);
    sse::hub_ack_flushed(hub, fast, 60);
    test::eq_i64(t, "sse_hub_pub2_evicts_slow", sse::hub_publish(hub, 60), 1);
    test::eq_i64(t, "sse_hub_evicted_count", hub.evicted, 1);
    test::eq_i64(t, "sse_hub_active_remaining", sse::hub_active_count(hub), 1);
    let reused = sse::hub_subscribe(hub, 3);
    test::eq_i64(t, "sse_hub_reuses_evicted_slot", reused, slow);
}

fn test_crypto_and_acme(t: test::Suite&) {
    // NIST FIPS 180-4 SHA-256 test vectors
    var h_empty: u8[>..] = [];
    crypto::sha256_hex("", h_empty);
    test::eq_str(t, "sha256_empty_nist", h_empty, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    var h_abc: u8[>..] = [];
    crypto::sha256_hex("abc", h_abc);
    test::eq_str(t, "sha256_abc_nist", h_abc, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // RFC 4231 Test Case 2: HMAC-SHA256("Jefe", "what do ya want for nothing?")
    let mac = crypto::hmac_sha256("Jefe", "what do ya want for nothing?");
    var mac_hex: u8[>..] = [];
    crypto::to_hex(mac[..], mac_hex);
    test::eq_str(t, "hmac_sha256_rfc4231_tc2", mac_hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    // RFC 4231 Test Case 6: 131-byte key (0xaa * 131) > 64-byte SHA-256 block size
    var long_key: u8[131] = [0xaa; 131];
    let mac6 = crypto::hmac_sha256(long_key[..], "Test Using Larger Than Block-Size Key - Hash Key First");
    var mac6_hex: u8[>..] = [];
    crypto::to_hex(mac6[..], mac6_hex);
    test::eq_str(t, "hmac_sha256_rfc4231_tc6_long_key", mac6_hex, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");

    // Base64URL decode rollback on invalid input
    var b64_buf: u8[>..] = [];
    b64_buf.append("keep:");
    test::check(t, "b64url_invalid_rolls_back", !base64::decode_url(b64_buf, "AAAA!bad") && b64_buf == "keep:");

    // JWT HS256 sign, verify & tamper detection
    var tok: u8[>..] = [];
    crypto::jwt_sign_hs256("{\"user\":\"alice\",\"role\":\"author\"}", "top-secret", tok);
    var pay: u8[>..] = [];
    test::check(t, "jwt_verify_valid", crypto::jwt_verify_hs256(tok, "top-secret", pay) && pay == "{\"user\":\"alice\",\"role\":\"author\"}");
    test::check(t, "jwt_reject_wrong_secret", !crypto::jwt_verify_hs256(tok, "wrong-secret", pay));

    // Password hash + ETag + ACME JWS envelope
    var ph: u8[>..] = [];
    crypto::password_hash("hunter2", "s1234", 8, ph);
    test::check(t, "password_verify_ok", crypto::password_verify("hunter2", ph, 8));
    test::check(t, "password_verify_bad", !crypto::password_verify("hunter3", ph, 8));

    var et: u8[>..] = [];
    crypto::etag_for("static asset bytes", et);
    test::check(t, "etag_format", et.len == 18 && et[0] == '"' && et[17] == '"');

    var jws: u8[>..] = [];
    crypto::acme_jws_envelope("{\"alg\":\"HS256\",\"nonce\":\"abc\",\"url\":\"https://acme/new-order\"}",
                              "{\"identifiers\":[{\"type\":\"dns\",\"value\":\"example.com\"}]}",
                              "acct-key", jws);
    test::check(t, "acme_jws_envelope",
                test::contains(jws, "\"protected\":\"") && test::contains(jws, "\"payload\":\"") && test::contains(jws, "\"signature\":\""));
}

fn test_dx_lint_and_dev(t: test::Suite&, goose: const u8[:]) {
    var td: u8[>..] = []; let _ = temp_dir(td);

    // 1. Stage 2 lint catches blocking `sleep_ms` inside `handle_slow`
    var bad_h: u8[>..] = []; fs::join(bad_h, td, "phase15_blocking_handler.goose");
    let _ = write_file(bad_h, "#import checks;\nimport os;\n#check #run checks::forbid_blocking_in_handlers(\"handle_\");\nfn handle_slow() { sleep_ms(1); }\nfn main() { handle_slow(); }\n");
    var out: u8[>..] = []; var err: u8[>..] = [];
    let rc1 = proc::run3(goose, "check", bad_h, out, err);
    test::check(t, "stage2_lint_catches_blocking_in_handler",
                rc1 != 0 && test::contains(err, "must not call blocking"), str("rc=", rc1, " err=", err));
    let _ = delete_file(bad_h);

    // 2. `goose dev --once` hot-reload CLI smoke test
    var dev_app: u8[>..] = []; fs::join(dev_app, td, "phase15_dev_app.goose");
    let _ = write_file(dev_app, "fn main() { print(\"dev_hot_reload_ok\"); }\n");
    out.clear(); err.clear();
    let dev_s: const u8[:] = dev_app;
    let rc2 = proc::run_args([goose, "dev", "--once", dev_s], out, err);
    test::check(t, "goose_dev_once_runs_via_tinycc",
                rc2 == 0 && test::contains(out, "dev_hot_reload_ok"), str("rc=", rc2, " out=", out, " err=", err));
    let _ = delete_file(dev_app);
}

// Full-stack deterministic `goose sim` HTTP/SSE/SQLite backpressure replay
fn test_sim_fullstack_replay(t: test::Suite&) {
    var s = sim::Sim { .. };
    sim::init_seed(s, 20261208, 200);
    s.fault_rate_ppm = 250000; // 25% slow-tab stall injection
    sim::register_check(s, "hub_bounded_rss");
    sim::register_sometimes(s, "sse_backpressure_evicted");
    sim::register_sometimes(s, "http_sse_delivered");

    var hub = sse::Hub { max_pending_bytes: 128, .. };
    let c0 = sse::hub_subscribe(hub, 100);
    let c1 = sse::hub_subscribe(hub, 101);
    sim::monitor_expect(s, "first_delivery", 50);

    for step in 0..20 {
        sim::schedule(s, step * 5, step % 2, 1, 48);
    }

    var act: i64 = 0; var kind: i64 = 0; var pay: i64 = 0;
    while sim::next_event(s, act, kind, pay) {
        let delivered = sse::hub_publish(hub, pay);
        if delivered > 0 {
            sim::monitor_satisfy(s, "first_delivery");
            sim::sometimes(s, "http_sse_delivered", true);
        }
        // Fast client flushes unless fault injected; slow client stalls under fault
        if !sim::inject_fault(s) { sse::hub_ack_flushed(hub, c0, pay); }
        if !sim::inject_fault(s) { sse::hub_ack_flushed(hub, c1, pay); }
        var max_p: i64 = 0;
        for p in hub.sub_pending { if p > max_p { max_p = p; } }
        sim::check(s, "hub_bounded_rss", max_p <= hub.max_pending_bytes);
        sim::sometimes(s, "sse_backpressure_evicted", hub.evicted > 0);
    }
    test::check(t, "sim_fullstack_verify_fired", sim::verify_fired(s));
    test::check(t, "sim_fullstack_verify_sometimes", sim::verify_sometimes(s));
    test::check(t, "sim_fullstack_verify_monitors", sim::verify_monitors(s, true));
}

fn main() {
    let av = args();
    var goose: u8[>..] = [];
    if av.len > 1 { goose.append(av[1]); } else { goose.append("build_win/goose.exe"); }

    var t = test::begin();
    test_compiled_html_templates(t, goose);
    test_sse_datastar_dmax(t);
    test_crypto_and_acme(t);
    test_dx_lint_and_dev(t, goose);
    test_sim_fullstack_replay(t);
    let rc = test::finish(t, "phase15");
    if rc != 0 { exit(rc); }
}
