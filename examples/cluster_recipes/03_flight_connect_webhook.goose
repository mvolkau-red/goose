// Cluster Recipe 03 (`CP-146`): Flight-Lite H2/H1 Arrow IPC Streaming, Connect-JSON,
// Verified HMAC Webhook ACL & W3C `traceparent` Propagation.
import std, crypto, log, gfork_columns, arrow_ipc, http, web_rt, spec, app, comptime;

#insert #run app::auto(BUILD_MODE);

pure fn arrow_frame_grew(framed: i64, raw: i64) -> bool
requires raw > 0
ensures result == (framed > raw) {
    return framed > raw;
}

struct WebhookObs {
    status:   i64  = 0,
    accepted: i64  = 0,
    rejected: i64  = 0,
    traced:   bool = false,
}

fn recipe_webhook_handler(c: web_rt::Ctx&) {
    let port = http::open_response(c.conn_fd);
    let svc, meth, ok_r = web_rt::connect_parse_route(web_rt::path(c));
    var ts = web_rt::req_header(c, "x-webhook-ts");
    var sig = web_rt::req_header(c, "x-webhook-sig");
    if ts.len == 0 && sig.len == 0 {
        // HTTP/2 projects standard `authorization` header (`hmac <ts>.<sig>`); H1 also accepts `x-webhook-*`.
        let ah = web_rt::req_header(c, "authorization");
        if starts_with(ah, "hmac ") {
            let dot = find_byte(ah[5..], '.');
            if dot > 0 {
                ts = ah[5..5 + dot];
                sig = ah[6 + dot..];
            }
        }
    }
    let tc, ok_tp = web_rt::req_traceparent(c);
    if ok_r && svc == "acme.ledger.v1.LedgerService" && meth == "Transfer" &&
       ok_tp && (tc.flags & 1) == 1 &&
       web_rt::webhook_verify_hmac("whsec_live_test_key", ts, sig, web_rt::body(c), 1700000120, 300) {
        web_rt::send_bytes(c, port, c.wbuf, 200, "application/json", "{\"accepted\":true}");
        return;
    }
    web_rt::send_bytes(c, port, c.wbuf, 401, "text/plain", "rejected");
}

@spec::scenario("flight_connect_webhook_acl", "sim", 2)
fn scen_webhook_acl(ctx: spec::ScenarioCtx&) {
    let secret = "whsec_live_test_key";
    let body = "{\"event\":\"transfer.settled\",\"id\":42}";
    let ts_ok = "1700000100";
    var msg: u8[>..] = []; msg.append(ts_ok); msg.push('.'); msg.append(body);
    let mac = crypto::hmac_sha256(secret, msg[..]);
    let hex = "0123456789abcdef";
    var sig: u8[64] = [0; 64];
    for i in 0..32 { sig[i * 2] = hex[(mac[i] >> 4) as i64]; sig[i * 2 + 1] = hex[(mac[i] & 15) as i64]; }

    var tc = web_rt::TestClient {};
    web_rt::test_client_init(tc, "hooks.local", (ctx.seed & 1) == 1);
    var res = web_rt::TestRes {};
    var obs = WebhookObs {};
    spec::scenario_observe(ctx, "webhook", "", "", obs, "init");

    let hdr_ok = if tc.use_h2 {
        str("authorization: hmac ", ts_ok, ".", sig[..],
            "\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    } else {
        str("x-webhook-ts: ", ts_ok, "\r\nx-webhook-sig: ", sig[..],
            "\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    };
    let ok1 = web_rt::test_call_ctx(ctx, tc, "POST", "/acme.ledger.v1.LedgerService/Transfer",
                                    res, body, "application/json", hdr_ok[..]) { c => recipe_webhook_handler(c); };
    obs.status = res.status;
    obs.accepted = if res.status == 200 { 1 } else { 0 };
    obs.traced = true;
    spec::scenario_observe(ctx, "client", "webhook", "AcceptSigned", obs);
    let _ = spec::scenario_always(ctx, "valid_hmac_200", ok1 && res.status == 200);

    let hdr_stale = if tc.use_h2 {
        str("authorization: hmac 1700000900.", sig[..],
            "\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    } else {
        str("x-webhook-ts: 1700000900\r\nx-webhook-sig: ", sig[..],
            "\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    };
    let ok2 = web_rt::test_call_ctx(ctx, tc, "POST", "/acme.ledger.v1.LedgerService/Transfer",
                                    res, body, "application/json", hdr_stale[..]) { c => recipe_webhook_handler(c); };
    obs.status = res.status;
    obs.rejected = if res.status == 401 { 1 } else { 0 };
    spec::scenario_observe(ctx, "client", "webhook", "RejectStale", obs);
    let _ = spec::scenario_then(ctx, "stale_replay_401", ok2 && res.status == 401);
    spec::scenario_sometimes(ctx, "h2_exercised", tc.use_h2);
}

fn main() {
    // 1. Flight-lite HTTP/2 + HTTP/1.1 multi-batch Arrow IPC framing (DuckDB/Polars zero-copy wire).
    var tbl = gfork_columns::Table {};
    let ids: u32[4] = [1, 2, 3, 4];
    assert(gfork_columns::append_col_u32(tbl, "id", ids[..]));
    let arrow = arrow_ipc::write_stream(tbl, false);
    assert(arrow.len > 0);
    var h2_out: u8[>..] = [];
    web_rt::flight_write_h2_start(h2_out, 1);
    web_rt::flight_write_h2_batch(h2_out, 1, arrow[..], true);
    assert(arrow_frame_grew(h2_out.len, arrow.len));

    // 2. Connect-JSON route parser (`POST /acme.ledger.v1.LedgerService/Transfer`).
    let svc, meth, ok_c = web_rt::connect_parse_route("/acme.ledger.v1.LedgerService/Transfer");
    assert(ok_c && svc == "acme.ledger.v1.LedgerService" && meth == "Transfer");

    // 3. Constant-time HMAC-SHA256 Webhook ACL with replay-skew rejection!
    let secret = "whsec_live_test_key";
    let ts_hdr = "1700000100";
    let body = "{\"event\":\"transfer.settled\",\"id\":42}";
    var msg: u8[>..] = []; msg.append(ts_hdr); msg.push('.'); msg.append(body);
    let mac = crypto::hmac_sha256(secret, msg[..]);
    let hex = "0123456789abcdef";
    var sig: u8[64] = [0; 64];
    for i in 0..32 { sig[i * 2] = hex[(mac[i] >> 4) as i64]; sig[i * 2 + 1] = hex[(mac[i] & 15) as i64]; }
    assert(web_rt::webhook_verify_hmac(secret, ts_hdr, sig[..], body, 1700000120, 300));
    assert(!web_rt::webhook_verify_hmac(secret, ts_hdr, sig[..], body, 1700000900, 300)); // Stale replay rejected!

    // 4. Inbound W3C `traceparent` parser on `web_rt::Ctx`.
    var ctx = web_rt::Ctx {};
    ctx.rbuf.append("GET /api HTTP/1.1\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n\r\n");
    let tc, ok_tp = web_rt::req_traceparent(ctx);
    assert(ok_tp && (tc.flags & 1) == 1);
    #if !BUILD_RELEASE { assert(::spec_run_scenarios()); }
    print("PASS: recipe_03_flight_connect_webhook");
}
