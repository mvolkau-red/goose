// Cluster Recipe 03 (`CP-146`): Flight-Lite H2/H1 Arrow IPC Streaming, Connect-JSON,
// Verified HMAC Webhook ACL & W3C `traceparent` Propagation.
import std, crypto, log, gfork_columns, arrow_ipc, web_rt;

pure fn arrow_frame_grew(framed: i64, raw: i64) -> bool
requires raw > 0
ensures result == (framed > raw) {
    return framed > raw;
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
    print("PASS: recipe_03_flight_connect_webhook");
}
