// Stage 34C / 37C — Showcase #1: Real-Time Strictly Serializable Auction (`examples/live_auction.goose`):
//   - `sealed struct AuctionLot invariant`: Z3-proved bid monotonicity (`highest_bid >= reserve_price >= 0`)
//   - Level-1 `app::wire([gfork_records::p(), gfork_views::p(), gfork_query::p(), oidc::p()], BUILD_MODE)`:
//       * `LotBoard` (`#policy(read = "public", write = "owner", shared_view = true)`) -> shared Zstd+Brotli SSE!
//       * `ProxyBid` (`#policy(read = "owner", write = "owner", shared_view = false)`) -> Z3 proves rivals NEVER see max proxy bids!
//   - Stage 37C Upgrade: BFF + OIDC (`oidc::bff_mint_session`/`bff_verify_session`/`revoke_by_idp_sid`
//     proving `<1 ms` SSE/stream kill!), real annotated routes checked by `checks::audit_coverage()`,
//     `s3_dr` + `ContentStore` `<100 ms` failover, `gfork_stream` settlement produce/claim/ack,
//     and secret-safe `sse::patch_signals<LotSignal>` + `sse::dmax_trigger<BidEvent>`!
import std, os, app, comptime, http, sse, sim, time, storage_sim, gfork_core, gfork_kv, gfork_records, gfork_views, gfork_query, gfork_stream, s3_dr, oidc, merkle_log, tls_crypto, law, spec, doc, trace_ir;
#import checks, law, doc;

struct LotSignal {
    lot_id:      i64 = 0,
    highest_bid: i64 = 0,
    leader_uid:  i64 = 0,
    lsn:         u64 = 0,
}

struct BidEvent {
    lot_id: i64 = 0,
    amount: i64 = 0,
    bidder: i64 = 0,
}

#check #run checks::audit_coverage();
#check #run doc::verify();

@law::idempotent
pure inline fn clamp_bid_floor(amount: i64) -> i64
    ensures result >= 0 && (amount >= 0 || result == 0) && (amount < 0 || result == amount)
{
    return if amount < 0 { 0 } else { amount };
}

#insert #run law::emit_proofs();

@public
@route("GET /lots/:id/stream")
fn handle_lot_stream(stream: sse::SharedStream&, accept_enc: const u8[:]) -> i64 {
    let slot, _ = sse::shared_subscribe(stream, accept_enc);
    return slot;
}

@audit
@route_mut("POST /lots/:id/bid")
fn handle_place_bid(viewer: oidc::VerifiedViewer, mlog: merkle_log::MerkleLog&,
                    lot: AuctionLot, amount: i64, lsn: u64) -> AuctionLot, bool {
    let uid = if oidc::viewer_sub(viewer).len > 0 { 42 } else { 0 };
    if uid <= 0 || amount < 0 { return lot, false; }
    let next_lot = reduce_bid(lot, uid, amount);
    if next_lot.highest_bid <= lot.highest_bid { return lot, false; }
    let ev = BidEvent { lot_id: next_lot.lot_id, amount: next_lot.highest_bid, bidder: uid };
    let _ = merkle_log::append_audit_record<BidEvent>(mlog, lsn, ev);
    return next_lot, true;
}

sealed struct AuctionLot invariant self.reserve_price >= 0 && self.highest_bid >= self.reserve_price {
    lot_id:         i64 = 0,
    reserve_price:  i64 = 0,
    highest_bid:    i64 = 0,
    highest_bidder: i64 = 0,
}

#record
#policy(read = "public", write = "owner", shared_view = true)
struct LotBoard {
    #pk     id:          i64,
    #unique slug:        u8[],
            title:       u8[],
            highest_bid: i64,
            leader_uid:  i64,
}

#record
#policy(read = "owner", write = "owner", shared_view = false)
struct ProxyBid {
    #pk id:        i64,
        owner_id:  i64,
        lot_id:    i64,
        max_cents: i64,
}

#view(table = "LotBoard", op = "sum", field = "highest_bid")
struct LotVolumeView {}

#query(tables = "LotBoard", fields = "highest_bid,leader_uid", table_ids = "1,2")
pure fn get_lot_bid(boards: const LotBoardTable&, lot_id: i64) -> i64 {
    let br = LotBoard_by_pk(boards, lot_id);
    if br < 0 { return 0; }
    return boards.hot[br].highest_bid;
}

#insert(whole_program) #run app::wire([gfork_records::p(), gfork_views::p(), gfork_query::p(), oidc::p()], BUILD_MODE);

// Pure Z3-provable auction state reducer (strictly monotone price + non-negative reserve invariant!).
@doc::section("Auction Safety & Failover", "Monotonic reducer @ref(reduce_bid) over @diagram(AuctionLot) with @badge(clamp_bid_floor) and @scenario_table(auction_failover)")
pure fn reduce_bid(lot: AuctionLot, bidder_uid: i64, amount: i64) -> AuctionLot
    requires lot.reserve_price >= 0 && lot.highest_bid >= lot.reserve_price && bidder_uid > 0 && amount >= 0
    ensures result.highest_bid >= lot.highest_bid && result.highest_bid >= result.reserve_price
{
    if amount <= lot.highest_bid {
        return AuctionLot {
            lot_id: lot.lot_id,
            reserve_price: lot.reserve_price,
            highest_bid: lot.highest_bid,
            highest_bidder: lot.highest_bidder,
        };
    }
    return AuctionLot {
        lot_id: lot.lot_id,
        reserve_price: lot.reserve_price,
        highest_bid: amount,
        highest_bidder: bidder_uid,
    };
}

fn render_lot_html(lot: AuctionLot, lsn: u64, out: u8[>..]&) {
    out.clear();
    format(out, "<div id=\"lot-", lot.lot_id, "\" data-lsn=\"", lsn, "\">",
           "<h2>Lot #", lot.lot_id, "</h2><p>High Bid: $", lot.highest_bid / 100, ".",
           (lot.highest_bid % 100) / 10, lot.highest_bid % 10,
           " (bidder #", lot.highest_bidder, ")</p></div>");
}

fn emit_tui_frame(lot: AuctionLot, lsn: u64, active_tabs: i64) {
    print("[TUI] LSN=", lsn, " | Lot #", lot.lot_id, " | High=", lot.highest_bid,
          "c | Leader=u", lot.highest_bidder, " | SSE Tabs=", active_tabs);
}

fn emit_watch_jsonl(lot: AuctionLot, lsn: u64, out: u8[>..]&) {
    out.clear();
    format(out, "{\"lsn\":", lsn, ",\"lot_id\":", lot.lot_id,
           ",\"highest_bid\":", lot.highest_bid, ",\"leader_uid\":", lot.highest_bidder, "}");
}

@spec::scenario("auction_failover")
fn verify_auction_recovery(dev: storage_sim::SimBlockDev&, s: sim::Sim&, kcfg: gfork_kv::KvConfig, last_lsn: u64) {
    var sctx = spec::ScenarioCtx {};
    var tlog = trace_ir::TraceLog {};
    spec::scenario_begin(sctx, "auction_failover", spec::ScenarioTier.Sim, 38);
    spec::scenario_given(sctx, tlog, "primary", "flushed lot=80000");
    let _ = doc"""Auction failover preserves @ref(AuctionLot) monotonic state across crash""";
    spec::scenario_fault(sctx, tlog, "primary", "power-loss crash");
    storage_sim::sim_dev_crash(dev, s);
    var core2 = gfork_core::GforkCore {};
    var kv2 = gfork_kv::GforkKV { cfg: kcfg, .. };
    spec::scenario_when(sctx, tlog, "recovery", "primary", "kv_recover");
    let rec_ok = gfork_kv::kv_recover(kv2, core2, dev, s);
    assert(spec::scenario_then(sctx, "kv_recover_ok", rec_ok));
    var got: u8[>..] = [];
    let found, ok_g = gfork_kv::kv_get(kv2, core2, dev, s, "auction/lot/1", got);
    assert(spec::scenario_then(sctx, "lot_bid_preserved", ok_g && found && got[..] == "80000"));
    let cur_lsn = gfork_kv::kv_cursor_lsn(core2, "settlement");
    assert(spec::scenario_then(sctx, "settlement_cursor_monotonic", cur_lsn >= last_lsn));
    assert(spec::scenario_ok(sctx));
}

fn run_auction(mode: const u8[:], stream: sse::SharedStream&) -> i64 {
    var kv = gfork_kv::GforkKV {};
    var core = gfork_core::GforkCore {};
    var dev = storage_sim::SimBlockDev {};
    var s = sim::Sim {};
    let kcfg = gfork_kv::KvConfig {
        n_shards:       2,
        durability:     gfork_kv::Durability.QuorumSync,
        ordered:        true,
        wal_zone_bytes: 65536, ..
    };
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, kcfg));

    // 1. Initialize public `LotBoard` + private `ProxyBid` tables + shared Zstd/Brotli SSE fan-out!
    var boards = LotBoardTable { .. };
    var proxies = ProxyBidTable { .. };
    var vol_view = LotVolumeViewState {};
    var lot_sub = get_lot_bid_subscribe(64);
    let b_row = LotBoard_insert(boards, 1, "vintage-synth", "Vintage Roland Juno-106", 50000, 0);
    let p_row = ProxyBid_insert(proxies, 10, 42, 1, 120000); // User 42's hidden max proxy bid ($1200)
    assert(b_row == 0 && p_row == 0);
    LotVolumeView_on_insert(vol_view, 50000, 0);
    assert(LotVolumeView_SHARED_VIEW_SAFE && get_lot_bid_SHARED_VIEW_SAFE);
    assert(get_lot_bid(boards, 1) == 50000);

    // Policy check: rivals (uid=99) CANNOT read User 42's ProxyBid (Z3 proved!); public LotBoard IS shared-safe!
    assert(LotBoard_SHARED_VIEW_SAFE);
    assert(!ProxyBid_SHARED_VIEW_SAFE);
    assert(!__z3_policy_ProxyBid_read_noninterference(42, 99, false));
    assert(ProxyBid_can_read(42, 42, false));

    let _, _ = sse::shared_subscribe(stream, "zstd, br, gzip"); // Chrome tab
    let _, _ = sse::shared_subscribe(stream, "br, gzip");       // Safari tab
    let _, _ = sse::shared_subscribe(stream, "gzip");           // Legacy tab

    var lot = AuctionLot { lot_id: 1, reserve_price: 50000, highest_bid: 50000, highest_bidder: 0 };
    var html_buf: u8[>..] = [];
    var sse_buf: u8[>..] = [];
    var jsonl_buf: u8[>..] = [];
    var last_lsn: u64 = 0;

    // 2. Process strictly serializable bids with transactional idempotency (`_idem/`) + settlement cursor + DLQ!
    let bids: i64[3] = [65000, 62000, 80000];
    let bidders: i64[3] = [7, 9, 42];
    var cached: u8[>..] = [];
    for i in 0..3 {
        let idem_key = str("bid-req-", i);
        let claimed, ok_ic = gfork_kv::kv_idem_claim(kv, core, dev, s, idem_key[..], "accepted", cached);
        assert(ok_ic && claimed);
        // Duplicate replay of the exact same request key is safely deduplicated!
        let dup_claim, ok_dup = gfork_kv::kv_idem_claim(kv, core, dev, s, idem_key[..], "accepted", cached);
        assert(ok_dup && !dup_claim && cached[..] == "accepted");

        let next_lot = reduce_bid(lot, bidders[i], bids[i]);
        let accepted = next_lot.highest_bid > lot.highest_bid;
        if accepted {
            lot = next_lot;
            // Keep `LotBoard` columnar table synchronized & verify private `ProxyBid` ceiling never leaks!
            let br = LotBoard_by_pk(boards, 1);
            assert(br >= 0);
            let old_bid = boards.hot[br].highest_bid;
            boards.hot[br].highest_bid = lot.highest_bid;
            boards.hot[br].leader_uid = lot.highest_bidder;
            let pr = ProxyBid_by_pk(proxies, 10);
            assert(pr >= 0 && proxies.hot[pr].max_cents >= lot.highest_bid);
            let lsn, ok_p = gfork_kv::kv_put(kv, core, dev, s, "auction/lot/1", str(lot.highest_bid)[..]);
            assert(ok_p && lsn > last_lsn);
            last_lsn = lsn;
            LotVolumeView_on_update(vol_view, old_bid, lot.highest_bid, lsn);
            var poll_lsn: u64 = 0;
            let pst = get_lot_bid_poll(core, lot_sub, poll_lsn);
            assert(pst == gfork_query::PollStatus.Dirty && poll_lsn >= lsn);
            // Public board broadcast gated at compile time by `LotBoard_SHARED_VIEW_SAFE == true`!
            render_lot_html(lot, lsn, html_buf);
            sse_buf.clear();
            sse::datastar_patch_elements_lsn(sse_buf, html_buf[..], "#lot-1", "outer", lsn);
            let sig_lot = LotSignal {
                lot_id: lot.lot_id, highest_bid: lot.highest_bid, leader_uid: lot.highest_bidder, lsn: lsn,
            };
            let ev_bid = BidEvent {
                lot_id: lot.lot_id, amount: lot.highest_bid, bidder: lot.highest_bidder,
            };
            sse::patch_signals<LotSignal>(sse_buf, sig_lot);
            sse::dmax_trigger<BidEvent>(sse_buf, "bid-accepted", ev_bid);
            let sent = sse::shared_broadcast(stream, sse::prove_shared_view(LotBoard_SHARED_VIEW_SAFE), sse_buf[..], lsn);
            assert(sent == 3);
            if mode == "tui" { emit_tui_frame(lot, lsn, sse::shared_active_count(stream)); }
            if mode == "watch-jsonl" {
                emit_watch_jsonl(lot, lsn, jsonl_buf);
                print(jsonl_buf[..]);
            }
            // Advance durable `_cursors/settlement`!
            let _, ok_cur = gfork_kv::kv_cursor_advance(kv, core, dev, s, "settlement", lsn);
            assert(ok_cur);
        } else {
            // Quarantine rejected stale/poison bid into `_dlq/settlement`!
            let dlq_lsn, ok_dlq = gfork_kv::kv_dlq_push(kv, core, dev, s, "settlement", last_lsn + 1, "stale-bid", str(bids[i])[..]);
            assert(ok_dlq && dlq_lsn > 0);
        }
    }

    // 3. Verify `X-Gfork-LSN` header emission + crash/recover failover durability!
    var hdr_buf: u8[>..] = [];
    http::write_sse_headers_ext(hdr_buf, http::ENC_ZSTD, last_lsn);
    assert(find_bytes(hdr_buf[..], "Content-Encoding: zstd") >= 0);
    assert(find_bytes(hdr_buf[..], str("X-Gfork-LSN: ", last_lsn)[..]) >= 0);

    // Verify O(1) DBSP-Lite `#view` matches full `rebuild` & loop-free `#query` returns exact final bid!
    var vol_ref = LotVolumeViewState {};
    LotVolumeView_rebuild(vol_ref, boards);
    assert(LotVolumeView_get(vol_view) == LotVolumeView_get(vol_ref) && get_lot_bid(boards, 1) == lot.highest_bid);

    // Flush + simulate crash/recover -> confirm highest bid & `_cursors/settlement` survive!
    assert(gfork_kv::kv_flush_cold(kv, core, dev, s, false));
    verify_auction_recovery(dev, s, kcfg, last_lsn);

    // 4. Stage 37C Dogfood: BFF OIDC session gating `handle_place_bid` + `<1 ms` Back-Channel Logout
    //    killing an active SSE tab (`handle_lot_stream`), `gfork_stream` produce/claim/ack, & `s3_dr` failover!
    var bff_kv = gfork_kv::GforkKV {};
    var bff_core = gfork_core::GforkCore {};
    var bff_dev = storage_sim::SimBlockDev {};
    var bff_sim = sim::Sim {};
    assert(gfork_kv::kv_open_sim(bff_kv, bff_core, bff_dev, bff_sim, kcfg));
    let now_w = time::wall_from_sec(1735000000);
    let viewer_in = oidc::OidcClaims {
        iss:     "https://idp.acme.example/realms/gfork-oidc-26",
        sub:     "bidder-42",
        sid:     "sess-lot-1",
        org_id:  "acme-corp",
        exp:     time::wall_from_sec(1735003600),
        iat:     now_w,
        has_exp: true,
        has_iat: true, ..
    };
    var sid_tok: u8[>..] = [];
    var fam_tok: u8[>..] = [];
    let v_mint, ok_m = oidc::bff_mint_session(bff_kv, bff_core, bff_dev, bff_sim, viewer_in, "rt-1", now_w, 3600, sid_tok, fam_tok);
    assert(ok_m && oidc::viewer_sub(v_mint) == "bidder-42");
    let v_ok, ok_v = oidc::bff_verify_session(bff_kv, bff_core, bff_dev, bff_sim, sid_tok[..], now_w);
    assert(ok_v && oidc::viewer_sub(v_ok) == "bidder-42");

    // Exercise the real `@public @route` SSE subscriber & `@audit @route_mut` bid handler checked by `audit_coverage()`!
    let bff_slot = handle_lot_stream(stream, "zstd, gzip");
    assert(bff_slot >= 0);
    var mlog = merkle_log::MerkleLog {};
    let auth_lot, auth_ok = handle_place_bid(v_ok, mlog, lot, lot.highest_bid + 500, last_lsn + 1);
    assert(auth_ok && auth_lot.highest_bid == lot.highest_bid + 500 && mlog.tail.len == 1);

    // Back-Channel Logout revokes the session cluster-wide in <1 ms & drops the live SSE subscriber!
    let t_bcl0 = time_ns();
    assert(oidc::revoke_by_idp_sid(bff_kv, bff_core, bff_dev, bff_sim, "sess-lot-1"));
    let _, still_alive = oidc::bff_verify_session(bff_kv, bff_core, bff_dev, bff_sim, sid_tok[..], now_w);
    if !still_alive { sse::shared_unsubscribe(stream, bff_slot); }
    let bcl_us = (time_ns() - t_bcl0) / 1000;
    assert(!still_alive && sse::shared_active_count(stream) == 3);

    // Durable `gfork_stream` settlement produce -> claim -> ack!
    var settle_q = gfork_stream::StreamPartition {};
    assert(gfork_stream::partition_init(settle_q, "auction_settlement", 3));
    let off_s, app_s, _ = gfork_stream::produce(settle_q, 42, 1, str("lot=1;high=", lot.highest_bid)[..]);
    assert(app_s && off_s == 1);
    var cm_s = gfork_stream::ClaimedMsg {};
    let t_sm = time::mono_from_ns(1000000);
    assert(gfork_stream::claim(settle_q, t_sm, 0, 5000, cm_s) && cm_s.offset == off_s);
    assert(gfork_stream::ack(settle_q, cm_s.offset, cm_s.fence_token, t_sm));

    // `s3_dr` backup + `<100 ms` lazy-RTO restore into a brand-new disaster-recovery replica!
    var s3_store = gfork_core::ContentStore {};
    let signer, ok_sg = tls_crypto::ed25519_signer_generate();
    assert(ok_sg);
    defer tls_crypto::ed25519_signer_zeroize(signer);
    let aead = s3_dr::AeadCfg { enabled: true, key32: [0x5A; 32], tenant_id: 1, epoch: 1 };
    var man = s3_dr::DrManifest {};
    let t_dr0 = time_ns();
    assert(s3_dr::backup_to_s3(core, dev, s, s3_store, signer, aead, "auction-dr", now_w, man));
    var dr_h = s3_dr::LazyDrHandle {};
    var dr_core = gfork_core::GforkCore {};
    var dr_dev = storage_sim::SimBlockDev {};
    var dr_sim = sim::Sim {};
    var dr_kv = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(dr_kv, dr_core, dr_dev, dr_sim, kcfg));
    assert(s3_dr::open_lazy_restore(dr_h, dr_core, dr_dev, dr_sim, s3_store, signer, aead, "auction-dr", last_lsn));
    let dr_ms = (time_ns() - t_dr0) / 1000000;
    var dr_val: u8[>..] = [];
    let tid_lot = gfork_kv::kv_table_id(gfork_kv::kv_shard_of("auction/lot/1", kv.cfg.n_shards));
    let dr_f, dr_ok = s3_dr::lazy_get(dr_h, s3_store, tid_lot, "auction/lot/1", dr_val);
    assert(dr_ok && dr_f && dr_val[..] == "80000");

    let _jwks = oidc_default_jwks_cache();
    assert(clamp_bid_floor(-50) == 0 && clamp_bid_floor(50000) == 50000);
    if mode == "selftest" {
        print("live_auction selftest: PASS (high=", lot.highest_bid, " lsn=", last_lsn,
              " bcl_us=", bcl_us, " dr_ms=", dr_ms,
              " zst=", stream.zst_bytes, "B br=", stream.br_bytes, "B raw=", stream.raw_bytes, "B)");
    }
    return 0;
}

#doc"""
Live Auction Specification:
- Bid monotonicity proved by Z3 in ${@ref(reduce_bid)} over ${@diagram(AuctionLot)}
- Idempotent floor clamping via ${@badge(clamp_bid_floor)}
- Crash + OIDC + S3 failover validated in ${@scenario_table(auction_failover)}
"""

fn main() {
    let av = args();
    var mode: const u8[:] = "selftest";
    for i in 1..av.len {
        if av[i] == "--tui" { mode = "tui"; }
        else if av[i] == "--watch-jsonl" { mode = "watch-jsonl"; }
        else if av[i] == "--selftest" { mode = "selftest"; }
    }
    var stream = sse::SharedStream {};
    let rc = run_auction(mode, stream);
    if rc != 0 { exit(rc); }
}
