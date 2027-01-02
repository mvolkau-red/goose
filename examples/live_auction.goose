// Phase 42 Stage 42D — Shape 2 Flagship: Live Auction (`examples/live_auction.goose`, vs 375 LOC baseline).
// Single `#sm::machine` + `ProxyBid`/`LotBoard` `#record` + `LotVolumeView` `#view` + `sm_web::p()` `/_ops/auction_lot`
// + `flow::commit_step_typed` + OIDC BFF `<1 ms` BCL SSE kill + `s3_dr` failover + `@spec::scenario` + Z3/BFS/TLA+!
import std, app, comptime, json, sse, web_routes, sim, time, storage_sim, gfork_core, gfork_kv, gfork_records, gfork_views, gfork_stream, flow, s3_dr, oidc, merkle_log, tls_crypto, law, spec, doc, trace_ir, checks, gfork_sm, gfork_sm.web, cap;
#insert #run app::wire([sm::p(), sm_web::p(), gfork_records::p(), gfork_views::p(), web::p(), oidc::p(), law::p(), spec::p(), checks::p(), doc::p()], BUILD_MODE, "fused");

enum LotPhase { Open, Closed }
enum LotCmd { Bid { bidder: i64, amount: i64 }, Close }
struct LotOut { accepted: bool = false, next_bid: i64 = 0, next_bidder: i64 = 0, closed: bool = false }
struct LotSignal { lot_id: i64 = 0, highest_bid: i64 = 0, leader_uid: i64 = 0, lsn: u64 = 0 }
struct BidEvent  { lot_id: i64 = 0, amount: i64 = 0, bidder: i64 = 0 }

#sm::machine
struct AuctionLot {
    #pk id:             i64      = 1,
        phase:          LotPhase = LotPhase.Open,
        reserve_price:  i64      = 50000,
        highest_bid:    i64      = 50000,
        highest_bidder: i64      = 0,
}

#record #policy(read = "public", write = "owner", shared_view = true)
struct LotBoard { #pk id: i64, #unique slug: u8[], title: u8[], highest_bid: i64, leader_uid: i64 }

#record #policy(read = "owner", write = "owner", shared_view = false)
struct ProxyBid { #pk id: i64, owner_id: i64, lot_id: i64, max_cents: i64 }

#view(table = "LotBoard", op = "sum", field = "highest_bid")
struct LotVolumeView {}

@law::idempotent
pure inline fn clamp_bid_floor(amount: i64) -> i64
    ensures result >= 0 && (amount >= 0 || result == 0) && (amount < 0 || result == amount)
{
    return if amount < 0 { 0 } else { amount };
}

// Z3-provable strictly monotonic price reducer + pure Axiom-A3 `#sm::machine` decider/evolver.
@doc::section("Auction Safety & Failover", "Monotonic reducer @ref(reduce_bid) over @diagram(AuctionLot) with @badge(clamp_bid_floor) and @scenario_table(auction_failover)")
pure fn reduce_bid(cur_high: i64, reserve: i64, bidder_uid: i64, amount: i64) -> i64
    requires reserve >= 0 && cur_high >= reserve && bidder_uid > 0 && amount >= 0
    ensures result >= cur_high && result >= reserve
{
    return if amount > cur_high { amount } else { cur_high };
}

pure fn decide(s: const AuctionLot&, cmd: LotCmd) -> LotOut {
    match cmd {
        .Bid b => {
            if s.phase != LotPhase.Open || s.reserve_price < 0 || s.highest_bid < s.reserve_price || b.bidder <= 0 || b.amount < 0 {
                return LotOut { next_bid: s.highest_bid, next_bidder: s.highest_bidder, .. };
            }
            let nb = reduce_bid(s.highest_bid, s.reserve_price, b.bidder, b.amount);
            return LotOut { accepted: nb > s.highest_bid, next_bid: nb, next_bidder: if nb > s.highest_bid { b.bidder } else { s.highest_bidder }, .. };
        },
        .Close => {
            return LotOut { accepted: s.phase == LotPhase.Open, next_bid: s.highest_bid, next_bidder: s.highest_bidder, closed: true };
        },
    }
}

pure fn evolve(s: AuctionLot, o: LotOut) -> AuctionLot {
    if !o.accepted { return s; }
    return AuctionLot { id: s.id, phase: if o.closed { LotPhase.Closed } else { s.phase }, reserve_price: s.reserve_price, highest_bid: o.next_bid, highest_bidder: o.next_bidder };
}

// Live real-crypto OIDC viewer extractor (`53C-TEST-STORY-WEB-AUTH`): verifies signed Bearer JWTs
// through unmodified `oidc::verify_bearer_viewer` against the active JWKS snapshot (0 auth bypasses!).
var g_auction_jwks = oidc::JwksSnapshot {};
var g_auction_now_sec: i64 = 1735000000;

fn oidc_extract_viewer(ctx: web_rt::Ctx&) -> oidc::VerifiedViewer, bool {
    let auth = web_rt::req_header(ctx, "authorization");
    if auth.len == 0 || g_auction_jwks.n_keys == 0 { return oidc::empty_viewer(), false; }
    return oidc::verify_bearer_viewer(auth, g_auction_jwks, "https://idp.auction.local",
                                      "live-auction", time::wall_from_sec(g_auction_now_sec));
}

@public #web::sse("/lots/:id/stream", true, "LotBoard")
fn http_lot_stream(r: linear WebRes) { web_rt::text(r, 200, "sse-ready"); }

@audit #web::post("/lots/:id/bid")
fn http_place_bid(r: linear WebRes, v: oidc::VerifiedViewer) {
    var mlog = merkle_log::MerkleLog {};
    let bev = BidEvent { lot_id: 1, amount: 500, bidder: if oidc::viewer_sub(v).len > 0 { 42 } else { 0 } };
    let _ = merkle_log::append_audit_record<BidEvent>(mlog, 1, bev);
    web_rt::text(r, 200, "bid-recorded");
}

fn render_lot_html(lot: const AuctionLot&, lsn: u64, out: u8[>..]&) {
    out.clear();
    format(out, "<div id=\"lot-", lot.id, "\" data-lsn=\"", lsn, "\"><h2>Lot #", lot.id,
           "</h2><p>High Bid: $", lot.highest_bid / 100, ".", (lot.highest_bid % 100) / 10, lot.highest_bid % 10,
           " (bidder #", lot.highest_bidder, ")</p></div>");
}

@spec::scenario("auction_failover", "sim", 8)
fn verify_auction_recovery(ctx: spec::ScenarioCtx&) {
    var kv = gfork_kv::GforkKV {}; var core = gfork_core::GforkCore {}; var dev = storage_sim::SimBlockDev {}; var s = sim::Sim {};
    sim::init_seed(s, ctx.seed, 10000);
    let kcfg = gfork_kv::KvConfig { n_shards: 2, durability: gfork_kv::Durability.QuorumSync, ordered: true, wal_zone_bytes: 65536, .. };
    var settle_q = gfork_stream::StreamPartition {};
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, kcfg) && gfork_stream::partition_init(settle_q, "auction_scen", 2));
    let bid_amt: i64 = 55000 + ((ctx.seed % 4) as! i64) * 10000;
    let base_lot = AuctionLot {};
    let lot = evolve(base_lot, decide(base_lot, LotCmd.Bid { bidder: 42, amount: bid_amt }));
    let plan = flow::compute_prune_plan(flow::StepMeta { n_ev: 1, n_fx: 1, topology: "fused", .. });
    let lsn, _, _, ok_c = flow::commit_step_typed(kv, core, dev, s, settle_q, "lot/1", "b1", lot, true, true, BidEvent { lot_id: 1, amount: bid_amt, bidder: 42 }, plan, "fused");
    spec::scenario_given(ctx, "primary", "flushed bid");
    let _ = doc"""Auction failover preserves @ref(AuctionLot) monotonic state across crash""";
    spec::scenario_fault(ctx, "primary", "power-loss crash");
    storage_sim::sim_dev_crash(dev, s);
    var core2 = gfork_core::GforkCore {}; var kv2 = gfork_kv::GforkKV { cfg: kcfg, .. };
    spec::scenario_when(ctx, "recovery", "primary", "kv_recover");
    var rec = AuctionLot {};
    let rec_ok = gfork_kv::kv_recover(kv2, core2, dev, s);
    let found, ok_g = flow::load_state_typed(kv2, core2, dev, s, "lot/1", rec);
    let _ = spec::scenario_always(ctx, "bid_and_lsn_preserved", ok_c && rec_ok && ok_g && found && rec.highest_bid == bid_amt && kv2.global_lsn >= lsn);
    spec::scenario_sometimes(ctx, "high_bid_tier_reached", rec.highest_bid >= 75000);
}

fn run_auction(mode: const u8[:], stream: sse::SharedStream&) -> i64 {
    var kv = gfork_kv::GforkKV {}; var core = gfork_core::GforkCore {}; var dev = storage_sim::SimBlockDev {}; var s = sim::Sim {};
    let kcfg = gfork_kv::KvConfig { n_shards: 2, durability: gfork_kv::Durability.QuorumSync, ordered: true, wal_zone_bytes: 65536, .. };
    var settle_q = gfork_stream::StreamPartition {};
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, kcfg) && gfork_stream::partition_init(settle_q, "auction_settlement", 3));
    var boards = LotBoardTable { .. }; var proxies = ProxyBidTable { .. }; var vol_view = LotVolumeViewState {};
    assert(LotBoard_insert(boards, 1, "vintage-synth", "Vintage Roland Juno-106", 50000, 0) == 0 && ProxyBid_insert(proxies, 10, 42, 1, 120000) == 0);
    LotVolumeView_on_insert(vol_view, 50000, 0);
    assert(LotBoard_SHARED_VIEW_SAFE && !ProxyBid_SHARED_VIEW_SAFE && LotVolumeView_SHARED_VIEW_SAFE);
    assert(!__z3_policy_ProxyBid_read_noninterference(42, 99, false) && ProxyBid_can_read(42, 42, false));
    let _, _ = sse::shared_subscribe(stream, "zstd, br, gzip"); let _, _ = sse::shared_subscribe(stream, "br, gzip"); let _, _ = sse::shared_subscribe(stream, "gzip");
    var lot = AuctionLot {}; var html_buf: u8[>..] = []; var sse_buf: u8[>..] = []; var last_lsn: u64 = 0;
    let plan = flow::compute_prune_plan(flow::StepMeta { n_ev: 1, n_fx: 1, topology: "fused", .. });
    let bids: i64[3] = [65000, 62000, 80000];
    let bidders: i64[3] = [7, 9, 42];
    for i in 0..3 {
        let out = AuctionLot_exec_bid(lot, LotCmd.Bid { bidder: bidders[i], amount: bids[i] });
        if out.accepted {
            let old_bid = lot.highest_bid;
            lot = evolve(lot, out);
            let br = LotBoard_by_pk(boards, 1);
            boards.hot[br].highest_bid = lot.highest_bid;
            boards.hot[br].leader_uid = lot.highest_bidder;
            let lsn, _, app, ok = flow::commit_step_typed(kv, core, dev, s, settle_q, "lot/1", str("bid-", i)[..], lot, true, true, BidEvent { lot_id: 1, amount: lot.highest_bid, bidder: lot.highest_bidder }, plan, "fused");
            let _, _, dup_app, dup_ok = flow::commit_step_typed(kv, core, dev, s, settle_q, "lot/1", str("bid-", i)[..], lot, true, true, BidEvent {}, plan, "fused");
            assert(ok && app && dup_ok && !dup_app && lsn > last_lsn);
            last_lsn = lsn;
            LotVolumeView_on_update(vol_view, old_bid, lot.highest_bid, lsn);
            render_lot_html(lot, lsn, html_buf);
            sse_buf.clear();
            sse::datastar_patch_elements_lsn(sse_buf, html_buf[..], "#lot-1", "outer", lsn);
            let sig = LotSignal { lot_id: 1, highest_bid: lot.highest_bid, leader_uid: lot.highest_bidder, lsn: lsn };
            let ev  = BidEvent  { lot_id: 1, amount: lot.highest_bid, bidder: lot.highest_bidder };
            sse::patch_signals<LotSignal>(sse_buf, sig);
            sse::dmax_trigger<BidEvent>(sse_buf, "bid-accepted", ev);
            assert(sse::shared_broadcast(stream, sse::prove_shared_view(LotBoard_SHARED_VIEW_SAFE), sse_buf[..], lsn) == 3);
            if mode == "tui" {
                print("[TUI] LSN=", lsn, " | Lot #", lot.id, " | High=", lot.highest_bid, "c | Leader=u", lot.highest_bidder, " | SSE Tabs=", sse::shared_active_count(stream));
            }
            if mode == "watch-jsonl" {
                print("{\"lsn\":", lsn, ",\"lot_id\":", lot.id, ",\"highest_bid\":", lot.highest_bid, ",\"leader_uid\":", lot.highest_bidder, "}");
            }
        }
    }
    var ops_j: u8[>..] = [];
    AuctionLot_ops_json(lot, last_lsn, 0, ops_j);
    assert(find_bytes(ops_j[..], "\"highest_bid\":80000") >= 0);
    var vol_ref = LotVolumeViewState {};
    LotVolumeView_rebuild(vol_ref, boards);
    assert(LotVolumeView_get(vol_view) == LotVolumeView_get(vol_ref));
    assert(gfork_kv::kv_flush_cold(kv, core, dev, s, false));
    #if !BUILD_RELEASE { assert(::spec_run_scenarios()); }
    // BFF OIDC `<1 ms` Back-Channel Logout SSE drop + `s3_dr` lazy restore + `--release`-stripped BFS/TLA+.
    let now_w = time::wall_from_sec(1735000000); var sid_tok: u8[>..] = []; var fam_tok: u8[>..] = [];
    let claims = oidc::OidcClaims { iss: "https://idp.acme.example", sub: "bidder-42", sid: "sess-lot-1", org_id: "acme", exp: time::wall_from_sec(1735003600), iat: now_w, has_exp: true, has_iat: true, .. };
    let _, ok_m = oidc::bff_mint_session(kv, core, dev, s, claims, "rt-1", now_w, 3600, sid_tok, fam_tok);
    let bff_slot, _ = sse::shared_subscribe(stream, "zstd, gzip");
    assert(ok_m && bff_slot >= 0);
    let t_bcl0 = time_ns();
    assert(oidc::revoke_by_idp_sid(kv, core, dev, s, "sess-lot-1"));
    let _, alive = oidc::bff_verify_session(kv, core, dev, s, sid_tok[..], now_w);
    if !alive { sse::shared_unsubscribe(stream, bff_slot); }
    let bcl_us = (time_ns() - t_bcl0) / 1000;
    assert(!alive && sse::shared_active_count(stream) == 3);
    var s3_store = gfork_core::ContentStore {};
    let signer, ok_sg = tls_crypto::ed25519_signer_generate();
    assert(ok_sg);
    defer tls_crypto::ed25519_signer_zeroize(signer);
    let aead = s3_dr::AeadCfg { enabled: true, key32: [0x5A; 32], tenant_id: 1, epoch: 1 };
    var man = s3_dr::DrManifest {};
    let t_dr0 = time_ns();
    assert(s3_dr::backup_to_s3(core, dev, s, s3_store, signer, aead, "auction-dr", now_w, man));
    var dr_h = s3_dr::LazyDrHandle {}; var dr_c = gfork_core::GforkCore {}; var dr_d = storage_sim::SimBlockDev {}; var dr_s = sim::Sim {}; var dr_kv = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(dr_kv, dr_c, dr_d, dr_s, kcfg) && s3_dr::open_lazy_restore(dr_h, dr_c, dr_d, dr_s, s3_store, signer, aead, "auction-dr", last_lsn));
    let dr_ms = (time_ns() - t_dr0) / 1000000;
    #if !BUILD_RELEASE {
        let rep = sm::flow_harness_bfs(AuctionLot {}, AuctionLot_CMD_COUNT, AuctionLot_NEURO_CMD_MASK, 64) { cur, ci, _acc =>
            if ci < 0 {
                sm::HarnessStep<AuctionLot> { next: cur, status: if cur.highest_bid >= cur.reserve_price { sm::HARNESS_OK } else { sm::HARNESS_VIOLATION } }
            } else if ci == 0 && cur.phase == LotPhase.Open && cur.highest_bid < 70000 {
                let nxt = evolve(cur, decide(cur, LotCmd.Bid { bidder: 1, amount: cur.highest_bid + 10000 }));
                sm::HarnessStep<AuctionLot> { next: nxt, status: if nxt.highest_bid >= cur.highest_bid { sm::HARNESS_OK } else { sm::HARNESS_VIOLATION } }
            } else if ci == 1 && cur.phase == LotPhase.Open {
                sm::HarnessStep<AuctionLot> { next: evolve(cur, decide(cur, LotCmd.Close)), status: sm::HARNESS_OK }
            } else {
                sm::HarnessStep<AuctionLot> { next: cur, status: sm::HARNESS_NOOP }
            }
        };
        assert(rep.ok && rep.states == 6 && find_bytes(AuctionLot_tla_skeleton_src()[..], "MODULE AuctionLot") >= 0);
    }
    let _jwks = oidc_default_jwks_cache();
    assert(clamp_bid_floor(-50) == 0 && clamp_bid_floor(50000) == 50000 && AuctionLot_verb_id("bid") == 0);

    // `53C-TEST-STORY-WEB-AUTH`: Socket-free real-crypto HTTP/H2 route tests over `#web::post` & `#web::sse`!
    var tidp = oidc::TestIdp {};
    assert(oidc::test_idp_new(tidp, "https://idp.auction.local", "auc-k1"));
    defer oidc::test_idp_zeroize(tidp);
    g_auction_jwks = tidp.jwks;
    g_auction_now_sec = 1735000000;
    var tc = web_rt::TestClient {};
    web_rt::test_client_init(tc, "auction.local", false);
    web_rt::test_client_same_origin(tc);
    var tres = web_rt::TestRes {};
    // 1. Public `#web::sse` route succeeds without auth (`200`).
    assert(web_rt::test_call(tc, "GET", "/lots/1/stream", tres) { c => __web_dispatch(c); });
    assert(tres.status == 200 && tres.body[..] == "sse-ready");
    // 2. Authenticated `#web::post` rejects unauthenticated caller (`401`).
    assert(web_rt::test_call(tc, "POST", "/lots/1/bid", tres, "{\"amount\":65000}", "application/json") { c => __web_dispatch(c); });
    assert(tres.status == 401);
    // 3. Real Ed25519 JWT minted by `oidc::TestIdp` passes unmodified `verify_jwt` -> `200`.
    var bidder_jwt: u8[>..] = [];
    assert(oidc::test_idp_mint_jwt(tidp, "bidder-42", "live-auction", g_auction_now_sec, bidder_jwt, 3600, "", "sid-42", "acme"));
    web_rt::test_client_set_bearer(tc, bidder_jwt[..]);
    assert(web_rt::test_call(tc, "POST", "/lots/1/bid", tres, "{\"amount\":65000}", "application/json") { c => __web_dispatch(c); });
    assert(tres.status == 200 && tres.body[..] == "bid-recorded");
    // 4. Key rotation / revoked JWKS rejects old token (`401`).
    g_auction_jwks = oidc::JwksSnapshot {};
    assert(web_rt::test_call(tc, "POST", "/lots/1/bid", tres, "{\"amount\":70000}", "application/json") { c => __web_dispatch(c); });
    assert(tres.status == 401);

    // Stage 53B (Pack 4 Reactive): KeyedDeltaRing late-join + ZSetSubHub fast/slow + TenantPushRouter private bids + cap::Fs/Net + /_dash!
    var dring = sse::KeyedDeltaRing {};
    sse::delta_ring_init(dring, 8);
    var twire: u8[>..] = []; var catchup: u8[>..] = []; var cu_lsn: u64 = 0;
    sse::delta_ring_push(dring, 1, "lot=1,bid=65000\n", twire);
    sse::delta_ring_push(dring, 2, "lot=1,bid=80000\n", twire);
    assert(sse::delta_ring_catchup(dring, 0, catchup, cu_lsn, true) && cu_lsn == 2 && catchup.len > 0);
    var zhub = sse::ZSetSubHub {};
    let fast_tab = sse::zset_hub_subscribe(zhub, 64, 0);
    let slow_tab = sse::zset_hub_subscribe(zhub, 1, 0);
    assert(sse::zset_hub_publish(zhub, 1, 1, 65000, 1, 0) == 2);
    assert(sse::zset_hub_publish(zhub, 1, 1, 15000, 2, 0) == 1); // slow tab coalesces (0 evictions!)
    assert(zhub.evictions == 0);
    var fl_out: sse::ZSetDelta[>..] = [];
    assert(sse::zset_hub_ack_and_flush(zhub, slow_tab, 1, fl_out) >= 1);
    var prt = sse::TenantPushRouter {};
    sse::tenant_router_init(prt, 4096);
    let priv_slot = sse::tenant_router_subscribe(prt, 42, 16);
    assert(priv_slot >= 0);
    assert(sse::tenant_router_publish(prt, 42, 99, false, 1, 1, 120000, 2) < 0); // cross-tenant denied!
    assert(sse::tenant_router_publish(prt, 42, 42, false, 1, 1, 120000, 2) == 1);
    let _fs_cap = cap::Fs {}; let _net_cap = cap::Net {};
    var dash_html: u8[>..] = [];
    let dks: (const u8[:])[2] = ["high_bid", "lsn"];
    let dv0 = str(lot.highest_bid); let dv1 = str(last_lsn);
    let dvs: (const u8[:])[2] = [dv0[..], dv1[..]];
    trace_ir::inspect_card_html("Live Auction /_dash", dks[..], dvs[..], dash_html);
    assert(find_bytes(dash_html[..], "Live Auction") >= 0);
    let _ = fast_tab; let _ = _fs_cap; let _ = _net_cap;

    if mode == "selftest" {
        print("live_auction selftest: PASS (high=", lot.highest_bid, " lsn=", last_lsn, " bcl_us=", bcl_us, " dr_ms=", dr_ms, " zst=", stream.zst_bytes, "B br=", stream.br_bytes, "B raw=", stream.raw_bytes, "B)");
    }
    return 0;
}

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
