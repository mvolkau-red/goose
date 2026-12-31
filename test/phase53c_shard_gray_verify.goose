// `53C-SHARD-GRAY-FAILURE` Verification:
// 1. 14ms gray-slow limping learner (`ok==true`, below 15ms hedge): Peak-EWMA + P2C steers 100% of
//    steady-state reads to healthy 0.5ms peers (2-learner & 3-learner pools) instead of 1/N poisoning!
// 2. 20ms timeout/error limping learner (`ok==false`): bounded exponential probation (250ms->4s cap)
//    eliminates TCP/OP_AUTH reconnect storm; 1-learner shard falls back to primary during cooldown.
// 3. Fail-open guard: never returns `Unavailable` when primary is down & all learners are on probation.
// 4. Heal recovery: idle Peak-EWMA decay + cooldown expiry allows canary probe; healthy response resets
//    strikes/probation & restores balanced traffic.
// 5. Adaptive hedge delay & <=10% retry-storm token-bucket cap (`hedge_tokens` + `hedge_suppressed`).
// 6. Live loopback TCP `cluster_read_hedged`: 1 stalled limping learner + 1 healthy learner + primary
//    -> 20 reads succeed, limping learner probed ONCE (0 reconnect storm!).
import std, os, time, binary, tcp;
import gfork_cluster.gfork_wire, gfork_cluster.shard_router;

fn check(cond: bool, msg: const u8[:]) {
    if !cond {
        write_stderr(str("FAIL: ", msg, "\n")[..]);
        exit(1);
    }
}

struct MockSrvCfg {
    node_id:   i64,
    listen_fd: i64,
    delay_ms:  i64,
    lsn:       u64,
    max_reqs:  i64,
    reply_to:  i64,
    tag_val:   u8[>..],
}

struct MockSrvStats {
    node_id: i64 = 0,
    accepts: i64 = 0,
    served:  i64 = 0,
}

thread_fn mock_wire_server(cfg: MockSrvCfg) {
    var st = MockSrvStats { node_id: cfg.node_id, .. };
    let deadline = clock_ns() + 8000 * time::NS_PER_MS;
    var rx: u8[>..] = [];
    var tx: u8[>..] = [];
    var key_b: u8[>..] = [];
    var val_b: u8[>..] = [];
    while clock_ns() < deadline && st.served < cfg.max_reqs {
        let cfd, ok_a = tcp::accept(cfg.listen_fd, 50);
        if !ok_a {
            if tcp::local_port(cfg.listen_fd) <= 0 { break; }
            continue;
        }
        st.accepts += 1;
        while clock_ns() < deadline && st.served < cfg.max_reqs {
            rx.clear();
            let nr = tcp::recv(cfd, rx, 200);
            if nr <= 0 { break; }
            var op: u8 = 0; var rid: u32 = 0;
            if !gfork_wire::decode_req_canonical(rx[..], op, rid, key_b, val_b) { break; }
            if cfg.delay_ms > 0 { sleep_ms(cfg.delay_ms); }
            tx.clear();
            gfork_wire::encode_resp(gfork_wire::ST_OK, rid, cfg.lsn, cfg.tag_val[..], tx);
            let _ = tcp::send(cfd, tx[..], 200);
            st.served += 1;
        }
        let _ = tcp::close(cfd);
    }
    let _ = mput(cfg.reply_to, st);
}

fn test_1_gray_slow_14ms_p2c() {
    var rt = shard_router::StaticShardRouter {};
    shard_router::router_init(rt, 1);
    shard_router::router_set_shard(rt, 0, 100, 1, true, true);
    check(shard_router::router_add_learner(rt, 0, 2, true, 10), "add learner 2");
    shard_router::router_update_learner_node_lsn(rt, 0, 1, 10);

    // Unobserved learners (`ewma == 0`) preserve exact round-robin order `1 -> 2 -> 1`!
    var t: i64 = 1000 * time::NS_PER_MS;
    let u0 = shard_router::route_read_at(rt, "k", 10, true, t);
    let u1 = shard_router::route_read_at(rt, "k", 10, true, t);
    let u2 = shard_router::route_read_at(rt, "k", 10, true, t);
    check(u0.node_id == 1 && u1.node_id == 2 && u2.node_id == 1,
          "unobserved learners preserve strict RR order (kills e2<=e1 mutant)");

    // Observe L1 healthy (500us) and L2 gray-slow (14,000us, ok==true, below 15ms hedge!)
    shard_router::router_observe_learner(rt, 0, 1, 500, true, t);
    shard_router::router_observe_learner(rt, 0, 2, 14000, true, t);

    var c1: i64 = 0;
    var c2: i64 = 0;
    for _ in 0..100 {
        t += 1 * time::NS_PER_MS;
        let d = shard_router::route_read_at(rt, "k", 10, true, t);
        check(d.kind == shard_router::RouteTargetKind.Learner, "routes to learner");
        if d.node_id == 1 { c1 += 1; } else if d.node_id == 2 { c2 += 1; }
    }
    check(c1 == 100 && c2 == 0, "14ms gray-slow learner receives 0/100 steady-state reads on 2-learner shard");

    // 3-learner pool: L1=500us, L2=14000us, L3=500us -> balances across L1 & L3, 0 to L2!
    check(shard_router::router_add_learner(rt, 0, 3, true, 10), "add learner 3");
    shard_router::router_observe_learner(rt, 0, 3, 500, true, t);
    c1 = 0; c2 = 0; var c3: i64 = 0;
    for _ in 0..90 {
        t += 1 * time::NS_PER_MS;
        let d = shard_router::route_read_at(rt, "k", 10, true, t);
        if d.node_id == 1 { c1 += 1; } else if d.node_id == 2 { c2 += 1; } else if d.node_id == 3 { c3 += 1; }
    }
    check(c2 == 0 && c1 >= 25 && c3 >= 25, "3-learner P2C balances healthy peers & excludes 14ms limper");
}

fn test_2_probation_backoff_and_failopen() {
    var rt = shard_router::StaticShardRouter {};
    shard_router::router_init(rt, 1);
    shard_router::router_set_shard(rt, 0, 100, 1, true, true);
    check(shard_router::router_add_learner(rt, 0, 2, true, 10), "add learner 2");
    shard_router::router_update_learner_node_lsn(rt, 0, 1, 10);

    let t0: i64 = 10000 * time::NS_PER_MS;
    shard_router::router_observe_learner(rt, 0, 1, 500, true, t0);
    // Strike 1 on L2 (20ms timeout -> ok==false): 250ms probation
    shard_router::router_observe_learner(rt, 0, 2, 20000, false, t0);
    check(rt.shards[0].learner_strikes[1] == 1 &&
          rt.shards[0].learner_probation_until[1] == t0 + shard_router::LEARNER_PROBATION_BASE_NS,
          "strike 1 sets 250ms probation");
    // Repeated strikes cap at 4s (`LEARNER_PROBATION_MAX_NS`) AND fast errors (`100us`) must NOT decay Peak-EWMA!
    for k in 2..8 {
        shard_router::router_observe_learner(rt, 0, 2, 100, false, t0 + k * 1000);
    }
    check(rt.shards[0].learner_probation_until[1] <= t0 + 7000 + shard_router::LEARNER_PROBATION_MAX_NS &&
          rt.shards[0].learner_ewma_us[1] >= 20000,
          "exponential probation capped at MAX_NS & fast errors never decay Peak-EWMA downward");

    // Heartbeat `true -> true` preserves active probation/EWMA; resurrection `false -> true` resets health!
    shard_router::router_set_learner_status(rt, 0, 2, true, 12);
    check(rt.shards[0].learner_strikes[1] > 0 && rt.shards[0].learner_probation_until[1] > t0,
          "true->true status heartbeat preserves gray-failure probation");
    let snap = shard_router::router_snap_init(rt);
    let ds = shard_router::route_read_snap(snap, "k", 10, true, 1, t0 + 20000);
    check(ds.kind == shard_router::RouteTargetKind.Learner && ds.node_id == 1,
          "route_read_snap skips probation learner & picks healthy L1");

    // During probation, all reads route to L1 (even if L1 EWMA were higher!)
    shard_router::router_observe_learner(rt, 0, 1, 50000, true, t0 + 10000);
    for _ in 0..20 {
        let d = shard_router::route_read_at(rt, "k", 10, true, t0 + 20000);
        check(d.kind == shard_router::RouteTargetKind.Learner && d.node_id == 1,
              "probation learner skipped regardless of EWMA");
    }

    // Put L1 on probation too: with primary alive -> falls back to primary (0 reconnect storm!)
    shard_router::router_observe_learner(rt, 0, 1, 20000, false, t0 + 20000);
    let dp = shard_router::route_read_at(rt, "k", 10, true, t0 + 30000);
    check(dp.kind == shard_router::RouteTargetKind.Primary && dp.node_id == 100,
          "all learners on probation falls back to alive primary");

    // Fail-open guard: when primary is DOWN and ALL learners are on probation -> STILL picks best alive learner!
    rt.shards[0].primary_alive = false;
    let dfo = shard_router::route_read_at(rt, "k", 10, true, t0 + 30000);
    let _ = shard_router::router_snap_publish(snap, rt);
    let dfo_s = shard_router::route_read_snap(snap, "k", 10, true, 0, t0 + 30000);
    check(dfo.kind == shard_router::RouteTargetKind.Learner && dfo.node_id == 2 &&
          dfo_s.kind == shard_router::RouteTargetKind.Learner && dfo_s.node_id == 2,
          "fail-open (direct & snap) never returns Unavailable while alive learner exists");

    // Resurrection `false -> true` clears stale probation/strikes/EWMA!
    shard_router::router_set_learner_status(rt, 0, 2, false, 12);
    shard_router::router_set_learner_status(rt, 0, 2, true, 12);
    check(rt.shards[0].learner_strikes[1] == 0 && rt.shards[0].learner_probation_until[1] == 0 &&
          rt.shards[0].learner_ewma_us[1] == 0,
          "false->true resurrection clears stale strikes/probation/EWMA");
}

fn test_3_heal_recovery() {
    var rt = shard_router::StaticShardRouter {};
    shard_router::router_init(rt, 1);
    shard_router::router_set_shard(rt, 0, 100, 1, true, true);
    check(shard_router::router_add_learner(rt, 0, 2, true, 10), "add learner 2");
    shard_router::router_update_learner_node_lsn(rt, 0, 1, 10);

    let t0: i64 = 1000 * time::NS_PER_MS;
    shard_router::router_observe_learner(rt, 0, 1, 500, true, t0);
    shard_router::router_observe_learner(rt, 0, 2, 20000, false, t0);

    // Advance clock past probation (250ms) + idle EWMA decay (20s -> shifts >= 10 -> eff == 19us < 500us!)
    let t_heal = t0 + 20000 * time::NS_PER_MS;
    shard_router::router_observe_learner(rt, 0, 1, 500, true, t_heal);
    let d_probe = shard_router::route_read_at(rt, "k", 10, true, t_heal);
    check(d_probe.kind == shard_router::RouteTargetKind.Learner && d_probe.node_id == 2,
          "healed learner earns canary probe after cooldown + idle decay");

    // Healed learner responds in 500us (ok==true) -> strikes/probation cleared, balanced again!
    shard_router::router_observe_learner(rt, 0, 2, 500, true, t_heal);
    check(rt.shards[0].learner_strikes[1] == 0 && rt.shards[0].learner_probation_until[1] == 0 &&
          rt.shards[0].learner_ewma_us[1] <= 500,
          "healthy canary clears strikes, probation & EWMA");
    var c1: i64 = 0; var c2: i64 = 0;
    for _ in 0..40 {
        let d = shard_router::route_read_at(rt, "k", 10, true, t_heal + 1000);
        if d.node_id == 1 { c1 += 1; } else if d.node_id == 2 { c2 += 1; }
    }
    check(c1 == 20 && c2 == 20, "healed learner rejoins exact 50/50 pool");
}

fn test_4_adaptive_hedge_and_budget_cap() {
    var cc = shard_router::ClusterClient {};
    shard_router::router_init(cc.router, 1);
    shard_router::router_set_shard(cc.router, 0, 100, 1, true, true);
    check(shard_router::router_add_learner(cc.router, 0, 2, true, 10), "add learner 2");
    shard_router::router_update_learner_node_lsn(cc.router, 0, 1, 10);

    // Unobserved -> defaults to cc.hedge_delay_ms (15ms)
    check(shard_router::cluster_adaptive_hedge_ms(cc, 0, 1000) == 15, "unobserved uses hedge_delay_ms");
    // Healthy peer at 3000us (8ms) while probation peer has LOWER 100us (would yield 2ms if not filtered!)
    shard_router::router_observe_learner(cc.router, 0, 1, 3000, true, 1000);
    shard_router::router_observe_learner(cc.router, 0, 2, 100, false, 1000);
    check(shard_router::cluster_adaptive_hedge_ms(cc, 0, 1000) == 8,
          "adaptive hedge ignores probation learner even with lower EWMA (8ms, not 2ms)");
    // Healthy peer at 500us -> adapts down to 2*0.5 + 2 = 3ms!
    shard_router::router_observe_learner(cc.router, 0, 1, 500, true, 20000 * time::NS_PER_MS);
    check(shard_router::cluster_adaptive_hedge_ms(cc, 0, 20000 * time::NS_PER_MS) == 3,
          "adaptive hedge scales down to 3ms from 500us healthy learner");

    // `hedge_max_tokens = 0` immediately clamps budget even from default `hedge_tokens = 50`!
    cc.hedge_max_tokens = 0;
    check(!shard_router::cluster_hedge_budget_ready(cc) && cc.hedge_tokens == 0,
          "hedge_max_tokens=0 clamps budget immediately");
    cc.hedge_max_tokens = 100;

    // <=10% retry-storm token-bucket cap over 1000 consecutive failures (starting from 0 burst)
    cc.hedge_tokens = 0;
    var hedges_fired: i64 = 0;
    for _ in 0..1000 {
        if shard_router::cluster_hedge_budget_ready(cc) {
            cc.hedge_tokens -= shard_router::HEDGE_TOKEN_COST;
            hedges_fired += 1;
        }
    }
    check(hedges_fired == 100, "token bucket caps steady-state hedge rate strictly to 10% (100/1000)");
}

fn test_5_live_loopback_limping_learner() {
    let l_pri, ok_p = tcp::listen("127.0.0.1", 0);
    let l_ok,  ok_1 = tcp::listen("127.0.0.1", 0);
    let l_bad, ok_2 = tcp::listen("127.0.0.1", 0);
    check(ok_p && ok_1 && ok_2, "listen 3 loopback mock servers");
    let p_pri = tcp::local_port(l_pri);
    let p_ok  = tcp::local_port(l_ok);
    let p_bad = tcp::local_port(l_bad);
    check(p_pri > 0 && p_ok > 0 && p_bad > 0, "valid local ports");
    defer { let _ = tcp::close(l_pri); let _ = tcp::close(l_ok); let _ = tcp::close(l_bad); }

    let me = worker_id();
    let t_pri = thread_spawn(mock_wire_server, MockSrvCfg {
        node_id: 10, listen_fd: l_pri, delay_ms: 0, lsn: 50, max_reqs: 30, reply_to: me, tag_val: str("from_pri"),
    });
    let t_ok = thread_spawn(mock_wire_server, MockSrvCfg {
        node_id: 12, listen_fd: l_ok, delay_ms: 0, lsn: 50, max_reqs: 30, reply_to: me, tag_val: str("from_ok_learner"),
    });
    // Limping learner stalls 80ms (> 25ms hedge_delay_ms) on every request!
    let t_bad = thread_spawn(mock_wire_server, MockSrvCfg {
        node_id: 11, listen_fd: l_bad, delay_ms: 80, lsn: 50, max_reqs: 30, reply_to: me, tag_val: str("from_limp"),
    });

    var cc = shard_router::ClusterClient { hedge_delay_ms: 25, timeout_ms: 1000, .. };
    defer { shard_router::cluster_close(cc); }
    shard_router::router_init(cc.router, 1);
    check(shard_router::cluster_register_node(cc, 10, "127.0.0.1", p_pri), "reg pri");
    check(shard_router::cluster_register_node(cc, 11, "127.0.0.1", p_bad), "reg bad"); // slot 0!
    check(shard_router::cluster_register_node(cc, 12, "127.0.0.1", p_ok),  "reg ok");  // slot 1!
    shard_router::router_set_shard(cc.router, 0, 10, 11, true, true);
    shard_router::router_update_learner_node_lsn(cc.router, 0, 11, 50);
    check(shard_router::router_add_learner(cc.router, 0, 12, true, 50), "add ok learner");

    // 20 live hedged reads: slot 0 (limping node 11) gets probed ONCE, hedged to primary (deducting 10 tokens),
    // put on 250ms probation -> remaining 19 reads go straight to healthy learner 12 (ZERO reconnect storm!).
    let tok0 = cc.hedge_tokens;
    var val_out: u8[>..] = [];
    var lsn_out: u64 = 0;
    var ok_learner_hits: i64 = 0;
    for _ in 0..20 {
        let st = shard_router::cluster_read_hedged(cc, "hot_key", 50, val_out, lsn_out);
        check(st == gfork_wire::ST_OK && lsn_out == 50, "live hedged read succeeded");
        if val_out[..] == "from_ok_learner" { ok_learner_hits += 1; }
    }
    check(cc.hedged_wins == 1 && ok_learner_hits == 19 && cc.router.shards[0].learner_strikes[0] == 1 &&
          cc.hedge_tokens == tok0 + 20 - shard_router::HEDGE_TOKEN_COST && cc.hedge_suppressed == 0,
          "live loopback: 1 hedge (tokens deducted), 19/20 served by healthy learner, 0 suppressed");

    // Live budget suppression check: zero budget -> fast healthy read does NOT bump `hedge_suppressed`,
    // whereas slow/limping 1-learner read DOES bump `hedge_suppressed` without firing a hedge!
    cc.hedge_tokens = 0;
    let st_fast = shard_router::cluster_read_hedged(cc, "hot_key", 50, val_out, lsn_out);
    check(st_fast == gfork_wire::ST_OK && cc.hedge_suppressed == 0,
          "fast healthy read under empty budget does NOT falsely bump hedge_suppressed");

    // 1-learner shard (only limping node 11) with empty budget: waits full timeout (gets 80ms reply) and
    // records `hedge_suppressed == 1` with `hedged_wins` unchanged!
    shard_router::router_set_shard(cc.router, 0, 10, 11, true, true);
    shard_router::router_update_learner_node_lsn(cc.router, 0, 11, 50);
    cc.hedge_tokens = 0;
    let st_sup = shard_router::cluster_read_hedged(cc, "hot_key", 50, val_out, lsn_out);
    check(st_sup == gfork_wire::ST_OK && val_out[..] == "from_limp" &&
          cc.hedge_suppressed == 1 && cc.hedged_wins == 1,
          "empty hedge budget suppresses hedge on slow 80ms learner (no premature timeout, suppressed==1)");

    // Cleanly close client sockets and wake servers so threads exit fast (<=50ms, no 8s spin!).
    shard_router::cluster_close(cc);
    let _ = tcp::close(l_pri); let _ = tcp::close(l_ok); let _ = tcp::close(l_bad);
    var pri_acc: i64 = 0; var ok_acc: i64 = 0; var bad_acc: i64 = 0;
    for _ in 0..3 {
        let st = mget<MockSrvStats>();
        if st.node_id == 10 { pri_acc = st.accepts; }
        else if st.node_id == 12 { ok_acc = st.accepts; }
        else if st.node_id == 11 { bad_acc = st.accepts; }
    }
    thread_wait(t_pri); thread_wait(t_ok); thread_wait(t_bad);
    check(pri_acc == 1 && ok_acc == 1 && bad_acc <= 2,
          "server-side accept count proves zero reconnect storm (pri=1, ok=1, bad<=2 incl. 1-learner probe)");
}

fn main() {
    test_1_gray_slow_14ms_p2c();
    test_2_probation_backoff_and_failopen();
    test_3_heal_recovery();
    test_4_adaptive_hedge_and_budget_cap();
    test_5_live_loopback_limping_learner();
    write_stdout("PHASE53C_SHARD_GRAY_VERIFY: 5/5 PASS\n");
}
