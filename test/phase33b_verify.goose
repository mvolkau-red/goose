// Phase 33B Verification Suite:
//   - `stdlib/linearize.goose`: Porcupine-class 256-bit Wing-Gong search reusing a pure `@spec`
//     KV model directly, indeterminate/crashed ops (both linearized & omitted), 1-minimal
//     counterexample shrinker, and ASCII + SVG timeline output.
//   - `stdlib/elle.goose`: Adya DSG Tarjan SCC + G-single + session + crash durability oracle
//     killing 11/11 seeded anomalies (G0, G1a, G1b, G1c, G-single, G2-item, G2 phantom,
//     Strict-1SR `rt`, RYW, Monotonic Reads, Crash Durability) + clean List-Append & Conduit runs.
import std, test, spec, linearize, elle;

// ---- Shared pure `@spec` sequential KV model (reused directly by `linearize::check`!) ----
@spec::model("KvRegisterSpec")
struct KvState {
    slots: i64[4] = [0, 0, 0, 0],
}

enum KvOp {
    Get { k: i64 },
    Put { k: i64, v: i64 },
    Cas { k: i64, old_v: i64, new_v: i64 },
}

struct KvRes {
    val: i64  = 0,
    ok:  bool = true,
}

pure fn kv_step(s: KvState, op: KvOp) -> linearize::StepRes<KvState, KvRes> {
    var nxt = s;
    return match op {
        .Get { k } => {
            if k < 0 || k >= 4 { linearize::StepRes<KvState, KvRes> { next: nxt, res: KvRes { val: 0, ok: false }, ok: false } }
            else { linearize::StepRes<KvState, KvRes> { next: nxt, res: KvRes { val: s.slots[k], ok: true }, ok: true } }
        },
        .Put { k, v } => {
            if k < 0 || k >= 4 { linearize::StepRes<KvState, KvRes> { next: nxt, res: KvRes { val: 0, ok: false }, ok: false } }
            else {
                nxt.slots[k] = v;
                linearize::StepRes<KvState, KvRes> { next: nxt, res: KvRes { val: v, ok: true }, ok: true }
            }
        },
        .Cas { k, old_v, new_v } => {
            if k < 0 || k >= 4 { linearize::StepRes<KvState, KvRes> { next: nxt, res: KvRes { val: 0, ok: false }, ok: false } }
            else if s.slots[k] == old_v {
                nxt.slots[k] = new_v;
                linearize::StepRes<KvState, KvRes> { next: nxt, res: KvRes { val: old_v, ok: true }, ok: true }
            } else {
                linearize::StepRes<KvState, KvRes> { next: nxt, res: KvRes { val: s.slots[k], ok: false }, ok: true }
            }
        },
    };
}

pure fn kv_res_eq(a: KvRes, b: KvRes) -> bool = a.val == b.val && a.ok == b.ok;

pure fn kv_state_hash(s: KvState) -> u64 {
    var h = hash_mix(s.slots[0] as! u64);
    h = hash_combine(h, hash_mix(s.slots[1] as! u64));
    h = hash_combine(h, hash_mix(s.slots[2] as! u64));
    return hash_combine(h, hash_mix(s.slots[3] as! u64));
}

fn fmt_kv_op(op: KvOp, res: KvRes, indet: bool, out: u8[>..]&) {
    match op {
        .Get { k } => format(out, "Get(", k, ")"),
        .Put { k, v } => format(out, "Put(", k, ",", v, ")"),
        .Cas { k, old_v, new_v } => format(out, "Cas(", k, ",", old_v, "->", new_v, ")"),
    };
    if indet { out.append(" -> ?"); }
    else { format(out, " -> (", res.val, ",", if res.ok { "ok" } else { "no" }, ")"); }
}

fn main() {
    var t = test::begin(20261219);
    let init_kv = KvState { .. };
    var ord: i64[>..] = [];

    // ------------------------------------------------------------------------
    // 1. `linearize`: valid concurrent KV + indeterminate/crashed op (both linearized & omitted!)
    // ------------------------------------------------------------------------
    var h1 = linearize::History<KvOp, KvRes> { .. };
    // Case A: crashed Put(0, 99) DID take effect before Get(0)->99.
    linearize::record(h1, 1, 0, 10, KvOp.Put { k: 0, v: 10 }, KvRes { val: 10, ok: true });
    linearize::record_indeterminate(h1, 2, 12, KvOp.Put { k: 0, v: 99 }, KvRes { .. });
    linearize::record(h1, 3, 15, 25, KvOp.Get { k: 0 }, KvRes { val: 99, ok: true });
    linearize::record(h1, 4, 26, 30, KvOp.Cas { k: 0, old_v: 99, new_v: 100 }, KvRes { val: 99, ok: true });
    let r1a = linearize::check(h1, init_kv, ord, kv_step, kv_res_eq, kv_state_hash);
    let len_a = ord.len;

    // Case B: crashed Put(0, 99) did NOT take effect; subsequent Get(0)->10 still linearizable!
    var h1b = linearize::History<KvOp, KvRes> { .. };
    linearize::record(h1b, 1, 0, 10, KvOp.Put { k: 0, v: 10 }, KvRes { val: 10, ok: true });
    linearize::record_indeterminate(h1b, 2, 12, KvOp.Put { k: 0, v: 99 }, KvRes { .. });
    linearize::record(h1b, 3, 15, 25, KvOp.Get { k: 0 }, KvRes { val: 10, ok: true });
    let r1b = linearize::check(h1b, init_kv, ord, kv_step, kv_res_eq, kv_state_hash);
    let len_b = ord.len;
    test::check(t, "1_linearize_concurrent_and_indeterminate_crashed_ops",
        r1a.linearizable && len_a == 4 && r1b.linearizable && len_b == 2);

    // ------------------------------------------------------------------------
    // 2. `linearize`: rejects stale read, shrinks 9-op history to 2-op core, emits ASCII + escaped SVG
    // ------------------------------------------------------------------------
    var h2 = linearize::History<KvOp, KvRes> { .. };
    // Noise on independent keys 1, 2, 3:
    linearize::record(h2, 10, 0, 5, KvOp.Put { k: 1, v: 1 }, KvRes { val: 1, ok: true });
    linearize::record(h2, 11, 6, 10, KvOp.Get { k: 1 }, KvRes { val: 1, ok: true });
    linearize::record(h2, 12, 11, 15, KvOp.Put { k: 2, v: 2 }, KvRes { val: 2, ok: true });
    linearize::record(h2, 13, 16, 20, KvOp.Get { k: 2 }, KvRes { val: 2, ok: true });
    // Conflicting non-linearizable stale read on key 0:
    //   Put(0, 2) [26..30], Get(0)->0 [31..35] (Get(0)->0 is valid alone from init 0,
    //   so the 1-minimal counterexample MUST be exactly these 2 ops!)
    linearize::record(h2, 2, 26, 30, KvOp.Put { k: 0, v: 2 }, KvRes { val: 2, ok: true });
    linearize::record(h2, 3, 31, 35, KvOp.Get { k: 0 }, KvRes { val: 0, ok: true });
    // More noise:
    linearize::record(h2, 14, 36, 40, KvOp.Put { k: 3, v: 3 }, KvRes { val: 3, ok: true });
    linearize::record(h2, 15, 41, 45, KvOp.Get { k: 3 }, KvRes { val: 3, ok: true });
    linearize::record_indeterminate(h2, 16, 46, KvOp.Put { k: 3, v: 4 }, KvRes { .. });

    let r2 = linearize::check(h2, init_kv, ord, kv_step, kv_res_eq, kv_state_hash);
    var h2_min = linearize::History<KvOp, KvRes> { .. };
    let shrunk = linearize::shrink_counterexample(h2, init_kv, h2_min, 50000, kv_step, kv_res_eq, kv_state_hash);
    var ascii_tl: u8[>..] = [];
    var svg_tl: u8[>..] = [];
    linearize::format_timeline(h2_min, ascii_tl, fmt_kv_op);
    linearize::format_svg_timeline(h1, svg_tl, fmt_kv_op);
    let tl_ok = find_bytes(ascii_tl[..], "Put(0,2)") >= 0 && find_bytes(svg_tl[..], "<svg ") >= 0
        && find_bytes(svg_tl[..], "stroke-dasharray") >= 0
        && find_bytes(svg_tl[..], "-&gt;") >= 0 && find_bytes(svg_tl[..], "->") < 0;
    test::check(t, "2_linearize_reject_stale_shrink_and_svg_timeline",
        !r2.linearizable && !r2.budget_hit && shrunk && h2_min.events.len == 2 && tl_ok);

    // ------------------------------------------------------------------------
    // 3. `elle`: clean strict-serializable List-Append + Crash Durability passes 0 anomalies
    // ------------------------------------------------------------------------
    var eh = elle::ElleHistory { .. };
    var er = elle::ElleReport { .. };
    let t0 = elle::tx_begin(eh, 1, 0, 10);
    elle::tx_append(eh, t0, 100, 1);
    let t1 = elle::tx_begin(eh, 1, 11, 20);
    elle::tx_read_list(eh, t1, 100, [1][..]);
    elle::tx_append(eh, t1, 100, 2);
    elle::record_crash(eh, 25);
    let t2 = elle::tx_begin(eh, 2, 30, 40);
    elle::tx_read_list(eh, t2, 100, [1, 2][..]);
    elle::record_durable_value(eh, 100, 1);
    elle::record_durable_value(eh, 100, 2);
    elle::check(eh, er);
    test::check(t, "3_elle_clean_strict_serializable_list_append",
        er.ok && er.anomalies == elle::ANOM_NONE && er.n_txs == 3);

    // ------------------------------------------------------------------------
    // 4. `elle`: kills seeded G0 (Dirty Write), G1a (Aborted Read), G1b (Intermediate Read), G1c
    // ------------------------------------------------------------------------
    // G0: T0 writes x=1,y=1; T1 writes x=2,y=2; x sees [1,2] while y sees [2,1] -> ww cycle!
    elle::history_clear(eh);
    let g0a = elle::tx_begin(eh, 1, 0, 10);
    elle::tx_append(eh, g0a, 1, 10);
    elle::tx_append(eh, g0a, 2, 20);
    let g0b = elle::tx_begin(eh, 2, 0, 10);
    elle::tx_append(eh, g0b, 1, 11);
    elle::tx_append(eh, g0b, 2, 21);
    let g0r = elle::tx_begin(eh, 3, 15, 20);
    elle::tx_read_list(eh, g0r, 1, [10, 11][..]);
    elle::tx_read_list(eh, g0r, 2, [21, 20][..]);
    elle::check(eh, er);
    let killed_g0 = !er.ok && (er.anomalies & elle::ANOM_G0) != 0;

    // G1a: Aborted tx writes x=77, committed tx reads x=77.
    elle::history_clear(eh);
    let g1a_w = elle::tx_begin(eh, 1, 0, 10, elle::TxStatus.Aborted);
    elle::tx_write_reg(eh, g1a_w, 1, 77);
    let g1a_r = elle::tx_begin(eh, 2, 5, 15);
    elle::tx_read_reg(eh, g1a_r, 1, 77);
    elle::check(eh, er);
    let killed_g1a = !er.ok && (er.anomalies & elle::ANOM_G1A) != 0;

    // G1b: Tx writes x=1 then x=2; another committed tx reads intermediate x=1.
    elle::history_clear(eh);
    let g1b_w = elle::tx_begin(eh, 1, 0, 10);
    elle::tx_write_reg(eh, g1b_w, 1, 1);
    elle::tx_write_reg(eh, g1b_w, 1, 2);
    let g1b_r = elle::tx_begin(eh, 2, 2, 8);
    elle::tx_read_reg(eh, g1b_r, 1, 1);
    elle::check(eh, er);
    let killed_g1b = !er.ok && (er.anomalies & elle::ANOM_G1B) != 0;

    // G1c: T0 writes x=1, reads y=2; T1 writes y=2, reads x=1 -> wr cycle!
    elle::history_clear(eh);
    let g1c_0 = elle::tx_begin(eh, 1, 0, 10);
    elle::tx_write_reg(eh, g1c_0, 1, 1);
    elle::tx_read_reg(eh, g1c_0, 2, 2);
    let g1c_1 = elle::tx_begin(eh, 2, 0, 10);
    elle::tx_write_reg(eh, g1c_1, 2, 2);
    elle::tx_read_reg(eh, g1c_1, 1, 1);
    elle::check(eh, er);
    let killed_g1c = !er.ok && (er.anomalies & elle::ANOM_G1C) != 0;
    test::check(t, "4_elle_kills_g0_g1a_g1b_g1c", killed_g0 && killed_g1a && killed_g1b && killed_g1c);

    // ------------------------------------------------------------------------
    // 5. `elle`: kills seeded G-single (SI violation), G2-item (Write Skew), G2 (Phantom), Strict-1SR `rt`
    // ------------------------------------------------------------------------
    var empty_i64: i64[>..] = [];
    // G-single (Read Skew — breaks Snapshot Isolation):
    //   T0 reads x=[] (before T1) AND reads y=[20] (written by T1); T1 appends x=10 and y=20!
    //   DSG cycle: T0 -rw(x)-> T1 -wr(y)-> T0 (exactly 1 rw edge + 1 wr edge).
    elle::history_clear(eh);
    let gs0 = elle::tx_begin(eh, 1, 0, 10);
    elle::tx_read_list(eh, gs0, 1, empty_i64[..]);
    elle::tx_read_list(eh, gs0, 2, [20][..]);
    let gs1 = elle::tx_begin(eh, 2, 0, 10);
    elle::tx_append(eh, gs1, 1, 10);
    elle::tx_append(eh, gs1, 2, 20);
    elle::check(eh, er);
    let killed_gsingle = !er.ok && (er.anomalies & elle::ANOM_G_SINGLE) != 0;

    // G2-item (Write Skew under SI): T0 reads x=[], appends y=20; T1 reads y=[], appends x=10!
    // (T0 -rw-> T1 -rw-> T0: two rw edges, 0 ww/wr edges -> G2-item, NOT G-single!)
    elle::history_clear(eh);
    let g2i0 = elle::tx_begin(eh, 1, 0, 10);
    elle::tx_read_list(eh, g2i0, 1, empty_i64[..]);
    elle::tx_append(eh, g2i0, 2, 20);
    let g2i1 = elle::tx_begin(eh, 2, 0, 10);
    elle::tx_read_list(eh, g2i1, 2, empty_i64[..]);
    elle::tx_append(eh, g2i1, 1, 10);
    elle::check(eh, er);
    let killed_g2_item = !er.ok && (er.anomalies & elle::ANOM_G2_ITEM) != 0
        && (er.anomalies & elle::ANOM_G_SINGLE) == 0;

    // G2 (Phantom): T0 pred-reads pred 10 -> [], writes pred 20 = 200; T1 pred-reads pred 20 -> [], writes pred 10 = 100!
    elle::history_clear(eh);
    let g2p0 = elle::tx_begin(eh, 1, 0, 10);
    elle::tx_pred_read(eh, g2p0, 10, empty_i64[..]);
    elle::tx_write_reg(eh, g2p0, 20, 200);
    let g2p1 = elle::tx_begin(eh, 2, 0, 10);
    elle::tx_pred_read(eh, g2p1, 20, empty_i64[..]);
    elle::tx_write_reg(eh, g2p1, 10, 100);
    elle::check(eh, er);
    let killed_g2_phantom = !er.ok && (er.anomalies & elle::ANOM_G2_PHANTOM) != 0;

    // Strict-1SR (`rt`): T0 commits x=1 at [0..10]; T1 starts at 20 and reads stale x=0!
    // Serializable as T1 -> T0, but violates real-time T0 -rt-> T1 -rw-> T0!
    elle::history_clear(eh);
    let rt0 = elle::tx_begin(eh, 1, 0, 10);
    elle::tx_write_reg(eh, rt0, 1, 1);
    let rt1 = elle::tx_begin(eh, 2, 20, 30);
    elle::tx_read_reg(eh, rt1, 1, 0);
    elle::check(eh, er);
    let killed_rt = !er.ok && (er.anomalies & elle::ANOM_STRICT_RT) != 0;
    test::check(t, "5_elle_kills_gsingle_g2item_g2phantom_and_strict_rt",
        killed_gsingle && killed_g2_item && killed_g2_phantom && killed_rt);

    // ------------------------------------------------------------------------
    // 6. `elle`: kills RYW, Monotonic Reads, Crash Durability + validates Conduit relational workload
    // ------------------------------------------------------------------------
    // RYW violation: same session 1 commits write x=5 at [0..10], then reads x=0 at [12..20].
    elle::history_clear(eh);
    let ryw0 = elle::tx_begin(eh, 1, 0, 10);
    elle::tx_write_reg(eh, ryw0, 1, 5);
    let ryw1 = elle::tx_begin(eh, 1, 12, 20);
    elle::tx_read_reg(eh, ryw1, 1, 0);
    elle::check(eh, er);
    let killed_ryw = !er.ok && (er.anomalies & elle::ANOM_RYW) != 0;

    // Monotonic Reads violation: session 2 reads list [1, 2] at [10..15], then [1] at [16..20].
    elle::history_clear(eh);
    let mrw1 = elle::tx_begin(eh, 1, 0, 4);
    elle::tx_append(eh, mrw1, 1, 1);
    let mrw2 = elle::tx_begin(eh, 1, 5, 9);
    elle::tx_append(eh, mrw2, 1, 2);
    let mrr1 = elle::tx_begin(eh, 2, 10, 15);
    elle::tx_read_list(eh, mrr1, 1, [1, 2][..]);
    let mrr2 = elle::tx_begin(eh, 2, 16, 20);
    elle::tx_read_list(eh, mrr2, 1, [1][..]);
    elle::check(eh, er);
    let killed_mr = !er.ok && (er.anomalies & elle::ANOM_MONOTONIC_READ) != 0;

    // Crash Durability violation: committed write (1, 42) before crash at t=20 missing in durable state!
    elle::history_clear(eh);
    let dw = elle::tx_begin(eh, 1, 0, 10);
    elle::tx_append(eh, dw, 1, 42);
    elle::record_crash(eh, 20);
    elle::check(eh, er);
    let killed_dur = !er.ok && (er.anomalies & elle::ANOM_DURABILITY) != 0;

    // Clean Conduit-shaped relational workload (create article -> favorite -> comment -> list pred_read).
    elle::history_clear(eh);
    let c0 = elle::tx_begin(eh, 1, 0, 5);     // create article 1001
    elle::tx_write_reg(eh, c0, 1001, 1);
    let c1 = elle::tx_begin(eh, 2, 6, 10);    // favorite article 1001 (user 2)
    elle::tx_read_reg(eh, c1, 1001, 1);
    elle::tx_append(eh, c1, 2001, 201);       // fav list for article 1001
    let c2 = elle::tx_begin(eh, 3, 11, 15);   // add comment 301 on article 1001
    elle::tx_read_reg(eh, c2, 1001, 1);
    elle::tx_append(eh, c2, 3001, 301);
    let c3 = elle::tx_begin(eh, 2, 16, 20);   // GET /api/articles predicate read sees article + fav + comment
    elle::tx_pred_read(eh, c3, 1001, [1][..]);
    elle::tx_read_list(eh, c3, 2001, [201][..]);
    elle::tx_read_list(eh, c3, 3001, [301][..]);
    elle::record_crash(eh, 25);
    elle::record_durable_value(eh, 1001, 1);
    elle::record_durable_value(eh, 2001, 201);
    elle::record_durable_value(eh, 3001, 301);
    elle::check(eh, er);
    let conduit_clean = er.ok && er.anomalies == elle::ANOM_NONE;

    test::check(t, "6_elle_kills_ryw_mr_durability_and_conduit_clean",
        killed_ryw && killed_mr && killed_dur && conduit_clean);

    // ------------------------------------------------------------------------
    // 7. `linearize`: Mask256 (>64 ops across words w[0..2]) + all-indeterminate history
    // ------------------------------------------------------------------------
    var h7 = linearize::History<KvOp, KvRes> { .. };
    for step_i in 0..140 {
        let k = step_i % 4;
        let v = step_i + 1;
        linearize::record(h7, k, step_i * 2, step_i * 2 + 1, KvOp.Put { k: k, v: v }, KvRes { val: v, ok: true });
    }
    let r7a = linearize::check(h7, init_kv, ord, kv_step, kv_res_eq, kv_state_hash);
    let len_7a = ord.len;

    var h7b = linearize::History<KvOp, KvRes> { .. };
    linearize::record_indeterminate(h7b, 1, 0, KvOp.Put { k: 0, v: 55 }, KvRes { .. });
    linearize::record_indeterminate(h7b, 2, 1, KvOp.Put { k: 1, v: 66 }, KvRes { .. });
    let r7b = linearize::check(h7b, init_kv, ord, kv_step, kv_res_eq, kv_state_hash);

    // High-precision 64-bit nanosecond timestamps (~1.7e18) must NOT collapse to x1=70 in SVG/ASCII!
    var h7c = linearize::History<KvOp, KvRes> { .. };
    let ns0: i64 = 1700000000000000000;
    linearize::record(h7c, 1, ns0, ns0 + 10, KvOp.Put { k: 0, v: 1 }, KvRes { val: 1, ok: true });
    linearize::record(h7c, 2, ns0 + 90, ns0 + 100, KvOp.Get { k: 0 }, KvRes { val: 1, ok: true });
    var ns_svg: u8[>..] = [];
    linearize::format_svg_timeline(h7c, ns_svg, fmt_kv_op);
    let ns_ok = find_bytes(ns_svg[..], "x=\"538\"") >= 0; // pad_l(70) + 0.9*520(468) = 538
    test::check(t, "7_linearize_mask256_140ops_all_indet_and_ns_precision",
        r7a.linearizable && len_7a == 140 && r7b.linearizable && ord.len == 0 && ns_ok);

    // ------------------------------------------------------------------------
    // 8. `elle`: multi-append G1b clean vs partial, self-read clean, divergent MR,
    //    equal-ts session order, partial Indeterminate tx cycle, overwritten WriteReg durability
    // ------------------------------------------------------------------------
    // 8a. Multi-append full observation [1, 2] MUST be clean; partial observation [1] MUST fire G1b!
    elle::history_clear(eh);
    let ma0 = elle::tx_begin(eh, 1, 0, 5);
    elle::tx_append(eh, ma0, 1, 1);
    elle::tx_append(eh, ma0, 1, 2);
    let ma1 = elle::tx_begin(eh, 2, 6, 10);
    elle::tx_read_list(eh, ma1, 1, [1, 2][..]);
    elle::check(eh, er);
    let multi_app_clean = er.ok && er.anomalies == elle::ANOM_NONE;

    elle::history_clear(eh);
    let mp0 = elle::tx_begin(eh, 1, 0, 5);
    elle::tx_append(eh, mp0, 1, 1);
    elle::tx_append(eh, mp0, 1, 2);
    let mp1 = elle::tx_begin(eh, 2, 2, 4);
    elle::tx_read_list(eh, mp1, 1, [1][..]);
    elle::check(eh, er);
    let multi_app_partial_g1b = !er.ok && (er.anomalies & elle::ANOM_G1B) != 0;

    // 8b. Tx legally reading its own intermediate WriteReg MUST NOT fire G1b.
    elle::history_clear(eh);
    let sr0 = elle::tx_begin(eh, 1, 0, 10);
    elle::tx_write_reg(eh, sr0, 1, 1);
    elle::tx_read_reg(eh, sr0, 1, 1);
    elle::tx_write_reg(eh, sr0, 1, 2);
    elle::check(eh, er);
    let self_interm_clean = er.ok && er.anomalies == elle::ANOM_NONE;

    // 8c. Divergent equal-length ReadList ([1, 2] then [1, 3]) MUST fire MR.
    elle::history_clear(eh);
    let dm0 = elle::tx_begin(eh, 1, 0, 2);
    elle::tx_append(eh, dm0, 1, 1);
    let dm1 = elle::tx_begin(eh, 1, 3, 5);
    elle::tx_append(eh, dm1, 1, 2);
    let dm2 = elle::tx_begin(eh, 1, 6, 8);
    elle::tx_append(eh, dm2, 1, 3);
    let dm_r1 = elle::tx_begin(eh, 2, 10, 12);
    elle::tx_read_list(eh, dm_r1, 1, [1, 2][..]);
    let dm_r2 = elle::tx_begin(eh, 2, 13, 15);
    elle::tx_read_list(eh, dm_r2, 1, [1, 3][..]);
    elle::check(eh, er);
    let divergent_mr = !er.ok && (er.anomalies & elle::ANOM_MONOTONIC_READ) != 0;

    // 8d. Equal-timestamp same-session txs ([5..5], [5..5]) ordered by index MUST be clean.
    elle::history_clear(eh);
    let eq0 = elle::tx_begin(eh, 1, 5, 5);
    elle::tx_write_reg(eh, eq0, 1, 10);
    let eq1 = elle::tx_begin(eh, 1, 5, 5);
    elle::tx_read_reg(eh, eq1, 1, 10);
    elle::check(eh, er);
    let eq_ts_clean = er.ok && er.anomalies == elle::ANOM_NONE;

    // 8e. Partially-visible Indeterminate tx: T_ind writes x=1, y=2; T_comm reads x=1, y=0 -> G-single!
    elle::history_clear(eh);
    let ind0 = elle::tx_begin(eh, 1, 0, 10, elle::TxStatus.Indeterminate);
    elle::tx_write_reg(eh, ind0, 1, 1);
    elle::tx_write_reg(eh, ind0, 2, 2);
    let ind_r = elle::tx_begin(eh, 2, 0, 10);
    elle::tx_read_reg(eh, ind_r, 1, 1);
    elle::tx_read_reg(eh, ind_r, 2, 0);
    elle::check(eh, er);
    let ind_partial_caught = !er.ok && (er.anomalies & elle::ANOM_G_SINGLE) != 0;

    // 8f. Overwritten WriteReg before crash (intra-tx, concurrent, adjacent, & indeterminate) + lost regression!
    elle::history_clear(eh);
    let ow0 = elle::tx_begin(eh, 1, 0, 5);
    elle::tx_write_reg(eh, ow0, 1, 1);
    elle::tx_write_reg(eh, ow0, 1, 2);
    let ow1 = elle::tx_begin(eh, 1, 5, 10); // adjacent timestamp [5..10]
    elle::tx_write_reg(eh, ow1, 1, 3);
    let ow2 = elle::tx_begin(eh, 2, 5, 10); // concurrent with ow1
    elle::tx_write_reg(eh, ow2, 1, 4);
    let ow3 = elle::tx_begin(eh, 3, 11, 12, elle::TxStatus.Indeterminate);
    elle::tx_write_reg(eh, ow3, 2, 20);
    let ow4 = elle::tx_begin(eh, 4, 0, 5);
    elle::tx_write_reg(eh, ow4, 2, 10);
    elle::record_crash(eh, 15);
    elle::record_durable_value(eh, 1, 4);
    elle::record_durable_value(eh, 2, 20);
    elle::check(eh, er);
    let overwritten_dur_clean = er.ok && er.anomalies == elle::ANOM_NONE;

    // 8g. Lost later WriteReg before crash (durable regressed to older value) MUST fire ANOM_DURABILITY!
    elle::history_clear(eh);
    let lr0 = elle::tx_begin(eh, 1, 0, 5);
    elle::tx_write_reg(eh, lr0, 1, 10);
    let lr1 = elle::tx_begin(eh, 1, 6, 10);
    elle::tx_write_reg(eh, lr1, 1, 20);
    elle::record_crash(eh, 15);
    elle::record_durable_value(eh, 1, 10);
    elle::check(eh, er);
    let lost_later_dur = !er.ok && (er.anomalies & elle::ANOM_DURABILITY) != 0;

    // 8h. PredRead observing final value of intra-tx multi-WriteReg MUST NOT trigger Catch-22 G-single!
    elle::history_clear(eh);
    let pr0 = elle::tx_begin(eh, 1, 0, 5);
    elle::tx_write_reg(eh, pr0, 1, 1);
    elle::tx_write_reg(eh, pr0, 1, 2);
    let pr1 = elle::tx_begin(eh, 2, 6, 10);
    elle::tx_pred_read(eh, pr1, 1, [2][..]);
    elle::check(eh, er);
    let pred_multi_write_clean = er.ok && er.anomalies == elle::ANOM_NONE;

    // 8i. Committed tx finishing before an observed Indeterminate tx starts (`T1 -rt-> T_ind -wr-> T1`) MUST fire Strict-1SR!
    elle::history_clear(eh);
    let fut_r = elle::tx_begin(eh, 1, 0, 10);
    elle::tx_read_reg(eh, fut_r, 1, 99);
    let fut_w = elle::tx_begin(eh, 2, 20, 30, elle::TxStatus.Indeterminate);
    elle::tx_write_reg(eh, fut_w, 1, 99);
    elle::check(eh, er);
    let future_indet_rt = !er.ok && (er.anomalies & elle::ANOM_STRICT_RT) != 0;

    test::check(t, "8_elle_multi_append_self_read_divergent_mr_indet_and_overwrite_dur",
        multi_app_clean && multi_app_partial_g1b && self_interm_clean && divergent_mr
        && eq_ts_clean && ind_partial_caught && overwritten_dur_clean
        && lost_later_dur && pred_multi_write_clean && future_indet_rt);

    exit(test::finish(t, "phase33b_verify"));
}
