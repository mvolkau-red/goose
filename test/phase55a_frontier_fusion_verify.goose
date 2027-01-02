// Stage 55A (`55A-FRONTIER-4TO1-FUSION`) Gate Verification (`0` C++, `0` new `stdlib/` files):
//   1. Leaf `OnsFrustration` (`savi.goose`): zero false-stop on monotone progress, empirical Type-I <= 0.05
//      under heavy-tailed Cauchy noise, fast flat-basin stall detection, & NaN fail-closed.
//   2. Unified 1-POD `SearchFrontier` (4-to-1 collapse: NOVELTY/PUCT/CELL/UNIFORM) + 2 ns `Sketch256`
//      behavioral QD coords + wired `qd_sample_parent_bytes` (`superopt_core.goose`).
//   3. LibAFL `CMPCOV` / Redqueen I2S mutator (LE/BE 16/32/64-bit & byte tokens) + NaN/Inf descriptor
//      fail-closed rejection in `MapElites` (`falsify.goose`).
//   4. Antithesis `sometimes_dist` multi-target frontier + Markov `FaultRegime` + `ChoiceTape` `ddmin`
//      (`vopr_multiverse.goose`).
//   5. Collapsed `qd_hunt_run` (`packages/gfork_tla/qd_hunt.goose`): strict `QD_EXIT_EXHAUSTED == 13`
//      (zero exit-0 vacuity!), `tla_bug1` replay, & zero frustration false-stop on monotone progress!
import std, math, os, csr, checks, gfork_opt, gfork_tla;

fn test_1_leaf_ons_frustration_and_cauchy() {
    // 1a. Hazard #1: strictly monotone progress (including scale >= 1e30!) MUST NEVER trigger frustration false-stop!
    var st_mono = gfork_opt::ons_frustration_init(0.05);
    for t in 0..200 {
        let m = 100.0 - 0.45 * t;
        let stopped = gfork_opt::ons_frustration_observe_margin(st_mono, m, 16);
        assert(!stopped && !st_mono.frustrated && st_mono.stalls == 0);
    }
    assert(gfork_opt::ons_frustration_wealth(st_mono) <= 1.0);
    var st_huge = gfork_opt::ons_frustration_init(0.05);
    for t in 0..80 {
        let m = 1e35 - 1e32 * t;
        assert(!gfork_opt::ons_frustration_observe_margin(st_huge, m, 8));
    }

    // 1b. Heavy-tailed Cauchy noise (`tan(pi * (u - 0.5))`, infinite variance!) over DISJOINT exchangeable pairs:
    // Empirical Type-I false-stop rate strictly <= 0.05!
    var rng: u64 = 0x55A1CA0C11223344;
    let n_trials: i64 = 400;
    var false_stops: i64 = 0;
    for _ in 0..n_trials {
        var st = gfork_opt::ons_frustration_init(0.05);
        for _ in 0..80 {
            rng = mix64(rng + 1);
            let u0 = clamp((rng >> 11) * (1.0 / 9007199254740992.0), 1e-6, 1.0 - 1e-6);
            let xa = tan(3.141592653589793 * (u0 - 0.5));
            rng = mix64(rng + 1);
            let u1 = clamp((rng >> 11) * (1.0 / 9007199254740992.0), 1e-6, 1.0 - 1e-6);
            let xb = tan(3.141592653589793 * (u1 - 0.5));
            let _ = gfork_opt::ons_frustration_observe_pair(st, xb, xa);
            if st.frustrated { break; }
        }
        if st.frustrated { false_stops += 1; }
    }
    let type1 = false_stops / (n_trials as f64);
    assert(type1 <= 0.05);

    // 1c. Stalled flat basin triggers frustration stop cleanly, stays absorbing once tripped, & NaN fails closed!
    var st_flat = gfork_opt::ons_frustration_init(0.05);
    let _ = gfork_opt::ons_frustration_observe_margin(st_flat, 2.0, 16);
    let w_before = st_flat.log_wealth;
    let _ = gfork_opt::ons_frustration_observe_margin(st_flat, 0.0 / 0.0, 16);
    assert(st_flat.log_wealth == w_before && st_flat.stalls == 0 && !st_flat.frustrated);
    var hit_at: i64 = -1;
    for t in 0..100 {
        if gfork_opt::ons_frustration_observe_margin(st_flat, 2.0, 16) {
            hit_at = t;
            break;
        }
    }
    assert(hit_at >= 16 && st_flat.frustrated && gfork_opt::ons_frustration_wealth(st_flat) >= 20.0);
    // Sticky absorbing Ville stop: subsequent call still returns true!
    assert(gfork_opt::ons_frustration_observe_margin(st_flat, 0.1, 16));

    print("PASS: 1_leaf_ons_frustration_and_cauchy (mono_stop=0, cauchy_type1=", type1, ", flat_stop_at=", hit_at, ")");
}

fn test_2_search_frontier_and_sketch256() {
    // 2a. Unified POD SearchFrontier: NaN fail-closed, cell dedup, Max-Child PUCT boost, & eviction!
    var f = gfork_opt::SearchFrontier {};
    gfork_opt::frontier_init(f, 4, 7, 0.05);
    assert(gfork_opt::frontier_pick_parent(f, gfork_opt::FRONTIER_PICK_NOVELTY) == -1);
    assert(gfork_opt::frontier_upsert(f, gfork_opt::FrontierSlot { fitness: 0.0 / 0.0, cell_key: 1, .. }, true) == -1);
    assert(f.len == 0);

    let s0 = gfork_opt::frontier_upsert(f, gfork_opt::FrontierSlot { gid: 10, fitness: 5.0, cell_key: 100, .. }, true);
    let s1 = gfork_opt::frontier_upsert(f, gfork_opt::FrontierSlot { gid: 11, fitness: 3.0, cell_key: 200, .. }, true);
    // Same cell_key=200 with worse fitness (4.0) MUST be rejected; better fitness (2.0) updates slot `s1` in-place!
    assert(gfork_opt::frontier_upsert(f, gfork_opt::FrontierSlot { gid: 12, fitness: 4.0, cell_key: 200, .. }, true) == -1);
    let s1b = gfork_opt::frontier_upsert(f, gfork_opt::FrontierSlot { gid: 13, fitness: 2.0, cell_key: 200, .. }, true);
    assert(s0 == 0 && s1 == 1 && s1b == 1 && f.len == 2 && f.slots[1].gid == 13);

    // Max-Child PUCT propagates child fitness `0.1` back to `parent_idx = 0` so PUCT prioritizes slot 0!
    let s2 = gfork_opt::frontier_upsert(f, gfork_opt::FrontierSlot { gid: 14, fitness: 0.1, cell_key: 300, .. }, true, 0);
    assert(s2 == 2 && abs(f.slots[0].max_child_fit - 0.1) < 1e-9);
    // All 4 picker modes return valid indices and increment visits!
    let p_nov = gfork_opt::frontier_pick_parent(f, gfork_opt::FRONTIER_PICK_NOVELTY);
    let p_puct = gfork_opt::frontier_pick_parent(f, gfork_opt::FRONTIER_PICK_PUCT, 0.5);
    let p_cell = gfork_opt::frontier_pick_parent(f, gfork_opt::FRONTIER_PICK_CELL);
    let p_uni = gfork_opt::frontier_pick_parent(f, gfork_opt::FRONTIER_PICK_UNIFORM);
    assert(p_nov >= 0 && p_nov < f.len && p_puct >= 0 && p_puct < f.len &&
           p_cell >= 0 && p_cell < f.len && p_uni >= 0 && p_uni < f.len && f.total_visits == 4);

    // Eviction respects `cap = 4`, protects slot 0, `parent_idx`, AND `best_idx` even under `force_evict = true`
    // with heavily-visited `best_idx`, and `dedup_by_cell` NEVER overwrites active `parent_idx` or root 0!
    let s3 = gfork_opt::frontier_upsert(f, gfork_opt::FrontierSlot { gid: 15, fitness: 4.5, cell_key: 400, .. }, true);
    assert(s3 == 3 && f.len == 4 && f.best_idx == 2);
    f.slots[2].visits = 1000; // heavily visited global best!
    let s4 = gfork_opt::frontier_upsert(f, gfork_opt::FrontierSlot { gid: 16, fitness: 1.5, cell_key: 500, .. }, true, 3, true, 0.5);
    assert(s4 == 1 && f.len == 4 && f.slots[0].gid == 10 && f.slots[2].gid == 14 && f.slots[3].gid == 15 && f.best_idx == 2);
    // `dedup_by_cell` must NOT overwrite active `parent_idx = 3` or root `0` mid-burst!
    assert(gfork_opt::frontier_upsert(f, gfork_opt::FrontierSlot { gid: 99, fitness: 0.01, cell_key: 400, .. }, true, 3) == -1);
    assert(gfork_opt::frontier_upsert(f, gfork_opt::FrontierSlot { gid: 98, fitness: 0.01, cell_key: 100, .. }, true, 3) == -1);

    // 2b. 2 ns `Sketch256` signed SimHash behavioral QD coords (non-saturating even on 2 KB inputs!)
    let a0, a1, a2, a3 = gfork_opt::sketch256_from_bytes("fn simd_add(a: u64[:]) { vsimd::add_u64x4 }");
    let b0, b1, b2, b3 = gfork_opt::sketch256_from_bytes("fn btree_probe(k: const u8[:]) { kv_ord_leaf_lb }");
    let cx1, cy1 = gfork_opt::sketch256_qd_coords(a0, a1, a2, a3);
    let cx2, cy2 = gfork_opt::sketch256_qd_coords(b0, b1, b2, b3);
    assert(cx1 >= 0.0 && cx1 <= 1.0 && cy1 >= 0.0 && cy1 <= 1.0);
    assert(cx2 >= 0.0 && cx2 <= 1.0 && cy2 >= 0.0 && cy2 <= 1.0);
    assert(gfork_opt::sketch256_cell_key(a0, a1, a2, a3) != gfork_opt::sketch256_cell_key(b0, b1, b2, b3));
    // Anti-saturation check on 2048-byte distinct genomes (signed SimHash keeps popcount near ~50%, never all-1s!)
    var big1: u8[>..] = [];
    var big2: u8[>..] = [];
    for i in 0..2048 {
        big1.push(((i * 37 + 13) & 255) as! u8);
        big2.push(((i * 91 + 77) & 255) as! u8);
    }
    let l0, l1, l2, l3 = gfork_opt::sketch256_from_bytes(big1[..]);
    let r0, r1, r2, r3 = gfork_opt::sketch256_from_bytes(big2[..]);
    let pop_big = popcount(l0) + popcount(l1) + popcount(l2) + popcount(l3);
    assert(pop_big > 64 && pop_big < 192 && (l0 != r0 || l1 != r1));

    var qd = gfork_opt::QdArchive {};
    var genomes = csr::CsrBytes {};
    gfork_opt::qd_init(qd, genomes, 2, 8, 8, 0.0, 1.0, 0.0, 1.0, 19);
    assert(gfork_opt::qd_insert_sketch(qd, genomes, 0, a0, a1, a2, a3, 1.2, "cand_simd"));
    assert(gfork_opt::qd_insert_sketch(qd, genomes, 0, b0, b1, b2, b3, 0.8, "cand_btree"));
    var par: u8[>..] = [];
    let pgid = gfork_opt::qd_sample_parent_bytes(qd, genomes, 0, par);
    assert(pgid >= 0 && (par[..] == "cand_simd" || par[..] == "cand_btree"));

    print("PASS: 2_search_frontier_and_sketch256 (frontier_len=", f.len, ", qd_niches=", gfork_opt::qd_filled_niches(qd), ")");
}

fn test_3_cmpcov_i2s_and_map_elites_nan() {
    // 3a. LibAFL CMPCOV I2S breaks 64-bit LE, 32-bit BE, 16-bit LE, & raw 8B token guards in 1 step!
    var log = gfork_opt::CmpCovLog {};
    var rng: u64 = 0x55A3125;
    var out: u8[>..] = [];

    // 64-bit LE magic guard
    let in64: u8[12] = [0xAA, 0xBB, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0xCC, 0xDD];
    gfork_opt::cmpcov_record_u64(log, 0x1122334455667788, 0xDEADBEEFCAFEBABE, 8);
    assert(gfork_opt::cmpcov_mutate_i2s(in64[..], log, out, rng));
    assert(out.len == 12 && out[0] == 0xAA && out[2] == 0xBE && out[3] == 0xBA && out[9] == 0xDE && out[11] == 0xDD);

    // 32-bit BE magic guard
    gfork_opt::cmpcov_clear(log);
    let in32: u8[6] = [0x00, 0x01, 0x02, 0x03, 0x04, 0xFF];
    gfork_opt::cmpcov_record_u64(log, 0x01020304, 0xFEEDFACE, 4);
    assert(gfork_opt::cmpcov_mutate_i2s(in32[..], log, out, rng));
    assert(out.len == 6 && out[1] == 0xFE && out[2] == 0xED && out[3] == 0xFA && out[4] == 0xCE);

    // 16-bit LE & BE magic guard + masked low-16-bit equal rejection + >64 ring wraparound!
    gfork_opt::cmpcov_clear(log);
    let in16: u8[4] = [0xAA, 0x34, 0x12, 0xBB];
    gfork_opt::cmpcov_record_u64(log, 0x10001234, 0x20001234, 2); // equal low 16 bits -> MUST ignore!
    assert(log.len == 0);
    gfork_opt::cmpcov_record_u64(log, 0x1234, 0xBEEF, 2);
    assert(gfork_opt::cmpcov_mutate_i2s(in16[..], log, out, rng));
    assert(out.len == 4 && out[1] == 0xEF && out[2] == 0xBE);
    for w in 0..80 {
        gfork_opt::cmpcov_record_u64(log, (w + 100) as! u64, (w + 500) as! u64, 4);
    }
    assert(log.len == gfork_opt::CMPCOV_CAP);

    // 8-byte raw token guard
    gfork_opt::cmpcov_clear(log);
    gfork_opt::cmpcov_record_bytes(log, "BAD_TAG!", "GFORK55A");
    assert(gfork_opt::cmpcov_mutate_i2s("hdr:BAD_TAG!:end", log, out, rng));
    assert(out[..] == "hdr:GFORK55A:end");

    // Fail-closed: equal operands, invalid width, empty input/log, & non-matching input!
    gfork_opt::cmpcov_clear(log);
    gfork_opt::cmpcov_record_u64(log, 42, 42, 8); // ignored
    gfork_opt::cmpcov_record_u64(log, 1, 2, 3);   // invalid width ignored
    assert(log.len == 0 && !gfork_opt::cmpcov_mutate_i2s(in64[..], log, out, rng));
    gfork_opt::cmpcov_record_bytes(log, "ZZZZ", "YYYY");
    assert(!gfork_opt::cmpcov_mutate_i2s("hello world", log, out, rng));

    // 3b. `MapElites` rejects NaN/Inf descriptors & genomes fail-closed!
    var me = gfork_opt::MapElites {};
    gfork_opt::map_elites_init(me, 8, 2, 2, 5);
    let g_ok: f64[2] = [0.5, 0.5];
    let d_nan: f64[2] = [0.0 / 0.0, 0.5];
    let g_nan: f64[2] = [0.5, 1.0 / 0.0];
    let d_ok: f64[2] = [0.2, 0.8];
    assert(!gfork_opt::map_elites_insert(me, g_ok[..], d_nan[..], 1.0, 1));
    assert(!gfork_opt::map_elites_insert(me, g_nan[..], d_ok[..], 1.0, 2));
    assert(me.evals == 0 && me.filled == 0);
    assert(gfork_opt::map_elites_insert(me, g_ok[..], d_ok[..], 1.0, 3));
    assert(me.evals == 1 && me.filled == 1);

    print("PASS: 3_cmpcov_i2s_and_map_elites_nan (i2s_64le/32be/tok=ok, map_elites_nan_rejected=ok)");
}

fn ddmin_tape_oracle(t: checks::ChoiceTape&) -> bool {
    var hits: i64 = 0;
    while checks::tape_ok(t) && t.pos < t.bytes.len {
        let b = checks::tape_draw_u8(t);
        if b >= 7 { hits += 1; }
    }
    return hits >= 2;
}

fn ddmin_overrun_oracle(t: checks::ChoiceTape&) -> bool {
    // Deliberately draws 4 bytes even on shorter tapes, returning true even after TAPE_OVERRUN!
    for _ in 0..4 { let _ = checks::tape_draw_u8(t); }
    return true;
}

fn test_4_sometimes_markov_and_ddmin() {
    // 4a. Antithesis `sometimes_dist`: multi-target tracking + focus shift + NaN/OOB fail-closed!
    var st = gfork_opt::sometimes_init(3);
    assert(!gfork_opt::sometimes_all_reached(st));
    assert(!gfork_opt::sometimes_observe_dist(st, -1, 0.0, 1));
    assert(!gfork_opt::sometimes_observe_dist(st, 3, 0.0, 1));
    assert(!gfork_opt::sometimes_observe_dist(st, 0, 0.0 / 0.0, 1));
    assert(st.n_reached == 0);

    assert(gfork_opt::sometimes_observe_dist(st, 0, 0.5, 1));
    assert(gfork_opt::sometimes_observe_dist(st, 1, 2.0, 1));
    assert(gfork_opt::sometimes_observe_dist(st, 2, 4.0, 1));
    assert(abs(gfork_opt::sometimes_frontier_margin(st) - 0.5) < 1e-9);

    // Reaching target 0 (`dist = 0.0`) automatically shifts guiding margin to unreached target 1 (`2.0`)!
    assert(gfork_opt::sometimes_observe_dist(st, 0, 0.0, 5));
    assert(st.n_reached == 1 && st.reach_step[0] == 5 && !gfork_opt::sometimes_all_reached(st));
    assert(abs(gfork_opt::sometimes_frontier_margin(st) - 2.0) < 1e-9);

    assert(gfork_opt::sometimes_observe_dist(st, 1, -0.1, 9));
    assert(gfork_opt::sometimes_observe_dist(st, 2, 0.0, 14));
    assert(gfork_opt::sometimes_all_reached(st) && gfork_opt::sometimes_frontier_margin(st) == 0.0);

    // 4b. Markov `FaultRegime`: visits all 4 states with valid rates; rejects malformed matrices fail-closed!
    var fr, ok_fr = gfork_opt::fault_regime_init(123);
    assert(ok_fr);
    for _ in 0..400 {
        let state, rate = gfork_opt::fault_regime_step(fr);
        assert(state >= 0 && state <= 3 && rate >= 0.0 && rate <= 1.0);
    }
    assert(fr.transitions >= 10 && fr.state_ticks[0] > 0 && fr.state_ticks[1] > 0 &&
           fr.state_ticks[2] > 0 && fr.state_ticks[3] > 0);
    let bad_row: f64[16] = [
        0.0, 0.0, 0.0, 0.0, // zero row sum -> invalid!
        0.25, 0.25, 0.25, 0.25,
        0.25, 0.25, 0.25, 0.25,
        0.25, 0.25, 0.25, 0.25,
    ];
    let _, ok_bad1 = gfork_opt::fault_regime_init(1, bad_row[..]);
    assert(!ok_bad1);
    let neg_row: f64[16] = [
        -0.1, 0.5, 0.3, 0.3,
        0.25, 0.25, 0.25, 0.25,
        0.25, 0.25, 0.25, 0.25,
        0.25, 0.25, 0.25, 0.25,
    ];
    let _, ok_bad2 = gfork_opt::fault_regime_init(1, neg_row[..]);
    assert(!ok_bad2);
    // Zero-probability column test: column 3 has `0.0` in all rows -> state 3 MUST NEVER be visited!
    let zero_c3: f64[16] = [
        1.0, 2.0, 3.0, 0.0,
        2.0, 1.0, 3.0, 0.0,
        3.0, 2.0, 1.0, 0.0,
        1.0, 1.0, 1.0, 0.0,
    ];
    var fr_z, ok_z = gfork_opt::fault_regime_init(777, zero_c3[..]);
    assert(ok_z);
    for _ in 0..300 {
        let st_z, _ = gfork_opt::fault_regime_step(fr_z);
        assert(st_z != 3);
    }
    assert(fr_z.state_ticks[3] == 0);

    // 4c. `ChoiceTape` `ddmin` + shortlex minimizer shrinks 64-byte tape to exact 2-byte `[7, 7]` within budget!
    var raw: u8[64] = [0; 64];
    raw[11] = 99;
    raw[47] = 200;
    let ddr = gfork_opt::choice_tape_ddmin(raw[..], 256, ddmin_tape_oracle);
    assert(ddr.reproduced && ddr.min_len == 2 && ddr.best[0] == 7 && ddr.best[1] == 7 && ddr.calls <= 256);
    // Fail-closed on overrun oracle (returns true despite TAPE_OVERRUN on 2-byte tape) & non-reproducing tape!
    let short2: u8[2] = [1, 2];
    let ddr_ov = gfork_opt::choice_tape_ddmin(short2[..], 32, ddmin_overrun_oracle);
    assert(!ddr_ov.reproduced);
    // Suffix trim check: 16-byte tape with 4-byte oracle trims immediately to 4 bytes even with tight budget!
    var pad16: u8[16] = [5; 16];
    let ddr_trim = gfork_opt::choice_tape_ddmin(pad16[..], 32, ddmin_overrun_oracle);
    assert(ddr_trim.reproduced && ddr_trim.min_len == 4 && ddr_trim.calls <= 32);
    var clean: u8[16] = [1; 16];
    let ddr_no = gfork_opt::choice_tape_ddmin(clean[..], 64, ddmin_tape_oracle);
    assert(!ddr_no.reproduced);

    print("PASS: 4_sometimes_markov_and_ddmin (sometimes=3/3, regimes=4/4, ddmin=64->", ddr.min_len, ")");
}

struct QdFusionProto {
    stage:     i64  = 0,
    allow_bug: bool = false,
    slow_mono: bool = false,
    ticks:     i64  = 0,
}

fn qd_f_step(s: QdFusionProto&, arm: i64) -> bool {
    s.ticks += 1;
    if s.slow_mono {
        if s.ticks % 2 == 0 { s.stage += 1; }
        return true;
    }
    if arm == (s.stage & 3) {
        if s.stage < 4 || s.allow_bug {
            s.stage += 1;
            return true;
        }
    }
    return false;
}

pure fn qd_f_margin(s: const QdFusionProto&) -> f64 {
    if s.slow_mono { return max(0.01, 50.0 - 0.1 * s.stage); }
    if s.stage >= 5 && s.allow_bug { return -1.0; }
    return 5 - min(s.stage, 4);
}

fn qd_f_feats(s: const QdFusionProto&, out: f64[:]) {
    if out.len >= 2 {
        out[0] = s.stage * 0.2;
        out[1] = if s.allow_bug { 1.0 } else { 0.0 };
    }
}

fn test_5_qd_hunt_unified_frontier_and_exit13() {
    var td: u8[>..] = [];
    assert(temp_dir(td));
    let cas_d = str(td[..], "/gfork_55a_qdhunt_", pid());

    // 5a. Buggy protocol found via unified `SearchFrontier` (Max-Child PUCT) + cached in `tla_bug1`!
    let r_bug = gfork_tla::qd_hunt_run(
        QdFusionProto { allow_bug: true, .. }, 4, 2000, 17, "fusion_bug5", cas_d[..], 0.0, 2.0, true,
        qd_f_step, qd_f_margin, qd_f_feats
    );
    assert(r_bug.bug_found && !r_bug.replayed_tla_bug1 && r_bug.exit_code == gfork_tla::QD_EXIT_BUG_FOUND);

    // Second run replays `tla_bug1` trace immediately!
    let r_rep = gfork_tla::qd_hunt_run(
        QdFusionProto { allow_bug: true, .. }, 4, 2000, 99, "fusion_bug5", cas_d[..], 0.0, 2.0, true,
        qd_f_step, qd_f_margin, qd_f_feats
    );
    assert(r_rep.bug_found && r_rep.replayed_tla_bug1 && r_rep.steps <= 64);

    // 5b. Hazard #2 (Exit-0 vacuity): safe flat protocol triggers leaf `OnsFrustration` stop & STRICT exit `13`!
    let r_safe = gfork_tla::qd_hunt_run(
        QdFusionProto { allow_bug: false, .. }, 4, 3000, 17, "fusion_safe5", cas_d[..], 0.0, 2.0, true,
        qd_f_step, qd_f_margin, qd_f_feats
    );
    assert(!r_safe.bug_found && r_safe.frustrated_stop && r_safe.exit_code == gfork_tla::QD_EXIT_EXHAUSTED);
    assert(r_safe.exit_code == 13 && r_safe.steps < 1500);

    // 5c. Monotone-progressing protocol MUST NOT false-stop via `OnsFrustration` (`!frustrated_stop`) & exits `13`!
    let r_mono = gfork_tla::qd_hunt_run(
        QdFusionProto { slow_mono: true, .. }, 4, 240, 17, "", "", 0.0, 2.0, true,
        qd_f_step, qd_f_margin, qd_f_feats
    );
    assert(!r_mono.bug_found && !r_mono.frustrated_stop && r_mono.exit_code == gfork_tla::QD_EXIT_EXHAUSTED && r_mono.steps == 240);
    // Log-scale `qd_margin_bucket` distinguishes large margins `>= 1e9` without clamping into root!
    assert(gfork_tla::qd_margin_bucket(2e9) != gfork_tla::qd_margin_bucket(3e9));
    assert(gfork_tla::qd_margin_bucket(-2e9) != gfork_tla::qd_margin_bucket(2e9));

    print("PASS: 5_qd_hunt_unified_frontier_and_exit13 (bug_steps=", r_bug.steps,
          ", safe_stop_steps=", r_safe.steps, ", exit=", r_safe.exit_code, ", mono_frust=false)");
}

fn main() {
    test_1_leaf_ons_frustration_and_cauchy();
    test_2_search_frontier_and_sketch256();
    test_3_cmpcov_i2s_and_map_elites_nan();
    test_4_sometimes_markov_and_ddmin();
    test_5_qd_hunt_unified_frontier_and_exit13();
    print("PASS: phase55a_frontier_fusion_verify (5/5 ALL PASSED)");
}
