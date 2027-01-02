// Stage 54B (`54B-PKG-GFORK-UI`): Pure-Goose UI Layout Algebra, Immediate BGRA Canvas,
// 14.7 KiB Lengyel Slug-Font (CPU+GPU Quadratic Bezier), `.grec` ReplayTape + GhostTrack, & FeelState!
// Zero C FFI, zero stdlib bloat, fail-closed guards across every module!
import std, math, binary, os, fs;
import gfork_ui from "../packages/gfork_ui";

var g_pass: i64 = 0;
var g_fail: i64 = 0;

fn check(cond: bool, name: const u8[:]) {
    if cond {
        g_pass += 1;
    } else {
        g_fail += 1;
        print("FAIL: ", name);
    }
}

fn test_t1_layout_and_canvas() {
    // 1. Declarative 1-D splitter (`split_v`, `split_h`, `verify_siblings`, huge `CON_PCT` overflow safety)
    let root = gfork_ui::UiRect { x: 10, y: 20, w: 300, h: 200 };
    let cons: gfork_ui::UiConstraint[3] = [
        gfork_ui::UiConstraint { kind: gfork_ui::CON_LEN, val: 40 },
        gfork_ui::UiConstraint { kind: gfork_ui::CON_PCT, val: 25 },
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 0 },
    ];
    var v_rects: gfork_ui::UiRect[3] = [gfork_ui::UiRect {}; 3];
    let nv = gfork_ui::split_v(root, cons[..], 4, v_rects[..]);
    gfork_ui::verify_siblings(root, v_rects[..], nv);

    var h_rects: gfork_ui::UiRect[3] = [gfork_ui::UiRect {}; 3];
    let nh = gfork_ui::split_h(v_rects[2], cons[..], 6, h_rects[..]);
    gfork_ui::verify_siblings(v_rects[2], h_rects[..], nh);

    // Huge CON_PCT value & huge gap must clamp without i64 mul overflow or OOB siblings!
    let huge_c: gfork_ui::UiConstraint[1] = [gfork_ui::UiConstraint { kind: gfork_ui::CON_PCT, val: 0x7FFFFFFFFFFFFFFF }];
    var hr: gfork_ui::UiRect[1] = [gfork_ui::UiRect {}; 1];
    let n_huge = gfork_ui::split_h(root, huge_c[..], 0, hr[..]);
    var gap_r: gfork_ui::UiRect[3] = [gfork_ui::UiRect {}; 3];
    let n_gap = gfork_ui::split_h(root, cons[..], 99999, gap_r[..]);
    gfork_ui::verify_siblings(root, gap_r[..], n_gap);
    let ins_big = gfork_ui::rect_inset(root, 9999, 9999);
    check(nv == 3 && nh == 3 && v_rects[0].h == 40 && v_rects[2].h > 0 &&
          n_huge == 1 && hr[0].w == 300 && gfork_ui::rect_inside(hr[0], root) &&
          n_gap == 3 && gfork_ui::rect_inside(ins_big, root) && ins_big.w == 0,
          "t1: split_v/split_h maintain containment, disjointness, huge CON_PCT/gap & inset safety");

    // 2. Futamura `emit_rect_table` + `rect_from_milli` (incl. OOB/huge idx fail-closed)
    var code: u8[>..] = [];
    gfork_ui::emit_rect_table(code, "HUD_TBL", v_rects[..], nv);
    let tbl: i64[8] = [100, 200, 500, 250, 0, 0, 1000, 1000];
    let rm0 = gfork_ui::rect_from_milli(tbl[..], 0, 1000, 500);
    let rm_neg = gfork_ui::rect_from_milli(tbl[..], -1, 1000, 500);
    let rm_big = gfork_ui::rect_from_milli(tbl[..], 0x7FFFFFFFFFFFFFFF, 1000, 500);
    let ins = gfork_ui::rect_inset(rm0, 10, 5);
    check(code.len > 30 && rm0.x == 100 && rm0.y == 100 && rm0.w == 500 && rm0.h == 125 &&
          rm_neg.w == 0 && rm_big.w == 0 &&
          gfork_ui::rect_contains(ins, 115, 110) && !gfork_ui::rect_contains(ins, 105, 110),
          "t1: emit_rect_table, rect_from_milli OOB/huge-idx, & rect_inset/contains work cleanly");

    // 3. Immediate BGRA canvas (`fill_rect_alpha`, `stroke_rect`, `write_ppm_bgra`)
    let w: i64 = 32; let h: i64 = 24;
    var fb: u32[>..] = []; fb.resize(w * h, 0xFF102030);
    let box_r = gfork_ui::UiRect { x: 4, y: 4, w: 12, h: 10 };
    gfork_ui::fill_rect_alpha(fb[..], w, h, box_r, 240, 120, 60, 128);
    gfork_ui::stroke_rect(fb[..], w, h, box_r, 0xFFFFFFFF);
    // Partially off-screen clipped rect must not panic or corrupt unrelated pixels
    gfork_ui::stroke_rect(fb[..], w, h, gfork_ui::UiRect { x: -4, y: 20, w: 10, h: 10 }, 0xFF00FF00);
    let corner_px = fb[4 * w + 4];
    let inner_px = fb[6 * w + 6];
    let out_px = fb[0];

    var td: u8[>..] = []; assert(temp_dir(td));
    var work: u8[>..] = [];
    fs::join(work, td[..], str("gfork_p54b_ui_", pid(), "_", clock_ns()));
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }
    var p_ppm: u8[>..] = [];
    fs::join(p_ppm, work[..], "out.ppm");
    let ok_ppm = gfork_ui::write_ppm_bgra(p_ppm[..], fb[..], w, h);
    let ppm_data, ok_rd = read_file(p_ppm[..]);
    let bad_ppm = gfork_ui::write_ppm_bgra(p_ppm[..], fb[..], 0, h);
    check(corner_px == 0xFFFFFFFF && inner_px != 0xFF102030 && out_px == 0xFF102030 &&
          ok_ppm && ok_rd && ppm_data.len > w * h * 3 && !bad_ppm,
          "t1: canvas fill_rect_alpha, stroke_rect, & write_ppm_bgra round-trip cleanly");
}

fn test_t2_slug_font_and_bezier_guards() {
    let nan32 = binary::f32_of_bits(0x7FC00000);
    let inf32 = binary::f32_of_bits(0x7F800000);

    // 1. Build 14.7 KiB Lengyel Slug font atlas (`<= 24 KiB`)
    var sf = gfork_ui::SlugFont {};
    // Unbuilt font must return 0.0 fail-closed (no panic!)
    let unbuilt_cov = gfork_ui::slug_eval_cpu(sf, 1, 500.0, 700.0, 0.02, 0.02);
    gfork_ui::slug_build_font(sf);
    let fbytes = gfork_ui::slug_font_bytes(sf);
    check(unbuilt_cov == 0.0 && sf.built && sf.n_curves > 200 && fbytes > 4096 && fbytes <= 24576,
          "t2: SlugFont builds cleanly within <=24 KiB budget & fails closed when unbuilt");

    // 2. Linear-curve `a == 0`, ACTIVE `|a| < 1e-4 && b == 0` (`sh=4, code=2`), em-space diagonal
    //    cancellation regression, & NaN guards (ZERO `/0 NaN`!)
    let c_lin = gfork_ui::slug_curve_xcov(10.0, -5.0, 10.0, 0.0, 10.0, 5.0, 0.1);        // a==0, b==-5 -> -1.0
    let c_deg = gfork_ui::slug_curve_xcov(10.0, 0.0, 10.0, 0.0, 10.0, 1.0e-7, 0.1);      // sh=4, code=2, |a|=1e-7, b==0!
    let c_diag = gfork_ui::slug_curve_xcov(-100.0, -120.3, 400.0, 479.7, 900.0, 1079.7, 0.02); // em-space diagonal: true root t=0.10025 -> x=0.25 -> cov~=-0.505
    let c_nan = gfork_ui::slug_curve_xcov(nan32, 1.0, 0.0, -1.0, 1.0, -1.0, 0.1);
    let c_nany = gfork_ui::slug_curve_xcov(10.0, nan32, 10.0, 0.0, 10.0, 1.0, 0.1);
    check(is_finite(c_lin as f64) && abs((c_lin as f64) + 1.0) < 1.0e-5 &&
          abs((c_deg as f64) + 1.0) < 1.0e-5 && is_finite(c_diag as f64) &&
          abs((c_diag as f64) + 0.505) < 0.05 &&
          gfork_ui::slug_clamp01(nan32) == 0.0 && is_finite(c_nan as f64) && is_finite(c_nany as f64),
          "t2: slug_curve_xcov handles a==0, active b==0 (sh=4), em-space diagonal, & NaN cleanly");

    // 3. `slug_eval_cpu` glyph bounds + NaN/OOB fail-closed
    let cov_oob0 = gfork_ui::slug_eval_cpu(sf, 0, 500.0, 700.0, 0.02, 0.02);
    let cov_oob64 = gfork_ui::slug_eval_cpu(sf, 64, 500.0, 700.0, 0.02, 0.02);
    let cov_nan = gfork_ui::slug_eval_cpu(sf, 1, nan32, 700.0, 0.02, 0.02);
    let cov_inf = gfork_ui::slug_eval_cpu(sf, 1, 500.0, 700.0, inf32, 0.02);
    check(cov_oob0 == 0.0 && cov_oob64 == 0.0 && cov_nan == 0.0 && cov_inf == 0.0,
          "t2: slug_eval_cpu rejects gid=0/64 and NaN/Inf coords/scales fail-closed");

    // 4. CPU `draw_text_bgra` & `draw_text_rgb` render visible anti-aliased pixels!
    let w: i64 = 128; let h: i64 = 32;
    var fb: u32[>..] = []; fb.resize(w * h, 0xFF000000);
    gfork_ui::draw_text_bgra(fb[..], w, h, 4, 4, 2, "GFORK 54B!", 0xFF00FF80);
    var lit_bgra: i64 = 0;
    for px in fb { if px != 0xFF000000 { lit_bgra += 1; } }

    var rgb: u8[>..] = []; rgb.resize(w * h * 3, 0);
    gfork_ui::draw_text_rgb(rgb[..], 0, w, h, 4, 4, 2, "AO8#", 255, 200, 100);
    var lit_rgb: i64 = 0;
    for b in rgb { if b != 0 { lit_rgb += 1; } }
    // Invalid dims/scales must be safe no-ops
    gfork_ui::draw_text_bgra(fb[..], 0, h, 0, 0, 2, "A", 0xFFFFFFFF);
    gfork_ui::draw_text_rgb(rgb[..], -1, w, h, 0, 0, 2, "A", 255, 255, 255);
    check(lit_bgra > 100 && lit_rgb > 100,
          "t2: draw_text_bgra & draw_text_rgb render crisp Slug Bezier glyphs safely");

    // 5. `slug_bin_tiles` 16x16 tile-LUT binning
    let insts: u32[12] = [
        4, 4, 20, 24, 1, 0xFFFFFFFF,
        40, 8, 12, 16, 15, 0xFF00FFFF,
    ];
    var toff: u32[>..] = []; var tcnt: u32[>..] = []; var tgids: u32[>..] = [];
    gfork_ui::slug_bin_tiles(insts[..], 2, 64, 32, toff, tcnt, tgids);
    var sum_cnt: u32 = 0;
    for c in tcnt { sum_cnt += c; }
    check(toff.len == 8 && tcnt.len == 8 && sum_cnt > 0 && sum_cnt == tgids.len,
          "t2: slug_bin_tiles builds exact 16x16 tile-LUT offsets and counts");
}

fn test_t3_game_feel_and_tag_rules() {
    let nan32 = binary::f32_of_bits(0x7FC00000);
    var f = gfork_ui::FeelState {};

    // 1. Anti-spam rule: repeating same action caps combo at 1 and raises `feel_spam_score`!
    let _ = gfork_ui::feel_on_hit(f, 1, false);
    let _ = gfork_ui::feel_on_hit(f, 1, false);
    let _ = gfork_ui::feel_on_hit(f, 1, false);
    let spam_combo = f.combo;
    let spam_sc = gfork_ui::feel_spam_score(f);

    // 2. Varied moves + Perfect Parry climb combo, trigger 3-tick hitstop, & raise pentatonic pitch!
    let p_var = gfork_ui::feel_on_hit(f, 2, false);
    let p_par = gfork_ui::feel_on_hit(f, 2, true);
    let parry_res = gfork_ui::feel_check_parry(0.08, 2.5, 10.0);
    let parry_far = gfork_ui::feel_check_parry(0.08, 9.0, 10.0);
    let hs1 = gfork_ui::feel_tick(f, 1.0 / 120.0);
    let hs_nan = gfork_ui::feel_tick(f, nan32); // Must NOT corrupt timers!
    let pan_v = gfork_ui::feel_spatial_pan(0.0, 0.0, 0.0, 10.0, 0.0);
    let pan_nan = gfork_ui::feel_spatial_pan(0.0, 0.0, nan32, 10.0, 0.0);
    let pan_yaw_oob = gfork_ui::feel_spatial_pan(0.0, 0.0, 2.0e6, 10.0, 0.0);
    let pan_huge = gfork_ui::feel_spatial_pan(0.0, 0.0, 0.0, 1.0e30, 1.0e30);
    gfork_ui::feel_push_sfx(f, 1, nan32, nan32, 0.1);
    // Drain hitstop & combo decay completely
    let _ = gfork_ui::feel_tick(f, 1.0 / 120.0);
    let _ = gfork_ui::feel_tick(f, 1.0 / 120.0);
    let hs_done = gfork_ui::feel_tick(f, 3.0);
    check(spam_combo == 1 && spam_sc >= 0.49 &&
          p_var > 1.0 && p_par > p_var && f.perfect_parries == 1 &&
          parry_res == 2 && parry_far == 0 && hs1 && hs_nan && !hs_done && f.combo == 0 &&
          is_finite(f.combo_t as f64) && is_finite(f.tension as f64) &&
          pan_v >= 0.87 && pan_v <= 0.88 && pan_nan == 0.0 && pan_yaw_oob == 0.0 && pan_huge == 0.0 &&
          f.sfx_n == 1 && is_finite(f.sfx_q[0].gain as f64) && abs((f.sfx_q[0].pitch as f64) - 0.4) < 1.0e-5,
          "t3: FeelState enforces anti-spam, parry hitstop/decay, NaN-safe pan/tick/sfx");

    // 3. Algebraic Tag-Reaction table: canonical table + valid 1-hop acyclic chain + 2/3-hop cycle & NaN/OOB `vel_mul` reject!
    let eff, vmul = gfork_ui::tag_react_lookup(gfork_ui::TAG_SONIC, gfork_ui::TAG_STUCK_FORK);
    let eff_none, _ = gfork_ui::tag_react_lookup(gfork_ui::TAG_WOOL, gfork_ui::TAG_PIE);
    let ok_1hop: gfork_ui::TagRule[2] = [
        gfork_ui::TagRule { src: 1, dst: 2, effect: 1, out_tag: 4, vel_mul: 1.0 },
        gfork_ui::TagRule { src: 4, dst: 8, effect: 2, out_tag: 0, vel_mul: 1.2 },
    ];
    let cyc_2hop: gfork_ui::TagRule[2] = [
        gfork_ui::TagRule { src: 1, dst: 2, effect: 1, out_tag: 4, vel_mul: 1.0 },
        gfork_ui::TagRule { src: 4, dst: 8, effect: 2, out_tag: 1, vel_mul: 1.0 },
    ];
    let cyc_3hop: gfork_ui::TagRule[3] = [
        gfork_ui::TagRule { src: 1, dst: 2, effect: 1, out_tag: 4, vel_mul: 1.0 },
        gfork_ui::TagRule { src: 4, dst: 8, effect: 2, out_tag: 16, vel_mul: 1.0 },
        gfork_ui::TagRule { src: 16, dst: 32, effect: 3, out_tag: 1, vel_mul: 1.0 },
    ];
    let cyc_self: gfork_ui::TagRule[1] = [
        gfork_ui::TagRule { src: 1, dst: 2, effect: 1, out_tag: 1, vel_mul: 1.0 },
    ];
    let bad_nan_mul: gfork_ui::TagRule[1] = [
        gfork_ui::TagRule { src: 1, dst: 2, effect: 1, out_tag: 0, vel_mul: nan32 },
    ];
    let bad_lo_mul: gfork_ui::TagRule[1] = [
        gfork_ui::TagRule { src: 1, dst: 2, effect: 1, out_tag: 0, vel_mul: 0.4 },
    ];
    let bad_hi_mul: gfork_ui::TagRule[1] = [
        gfork_ui::TagRule { src: 1, dst: 2, effect: 1, out_tag: 0, vel_mul: 2.5 },
    ];
    check(gfork_ui::tag_rules_verify_sound() &&
          gfork_ui::tag_rules_verify(ok_1hop[..]) &&
          eff == gfork_ui::REACT_PLUCK_FORK && abs((vmul as f64) - 1.65) < 1.0e-5 &&
          eff_none == gfork_ui::REACT_NONE &&
          !gfork_ui::tag_rules_verify(cyc_2hop[..]) &&
          !gfork_ui::tag_rules_verify(cyc_3hop[..]) &&
          !gfork_ui::tag_rules_verify(cyc_self[..]) &&
          !gfork_ui::tag_rules_verify(bad_nan_mul[..]) &&
          !gfork_ui::tag_rules_verify(bad_lo_mul[..]) &&
          !gfork_ui::tag_rules_verify(bad_hi_mul[..]),
          "t3: tag_rules_verify passes TAG_RULES & 1-hop acyclic, rejects cycles & NaN/OOB vel_mul");
}

fn test_t4_replay_tape_and_ghost_track() {
    let nan32 = binary::f32_of_bits(0x7FC00000);
    var td: u8[>..] = []; assert(temp_dir(td));
    var work: u8[>..] = [];
    fs::join(work, td[..], str("gfork_p54b_tape_", pid(), "_", clock_ns()));
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }
    var p_rec: u8[>..] = [];
    fs::join(p_rec, work[..], "rec.grec");

    // 1. Round-trip save & load (incl. NaN quantization -> 0)
    var t = gfork_ui::ReplayTape {};
    gfork_ui::tape_begin(t, 'C', 'F', 'M', 'R', 0x0123456789ABCDEF, 1, 2, 3, 4);
    let tk0 = gfork_ui::tape_push(t, 0.75, -0.25, 0.125, -0.5, 0xA5);
    let tk1 = gfork_ui::tape_push(t, nan32, 3000.0, 0.0, 0.0, 0x01);
    let ok_save = gfork_ui::tape_save(p_rec[..], t);

    var loaded = gfork_ui::ReplayTape {};
    let ok_load = gfork_ui::tape_load(p_rec[..], 'C', 'F', 'M', 'R', loaded);
    check(ok_save && ok_load && tk1.fwd_q == 0 && tk1.strafe_q == 0 &&
          loaded.seed == 0x0123456789ABCDEF && loaded.meta3 == 4 &&
          loaded.ticks.len == 2 && loaded.ticks[0].fwd_q == tk0.fwd_q &&
          abs((gfork_ui::tape_dequant_f32(loaded.ticks[0].fwd_q) as f64) - 0.75) < 1.0e-5,
          "t4: ReplayTape save/load round-trips bit-exactly & quantizes NaN/OOB to 0");

    // 2. Fail-closed `tape_load`: bad magic, bad version, nt==0, truncated header, truncated payload (atomic!)
    let bad_magic = gfork_ui::tape_load(p_rec[..], 'B', 'A', 'D', '!', loaded);
    var p_trunc: u8[>..] = [];
    fs::join(p_trunc, work[..], "trunc.grec");
    let raw, ok_raw = read_file(p_rec[..]);
    assert(ok_raw && raw.len == 36 + 40);
    assert(write_file(p_trunc[..], raw[0..(36 + 20)])); // claims 2 ticks, only 1 tick of bytes!
    let bad_trunc = gfork_ui::tape_load(p_trunc[..], 'C', 'F', 'M', 'R', loaded);
    assert(write_file(p_trunc[..], raw[0..20])); // truncated header (<36 B)
    let bad_hdr = gfork_ui::tape_load(p_trunc[..], 'C', 'F', 'M', 'R', loaded);
    var bad_ver_buf: u8[>..] = [];
    for b in raw { bad_ver_buf.push(b); }
    bad_ver_buf[4] = 99; // version != 1
    assert(write_file(p_trunc[..], bad_ver_buf[..]));
    let bad_ver = gfork_ui::tape_load(p_trunc[..], 'C', 'F', 'M', 'R', loaded);
    bad_ver_buf[4] = 1; bad_ver_buf[32] = 0; // nt == 0
    assert(write_file(p_trunc[..], bad_ver_buf[..]));
    let bad_nt0 = gfork_ui::tape_load(p_trunc[..], 'C', 'F', 'M', 'R', loaded);
    check(!bad_magic && !bad_trunc && !bad_hdr && !bad_ver && !bad_nt0 && loaded.ticks.len == 2,
          "t4: tape_load rejects bad magic/ver/nt==0 & truncated header/payload atomically");

    // 3. `GhostTrack`: dense slot alignment (NaN drop + sparse jump non-desync!), multi-turn yaw lerp, & PB gate!
    var gt = gfork_ui::GhostTrack {};
    gfork_ui::ghost_record_sample(gt, -8, 1.0, 2.0, 3.0, 0.0, 0, 0);    // negative tick ignored!
    gfork_ui::ghost_record_sample(gt, 0, nan32, 0.0, 0.0, 0.0, 0, 0);   // NaN ignored!
    gfork_ui::ghost_record_sample(gt, 0, 0.0, 0.0, 0.0, 3.0, 1, 0);
    gfork_ui::ghost_record_sample(gt, 8, 8.0, 0.0, 0.0, -3.0, 1, 2);    // wraps across +pi/-pi!
    gfork_ui::ghost_record_sample(gt, 16, nan32, 0.0, 0.0, 0.0, 1, 2);  // NaN at stride tick 16!
    gfork_ui::ghost_record_sample(gt, 80, 16.0, 0.0, 0.0, 0.0, 1, 5);   // sparse jump -> forward-fills slots 2..9!
    let mid, ok_m = gfork_ui::ghost_eval(gt, 4);
    let at16, ok_16 = gfork_ui::ghost_eval(gt, 16); // MUST stay at 8.0 (forward-filled), NOT jump to tick-80 (16.0)!
    let at80, ok_80 = gfork_ui::ghost_eval(gt, 80);
    let _, bad_neg = gfork_ui::ghost_eval(gt, -1);
    let ko_d, sec_r = gfork_ui::ghost_split_delta(gt, 80, 7);
    let pb_short = gfork_ui::ghost_is_pb(gt, 30, 10, 30);
    let pb_zero_rt = gfork_ui::ghost_is_pb(gt, 80, 10, 0);
    let pb_win = gfork_ui::ghost_is_pb(gt, 80, 6, 80);
    let pb_lose = gfork_ui::ghost_is_pb(gt, 80, 4, 70);
    check(ok_m && ok_16 && ok_80 && !bad_neg &&
          abs((mid.x as f64) - 4.0) < 1.0e-5 && abs(mid.yaw as f64) > 3.0 &&
          abs((at16.x as f64) - 8.0) < 1.0e-5 && abs((at80.x as f64) - 16.0) < 1.0e-5 &&
          ko_d == 2 && abs(sec_r as f64) < 1.0e-5 && !pb_short && !pb_zero_rt && pb_win && !pb_lose,
          "t4: GhostTrack aligns sparse/NaN slots, wraps +-pi yaw, & enforces honest PB gate");
}

fn main() {
    test_t1_layout_and_canvas();
    test_t2_slug_font_and_bezier_guards();
    test_t3_game_feel_and_tag_rules();
    test_t4_replay_tape_and_ghost_track();
    print("phase54b_gfork_ui_verify: PASS=", g_pass, " FAIL=", g_fail);
    if g_fail != 0 { exit(1); }
}
