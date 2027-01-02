// Stage 54A (`54A-CLI-RESCUE-AND-CALIB-WARMUP`):
//   T1: `stdlib/cli.goose` `parse_into_pos`, `parse_pos`, `CommonOpts`, `--` positional capture (incl. `-pos`/`--flag`/`-`),
//       fail-closed unknown flags (`--bogus`, `-x`, `--format=bad`, missing value), user field precedence, & typed `usage<T>` defaults
//   T2: `gfork_opt::adaptive_ece_bins` & `compute_ece_adaptive` vs fixed-10-bin small-n shatter (`n=30`), NaN-safe, zero-heap
//   T3: `gfork_opt::crc_min_warmup_n` & `finite_sample_warmed` exact Angelopoulos `(sum_L + B) / (n + 1) <= alpha` proof
//   T4: `gfork_opt::SearchCascade` 19-query dense CRC warmup (`audit_every=100` default -> 100x faster warmup!) vs `dense_warmup=0`,
//       strict steady-state 1/100 stratification post-warmup, bounded warmup under 100% adversarial loss, & `E[L] <= alpha` guarantee!

import std;
import binary;
import cli;
import gfork_opt;
import gfork_search;
import gfork_prism;

var g_pass: i64 = 0;
var g_fail: i64 = 0;

fn check(cond: bool, msg: const u8[:]) {
    if cond {
        g_pass += 1;
    } else {
        g_fail += 1;
        eprint("FAIL: ", msg);
    }
}

struct ToolCfg {
    port:      i32     = 8080,
    workers:   i64     = 4,
    rate:      f64     = 1.5,
    gain:      f32     = 0.25,
    dry_run:   bool    = true,
    verbose:   bool    = false,
    no_color:  bool    = false,
    host:      u8[>..] = [],
}

struct CustomHelpCfg {
    help: bool = false,
    port: i32  = 80,
}

struct BareCfg {
    port: i32,
    host: u8[>..],
}

fn test_t1_cli_rescue() {
    // 1. Mixed flags + CommonOpts + positionals BEFORE and AFTER `--` (including `-pos`, `--not-a-flag`, `-`, `--`)!
    let av1: (const u8[:])[15] = [
        "in1.goose", "--port=9090", "--workers", "-2", "--rate=2.25", "--gain=0.75",
        "--no-dry-run", "--verbose", "--no-color", "--format", "json", "--self-test",
        "-", "--", "-pos-dash",
    ];
    var cfg = ToolCfg {};
    var pos = cli::PosArgs {};
    var com = cli::CommonOpts {};
    let err1 = cli::parse_into_pos(cfg, av1[..], pos, com);
    check(err1.len == 0, "t1: mixed flags + CommonOpts + positionals parse OK");
    check(cfg.port == 9090 && cfg.workers == -2 && cfg.rate == 2.25 && cfg.gain == 0.75, "t1: typed fields incl. negative int & f32");
    check(!cfg.dry_run && cfg.verbose && cfg.no_color, "t1: bool --no-dry-run, --verbose, literal no_color");
    check(com.json && !com.text && !com.agent && cli::common_is_json(com) && com.self_test && !com.help, "t1: CommonOpts --format json + --self-test");
    check(cli::pos_len(pos) == 3 && cli::pos_at(pos, 0) == "in1.goose" && cli::pos_at(pos, 1) == "-" && cli::pos_at(pos, 2) == "-pos-dash",
          "t1: positional capture preserves pre-dash, stdin '-', and post-'--' '-pos-dash'");

    // 2. Post-`--` captures multiple flag-like tokens verbatim (including `--help`, `--bogus`, `--`)!
    let av2: (const u8[:])[6] = ["-h", "--format=agent", "--", "--help", "--bogus", "--"];
    var pos2 = cli::PosArgs {};
    var com2 = cli::CommonOpts {};
    let _, err2 = cli::parse_pos<ToolCfg>(av2[..], pos2, com2);
    check(err2.len == 0 && com2.help && com2.agent && cli::common_is_json(com2), "t1: -h & --format=agent parsed via parse_pos");
    check(cli::pos_len(pos2) == 3 && cli::pos_at(pos2, 0) == "--help" && cli::pos_at(pos2, 1) == "--bogus" && cli::pos_at(pos2, 2) == "--",
          "t1: everything after '--' captured verbatim as positionals");

    // 3. User struct field (`CustomHelpCfg.help`) takes precedence over `CommonOpts.help`!
    let av3: (const u8[:])[2] = ["--help", "target.goose"];
    var ch = CustomHelpCfg {};
    var pos3 = cli::PosArgs {};
    var com3 = cli::CommonOpts {};
    let err3 = cli::parse_into_pos(ch, av3[..], pos3, com3);
    check(err3.len == 0 && ch.help && !com3.help && cli::pos_len(pos3) == 1 && cli::pos_at(pos3, 0) == "target.goose",
          "t1: user struct field wins over CommonOpts");

    // 4. `parse_into_pos` 3-arg overload (no CommonOpts) rejects `--help` as unknown flag, captures positionals!
    let av4_ok: (const u8[:])[3] = ["--port=7000", "a.txt", "b.txt"];
    var cfg4 = ToolCfg {};
    var pos4 = cli::PosArgs {};
    check(cli::parse_into_pos(cfg4, av4_ok[..], pos4).len == 0 && cfg4.port == 7000 && cli::pos_len(pos4) == 2 && cli::pos_at(pos4, 1) == "b.txt",
          "t1: 3-arg parse_into_pos captures positionals");
    let av4_h: (const u8[:])[1] = ["--help"];
    check(cli::parse_into_pos(cfg4, av4_h[..], pos4).len > 0, "t1: 3-arg parse_into_pos without CommonOpts rejects unknown --help");

    // 5. Fail-closed error checks: unknown long flag, unknown short flag `-x`, bad `--format`, missing `--format`, missing `--port`, `--=v`, `--no-`
    let b_unk_l: (const u8[:])[1] = ["--does-not-exist"];
    let b_unk_s: (const u8[:])[1] = ["-x"];
    let b_fmt1:  (const u8[:])[1] = ["--format=xml"];
    let b_fmt2:  (const u8[:])[2] = ["--format", "yaml"];
    let b_fmt3:  (const u8[:])[1] = ["--format"];
    let b_port:  (const u8[:])[1] = ["--port"];
    let b_eq:    (const u8[:])[1] = ["--=123"];
    let b_no:    (const u8[:])[1] = ["--no-"];
    let b_nb:    (const u8[:])[1] = ["--no-port"];
    check(cli::parse_into_pos(cfg4, b_unk_l[..], pos4, com).len > 0, "t1: unknown --flag fails closed");
    check(cli::parse_into_pos(cfg4, b_unk_s[..], pos4, com).len > 0, "t1: unknown -x short flag fails closed");
    check(cli::parse_into_pos(cfg4, b_fmt1[..], pos4, com).len > 0, "t1: --format=xml fails closed");
    check(cli::parse_into_pos(cfg4, b_fmt2[..], pos4, com).len > 0, "t1: --format yaml fails closed");
    check(cli::parse_into_pos(cfg4, b_fmt3[..], pos4, com).len > 0, "t1: bare --format missing value fails closed");
    check(cli::parse_into_pos(cfg4, b_port[..], pos4, com).len > 0, "t1: --port missing value fails closed");
    check(cli::parse_into_pos(cfg4, b_eq[..], pos4, com).len > 0, "t1: --=123 fails closed");
    check(cli::parse_into_pos(cfg4, b_no[..], pos4, com).len > 0, "t1: --no- fails closed");
    check(cli::parse_into_pos(cfg4, b_nb[..], pos4, com).len > 0, "t1: --no-port on non-bool fails closed");

    // 6. Legacy `cli::parse_into` preserves `--` stop & ignores post-`--` tokens
    let av_leg: (const u8[:])[4] = ["--port=4444", "--", "--ignored", "-z"];
    var cfg_leg = ToolCfg {};
    check(cli::parse_into(cfg_leg, av_leg[..]).len == 0 && cfg_leg.port == 4444, "t1: legacy parse_into backward compat");

    // 6b. `CommonOpts` long-flag parity (`--json=false`, `--no-json`, `--help=true`, `--no-help`, `--self-test=1`, `--no-self-test`, `--help=maybe`, `--no-format`)
    let av_cm1: (const u8[:])[5] = ["--json", "--no-json", "--help=true", "--self-test=1", ""];
    var com_l = cli::CommonOpts {};
    var pos_l = cli::PosArgs {};
    check(cli::parse_into_pos(cfg4, av_cm1[..], pos_l, com_l).len == 0 && !com_l.json && com_l.help && com_l.self_test &&
          cli::pos_len(pos_l) == 1 && cli::pos_at(pos_l, 0) == "",
          "t1: CommonOpts --no-json/--help=true/--self-test=1 & empty-string positional");
    check(cli::pos_at(pos_l, -1) == "" && cli::pos_at(pos_l, 999) == "", "t1: pos_at OOB returns empty slice fail-closed");
    let av_cm2: (const u8[:])[2] = ["--no-help", "--no-self-test"];
    check(cli::parse_into_pos(cfg4, av_cm2[..], pos_l, com_l).len == 0 && !com_l.help && !com_l.self_test,
          "t1: CommonOpts --no-help/--no-self-test clear flags");
    let b_hm: (const u8[:])[1] = ["--help=maybe"];
    let b_nf: (const u8[:])[1] = ["--no-format"];
    let b_ueq: (const u8[:])[1] = ["--bogus=123"];
    let e_ueq = cli::parse_into_pos(cfg4, b_ueq[..], pos_l, com_l);
    check(cli::parse_into_pos(cfg4, b_hm[..], pos_l, com_l).len > 0 && cli::parse_into_pos(cfg4, b_nf[..], pos_l, com_l).len > 0,
          "t1: CommonOpts rejects --help=maybe & --no-format");
    check(find_bytes(e_ueq[..], "unknown flag") >= 0, "t1: unknown --bogus=123 reports unknown flag (not invalid boolean)");

    // 6c. Defaultless `BareCfg` (`T { .. }`) + non-finite float rejection (`nan`, `inf`, `-inf`, f32 `1e40` overflow)
    let av_bare: (const u8[:])[3] = ["--port=5555", "--host=local", "p0"];
    var pos_b = cli::PosArgs {};
    var com_b = cli::CommonOpts {};
    let bare_cfg, bare_err = cli::parse_pos<BareCfg>(av_bare[..], pos_b, com_b);
    check(bare_err.len == 0 && bare_cfg.port == 5555 && bare_cfg.host[..] == "local" && cli::pos_at(pos_b, 0) == "p0",
          "t1: parse_pos<BareCfg> works on struct with no declared field defaults");
    let u_bare = cli::usage<BareCfg>("bare");
    check(find_bytes(u_bare[..], "--port <i32> (default: 0)") >= 0 && find_bytes(u_bare[..], "--host <str> (default: \"\")") >= 0,
          "t1: usage<BareCfg> renders zero defaults for defaultless struct");
    let b_nan: (const u8[:])[1] = ["--rate=nan"];
    let b_inf: (const u8[:])[1] = ["--rate=inf"];
    let b_ninf: (const u8[:])[1] = ["--gain=-inf"];
    let b_ovf: (const u8[:])[1] = ["--gain=1e40"];
    check(cli::parse_into_pos(cfg4, b_nan[..], pos4, com).len > 0 &&
          cli::parse_into_pos(cfg4, b_inf[..], pos4, com).len > 0 &&
          cli::parse_into_pos(cfg4, b_ninf[..], pos4, com).len > 0 &&
          cli::parse_into_pos(cfg4, b_ovf[..], pos4, com).len > 0,
          "t1: set_field(f64/f32) rejects nan, inf, -inf, and f32 overflow");

    // 7. Typed `usage<T>` renders kebab-case names, types, defaults, positional hint & Common options!
    let u = cli::usage<ToolCfg>("mytool", "<files...>", true);
    check(find_bytes(u[..], "Usage: mytool [options] <files...>") >= 0, "t1: usage renders prog + pos_hint");
    check(find_bytes(u[..], "--port <i32> (default: 8080)") >= 0, "t1: usage renders i32 default");
    check(find_bytes(u[..], "--dry-run / --no-dry-run (default: true)") >= 0, "t1: usage renders kebab-case bool --flag / --no-flag default");
    check(find_bytes(u[..], "--rate <f64> (default: 1.5)") >= 0, "t1: usage renders f64 default");
    check(find_bytes(u[..], "--host <str> (default: \"\")") >= 0, "t1: usage renders str default");
    check(find_bytes(u[..], "Common options:") >= 0 && find_bytes(u[..], "-h, --help") >= 0, "t1: usage renders Common options");
}

fn test_t2_adaptive_ece_small_n() {
    // 1. Exact adaptive bin scaling law: 0->0, 1..31->1, 32..47->2, 160+->10, max capped <=32
    check(gfork_opt::adaptive_ece_bins(0) == 0, "t2: adaptive_ece_bins(0) == 0");
    check(gfork_opt::adaptive_ece_bins(-5) == 0, "t2: adaptive_ece_bins(-5) == 0");
    check(gfork_opt::adaptive_ece_bins(1) == 1 && gfork_opt::adaptive_ece_bins(30) == 1, "t2: n<=31 uses 1 bin (no shatter)");
    check(gfork_opt::adaptive_ece_bins(32) == 2 && gfork_opt::adaptive_ece_bins(64) == 4, "t2: n=32->2, n=64->4");
    check(gfork_opt::adaptive_ece_bins(160) == 10 && gfork_opt::adaptive_ece_bins(5000) == 10, "t2: n>=160 caps at max_bins=10");
    check(gfork_opt::adaptive_ece_bins(1000, 10, 64) == 32, "t2: max_bins clamped safely <= 32");

    // 2. Small-n shatter proof (`n=30` well-calibrated Bernoulli draws across [0.05..0.95]):
    //    Fixed 10 bins has only 3 samples/bin -> huge finite-sample upward shatter (>0.15),
    //    whereas adaptive binning avoids bin shatter (<0.05)!
    var preds: f64[30] = [0.0; 30];
    var labels: i32[30] = [0; 30];
    for i in 0..30 {
        let bin = i / 3;
        let sub = i % 3;
        preds[i] = bin * 0.1 + 0.05;
        // Exact overall mean matches ~0.50 (15/30 ones), but alternating 0/1 within each 3-elem bin shatters 10-bin ECE!
        labels[i] = if ((bin + sub) & 1) == 1 { 1 } else { 0 };
    }
    let ece_fixed10 = gfork_opt::compute_ece_bins(preds[..], labels[..], 10);
    let ece_adapt = gfork_opt::compute_ece_adaptive(preds[..], labels[..]);
    check(ece_fixed10 > 0.18 && ece_adapt < 0.05 && ece_adapt < ece_fixed10 * 0.25,
          "t2: adaptive ECE eliminates small-n (n=30) 10-bin shatter");

    // 3. Real systematic miscalibration (+0.40 overconfidence) is ALWAYS caught even at n=30!
    let over_p: f64[30] = [0.90; 30];
    var over_y: i32[30] = [0; 30];
    for i in 0..15 { over_y[i] = 1; }
    let ece_over = gfork_opt::compute_ece_adaptive(over_p[..], over_y[..]);
    check(ece_over >= 0.39 && ece_over <= 0.41, "t2: adaptive ECE catches real +0.40 miscalibration at n=30");

    // 4. NaN / Inf / out-of-range safety & empty input
    let z = 0.0;
    let nan_p: f64[4] = [z / z, 1.0 / z, -5.0, 5.0];
    let nan_y: i32[4] = [1, 1, 0, 1];
    let ece_nan = gfork_opt::compute_ece_adaptive(nan_p[..], nan_y[..]);
    check(is_finite(ece_nan) && ece_nan >= 0.0 && ece_nan <= 1.0, "t2: NaN/Inf/OOB predictions stay finite in [0, 1]");
    let empty_p: f64[0] = [];
    let empty_y: i32[0] = [];
    check(gfork_opt::compute_ece_adaptive(empty_p[..], empty_y[..]) == 0.0, "t2: empty slice returns 0.0");
    // Exact p == 0.0 / 1.0 endpoints, mismatched lengths, and nbins <= 0 / > 32 clamping
    let end_p: f64[3] = [0.0, 1.0, 1.0];
    let end_y: i32[2] = [0, 1];
    check(gfork_opt::compute_ece_bins(end_p[..], end_y[..], 0) == 0.0 &&
          gfork_opt::compute_ece_bins(end_p[..], end_y[..], 64) == 0.0,
          "t2: p=0.0/1.0, mismatched len, and nbins<=0 / >32 stay exact");
}

fn test_t3_crc_exact_finite_sample_warmup() {
    let grid: f64[5] = [0.1, 0.3, 0.6, 1.2, 10.0];
    // 1. alpha=0.05, B=1.0: exact outward-rounded Angelopoulos threshold (`div_up(add_up(0, 1), n+1) <= 0.05`)
    //    requires `n_min` (`19` algebraically, `20` under strict +1 ULP outward rounding — never relaxed!).
    var cal = gfork_opt::CrcCalibrator {};
    check(gfork_opt::crc_init(cal, 0.05, 1.0, grid[..]), "t3: crc_init(0.05, 1.0)");
    let w5 = gfork_opt::crc_min_warmup_n(cal);
    check(w5 >= 19 && w5 <= 20, "t3: crc_min_warmup_n(0.05, 1.0) in exact outward-rounded [19, 20]");
    check(!gfork_opt::finite_sample_warmed(cal), "t3: not warmed at n=0");
    // Feed `w5 - 1` zero-loss observations: MUST stay fail-closed at tau=10.0 AND finite_sample_warmed == false!
    for _ in 0..(w5 - 1) {
        let _ = gfork_opt::crc_observe_step(cal, 0.0, 1.0);
    }
    check(cal.n == w5 - 1 && !gfork_opt::finite_sample_warmed(cal), "t3: not warmed at n = w5 - 1");
    check(gfork_opt::crc_threshold(cal) == 10.0 && gfork_opt::crc_certified_risk_hi(cal) > 0.05,
          "t3: exact Angelopoulos inequality holds fail-closed at n = w5 - 1 (cannot drop tau early!)");
    // `w5`-th zero-loss observation: warmed AND tau drops cleanly on exact same observation!
    let tw = gfork_opt::crc_observe_step(cal, 0.0, 1.0);
    check(cal.n == w5 && gfork_opt::finite_sample_warmed(cal), "t3: warmed on exact w5-th observation");
    check(tw == 0.1 && gfork_opt::crc_certified_risk_hi(cal) <= 0.05, "t3: tau certified <= 0.05 at n = w5");

    // 2. alpha=0.10, B=1.0 -> exact outward-rounded minimum warmup `w10` (`9` algebraically, `10` outward-rounded)
    var cal10 = gfork_opt::CrcCalibrator {};
    check(gfork_opt::crc_init(cal10, 0.10, 1.0, grid[..]), "t3: crc_init(0.10, 1.0)");
    let w10 = gfork_opt::crc_min_warmup_n(cal10);
    check(w10 >= 9 && w10 <= 10, "t3: crc_min_warmup_n(0.10, 1.0) in exact outward-rounded [9, 10]");
    for _ in 0..(w10 - 1) { let _ = gfork_opt::crc_observe_step(cal10, 0.0, 1.0); }
    check(!gfork_opt::finite_sample_warmed(cal10) && gfork_opt::crc_threshold(cal10) == 10.0, "t3: n = w10 - 1 fail-closed for alpha=0.10");
    let _ = gfork_opt::crc_observe_step(cal10, 0.0, 1.0);
    check(gfork_opt::finite_sample_warmed(cal10) && gfork_opt::crc_certified_risk_hi(cal10) <= 0.10, "t3: n = w10 warmed for alpha=0.10");

    // 3. Uninitialized calibrator & subnormal `alpha` (must terminate in O(log N) <= 60 steps, never hang!)
    let empty_cal = gfork_opt::CrcCalibrator {};
    check(gfork_opt::crc_min_warmup_n(empty_cal) == 0 && !gfork_opt::finite_sample_warmed(empty_cal),
          "t3: uninitialized calibrator fails closed");
    var cal_sub = gfork_opt::CrcCalibrator {};
    let sub_a = binary::f64_of_bits(1); // smallest positive subnormal ~4.94e-324
    let sub_b = sub_a * 1e14;
    check(gfork_opt::crc_init(cal_sub, sub_a, sub_b, grid[..]), "t3: crc_init accepts subnormal alpha");
    let w_sub = gfork_opt::crc_min_warmup_n(cal_sub);
    let b_sub_up = gfork_prism::add_up(0.0, sub_b);
    check(w_sub > 0 && gfork_prism::div_up(b_sub_up, w_sub + 1) <= sub_a &&
          gfork_prism::div_up(b_sub_up, w_sub) > sub_a,
          "t3: crc_min_warmup_n terminates in O(log N) with exact subnormal boundary");
}

fn test_t4_search_cascade_19_query_warmup() {
    let dim: i64 = 64;
    let nc: i64 = 16;
    var centroids: f32[>..] = [];
    centroids.resize(nc * dim, 0.0);
    for c in 0..nc {
        centroids[c * dim + (c * 4)] = 8.0;
        centroids[c * dim + (c * 4 + 1)] = 4.0;
    }
    var idx = gfork_search::SearchIndex {};
    assert(gfork_search::search_init(idx, dim, centroids[..], 1));
    var vec: f32[64] = [0.0; 64];
    var doc_id: u32 = 1;
    for c in 0..nc {
        for j in 0..24 {
            for d in 0..dim { vec[d] = centroids[c * dim + d]; }
            vec[(j % dim)] += 0.04 * (j % 7);
            assert(gfork_search::upsert_doc(idx, doc_id, 1, vec[..]));
            doc_id += 1;
        }
    }
    var masks: gfork_search::MorselMask[>..] = [];
    let empty_attr: gfork_search::MorselMask[0] = [];
    let mcnt = gfork_search::build_tenant_morsel_masks(idx, 1, empty_attr[..], false, masks);
    assert(mcnt == 384);

    // 1. Default 95/5 `search_cascade_init(sc)` (`alpha=0.05, audit_every=100, dense_warmup=-1 -> auto ON`):
    //    MUST warm up in exact `w_need` queries (`20` vs `2,000` = 100x faster!), start saving probes immediately,
    //    and then audit EXACTLY 1 time per 100 steady-state queries (`w_need + 2` audits in `w_need + 200` queries)!
    var sc_fast = gfork_opt::SearchCascade {};
    check(gfork_opt::search_cascade_init(sc_fast), "t4: default search_cascade_init(sc)");
    let w_need = gfork_opt::crc_min_warmup_n(sc_fast.cal);
    check(sc_fast.dense_warmup && !gfork_opt::finite_sample_warmed(sc_fast.cal), "t4: auto dense_warmup active at audit_every=100");
    var hits: gfork_search::SearchHit[>..] = [];
    for q in 0..w_need {
        let c = q % nc;
        for d in 0..dim { vec[d] = centroids[c * dim + d]; }
        vec[(q % dim)] += 0.02;
        let _ = gfork_opt::search_cascade_query(sc_fast, idx, 1, vec[..], masks[..], mcnt, 5, 8, 24, hits);
    }
    check(sc_fast.audits == w_need && sc_fast.warmup_queries == w_need && gfork_opt::finite_sample_warmed(sc_fast.cal),
          "t4: warmed in exact w_need queries (~100x faster than 1% sparse!)");
    check(gfork_opt::crc_threshold(sc_fast.cal) < 1e12 && gfork_opt::crc_certified_risk_hi(sc_fast.cal) <= 0.05,
          "t4: gate.tau dropped & certified <= 0.05 immediately after dense warmup");
    // Run 200 steady-state queries (2 exact blocks of 100): MUST save probes AND run exact 2 steady audits!
    let sp_pre = sc_fast.saved_probes;
    for q in w_need..(w_need + 200) {
        let c = q % nc;
        for d in 0..dim { vec[d] = centroids[c * dim + d]; }
        vec[(q % dim)] += 0.02;
        let _ = gfork_opt::search_cascade_query(sc_fast, idx, 1, vec[..], masks[..], mcnt, 5, 8, 24, hits);
    }
    check(sc_fast.audits == w_need + 2 && sc_fast.warmup_queries == w_need && sc_fast.block_idx == 1,
          "t4: transitions to exact 1/100 steady-state stratification from block 0 after warmup");
    check(sc_fast.saved_probes > sp_pre, "t4: saves probes immediately after dense warmup");
    check(gfork_opt::crc_certified_risk_hi(sc_fast.cal) <= 0.05, "t4: E[L(tau_hat)] <= 0.05 preserved");

    // 2. Explicit 5% opt-out (`dense_warmup = 0`) stays cold (unwarmed) at 200 queries with only 2 audits & 0 saved probes!
    var sc_off = gfork_opt::SearchCascade {};
    check(gfork_opt::search_cascade_init(sc_off, 0.05, 1, 100, 0x54A0CA5CADE00001, 0), "t4: dense_warmup=0 opt-out init");
    for q in 0..200 {
        let c = q % nc;
        for d in 0..dim { vec[d] = centroids[c * dim + d]; }
        vec[(q % dim)] += 0.02;
        let _ = gfork_opt::search_cascade_query(sc_off, idx, 1, vec[..], masks[..], mcnt, 5, 8, 24, hits);
    }
    check(!sc_off.dense_warmup && sc_off.audits == 2 && sc_off.warmup_queries == 0 && !gfork_opt::finite_sample_warmed(sc_off.cal),
          "t4: dense_warmup=0 runs pure 1% stratified (2 audits / 200 queries, still unwarmed)");
    check(gfork_opt::crc_threshold(sc_off.cal) == 1e12 && gfork_opt::crc_certified_risk_hi(sc_off.cal) > 0.05 &&
          gfork_opt::crc_threshold(sc_fast.cal) < 1e12 && sc_fast.saved_probes > 0,
          "t4: dense warmup drops tau & certifies <= 0.05 in ~20 queries while sparse stays stuck at 1e12 after 200");

    // 3. Explicit force-on (`dense_warmup = 1`) works even with small `audit_every = 10`!
    var sc_force = gfork_opt::SearchCascade {};
    check(gfork_opt::search_cascade_init(sc_force, 0.10, 1, 10, 0x42, 1), "t4: dense_warmup=1 force-on init");
    let wf = gfork_opt::crc_min_warmup_n(sc_force.cal);
    for q in 0..(wf + 20) {
        let c = q % nc;
        for d in 0..dim { vec[d] = centroids[c * dim + d]; }
        vec[(q % dim)] += 0.02;
        let _ = gfork_opt::search_cascade_query(sc_force, idx, 1, vec[..], masks[..], mcnt, 5, 8, 24, hits);
    }
    check(sc_force.warmup_queries == wf && sc_force.audits == wf + 2 && sc_force.block_idx == 1 &&
          gfork_opt::finite_sample_warmed(sc_force.cal),
          "t4: dense_warmup=1 warms in exact wf queries then 2/20 steady-state audits from block 0");

    // 4. Bounded warmup under 100% adversarial loss & unreachable `alpha=1e-20`:
    //    (a) Even if every warmup query incurs 100% loss at low tau, `SearchCascade` exits dense warmup
    //        at exact `w_need`, transitions to 1/100 steady-state, and stays fail-closed at `tau == 1e12`!
    var sc_adv = gfork_opt::SearchCascade {};
    assert(gfork_opt::search_cascade_init(sc_adv));
    // Pre-poison all grid entries below 1e12 with huge loss_sum so `tau` can NEVER drop below 1e12!
    for g in 0..(sc_adv.cal.entries.len - 1) { sc_adv.cal.entries[g].loss_sum = 1000.0; }
    for q in 0..(w_need + 100) {
        let c = q % nc;
        for d in 0..dim { vec[d] = centroids[c * dim + d]; }
        vec[(q % dim)] += 0.02;
        let _ = gfork_opt::search_cascade_query(sc_adv, idx, 1, vec[..], masks[..], mcnt, 5, 8, 24, hits);
    }
    check(sc_adv.warmup_queries == w_need && sc_adv.audits == w_need + 1 && sc_adv.block_idx == 0 &&
          gfork_opt::crc_threshold(sc_adv.cal) == 1e12,
          "t4: 100% adversarial loss exits dense warmup at w_need, transitions to 1/100 block 0, and holds tau=1e12 fail-closed");

    //    (b) Unreachable `alpha = 1e-20` disables `dense_warmup` cleanly (no 100% infinite audit DoS!)
    var sc_tiny = gfork_opt::SearchCascade {};
    check(gfork_opt::search_cascade_init(sc_tiny, 1e-20, 1, 100, 0x77, 1), "t4: init with tiny alpha=1e-20");
    check(!sc_tiny.dense_warmup, "t4: unreachable warmup disables dense_warmup cleanly");
}

fn main() {
    test_t1_cli_rescue();
    test_t2_adaptive_ece_small_n();
    test_t3_crc_exact_finite_sample_warmup();
    test_t4_search_cascade_19_query_warmup();
    print("phase54a_cli_calib_verify: PASS=", g_pass, " FAIL=", g_fail);
    if g_fail != 0 { exit(1); }
}
