// Living Real-World Superoptimization Check: Gfork CP-159/160/158/166/173/218 vs `dadhi/dmax`
// Modes:
//   1. Default / `--offline-check`: <100 ms self-contained CI check (superopt_self_test, ratchet_self_test,
//      Helion tile pruner, JS code_features + Myers diff, QD+RFF+Tabu+Exp3+NSGA-II+3D-HV+SAVI+opt_eval1 CAS).
//   2. Live `--dmax-root=<path>` [--worker=<path>] [--work-dir=<path>] [--steps=48]:
//      Full 3-phase noise-free superopt + paired CRN SaviTest (alpha=0.01, n=24) against a local `dadhi/dmax` repo!
import std, math, os, proc, prof, csr, cas, gfork_opt, gfork_evolve, gfork_search.code_features;

struct CandEval {
    ok:       bool = false,
    flags:    i64  = 0,
    stage:    i64  = 0,
    passes:   i64  = 5,
    qstyle:   i64  = 0,
    lines:    i64  = 0,
    raw_b:    i64  = 0,
    min_b:    i64  = 0,
    gz9_b:    i64  = 0,
    br11_b:   i64  = 0,
    us:       f64  = 0.0,
    alloc_b:  i64  = 0,
}

fn parse_i64_tok(s: const u8[:], pos: i64&) -> i64 {
    while pos < s.len && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == ',' || s[pos] == '\r' || s[pos] == '\n') { pos += 1; }
    var neg = false;
    if pos < s.len && s[pos] == '-' { neg = true; pos += 1; }
    var v: i64 = 0;
    while pos < s.len && s[pos] >= '0' && s[pos] <= '9' {
        v = v * 10 + (s[pos] - '0');
        pos += 1;
    }
    return if neg { -v } else { v };
}

fn parse_f64_tok(s: const u8[:], pos: i64&) -> f64 {
    while pos < s.len && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == ',' || s[pos] == '\r' || s[pos] == '\n') { pos += 1; }
    var neg = false;
    if pos < s.len && s[pos] == '-' { neg = true; pos += 1; }
    var v: f64 = 0.0;
    while pos < s.len && s[pos] >= '0' && s[pos] <= '9' {
        v = v * 10.0 + (s[pos] - '0');
        pos += 1;
    }
    if pos < s.len && s[pos] == '.' {
        pos += 1;
        var scale: f64 = 0.1;
        while pos < s.len && s[pos] >= '0' && s[pos] <= '9' {
            v += (s[pos] - '0') * scale;
            scale *= 0.1;
            pos += 1;
        }
    }
    return if neg { -v } else { v };
}

fn eval_cand(ch: proc::Child&, cas_base: const u8[:], cas_hits: i64&,
             flags: i64, stage: i64, passes: i64, qstyle: i64, scale_str: const u8[:]) -> CandEval {
    var r = CandEval { flags: flags, stage: stage, passes: passes, qstyle: qstyle };
    let ckey = str(flags, ":", stage, ":", passes, ":", qstyle, ":", scale_str);
    var rec: u8[>..] = [];
    if cas_base.len > 0 && gfork_opt::opt_eval_cas_get("dmax.js", "worker_v4", ckey[..], rec, cas_base) {
        let pp = find(rec[..], "\"line\":\"");
        if pp >= 0 {
            let st = pp + 8;
            var en = st;
            while en < rec.len && rec[en] != '"' { en += 1; }
            let cached = rec[st..en];
            if cached.len >= 3 && cached[0] == 'O' && cached[1] == 'K' {
                var p: i64 = 2;
                r.lines = parse_i64_tok(cached, p);
                r.raw_b = parse_i64_tok(cached, p);
                r.min_b = parse_i64_tok(cached, p);
                r.gz9_b = parse_i64_tok(cached, p);
                r.br11_b = parse_i64_tok(cached, p);
                r.us = parse_f64_tok(cached, p);
                r.alloc_b = parse_i64_tok(cached, p);
                r.ok = true;
                cas_hits += 1;
                return r;
            }
        }
    }
    var cmd: u8[>..] = [];
    format(cmd, "EVAL ", flags, " ", stage, " ", passes, " ", qstyle, " ", scale_str, "\n");
    let _ = proc::write(ch, cmd[..]);
    var line: u8[>..] = [];
    // CP-158 timeout-safe read (30s guard prevents hung Node/JSDOM worker deadlock)
    let rc_rd = proc::read_line_timeout(ch, line, 30000);
    if rc_rd <= 0 {
        print(str("  [worker timeout/eof rc=", rc_rd, " flags=", flags, "]"));
        return r;
    }
    if line.len < 3 || line[0] != 'O' || line[1] != 'K' {
        print(str("  [worker err flags=", flags, " st=", stage, " q=", qstyle, "] ", line[..]));
        return r;
    }
    var p: i64 = 2;
    r.lines = parse_i64_tok(line[..], p);
    r.raw_b = parse_i64_tok(line[..], p);
    r.min_b = parse_i64_tok(line[..], p);
    r.gz9_b = parse_i64_tok(line[..], p);
    r.br11_b = parse_i64_tok(line[..], p);
    r.us = parse_f64_tok(line[..], p);
    r.alloc_b = parse_i64_tok(line[..], p);
    r.ok = true;
    if cas_base.len > 0 {
        let pjson = str("{\"line\":\"", line[..], "\"}");
        let _ = gfork_opt::opt_eval_cas_put("dmax.js", "worker_v4", ckey[..], true, pjson[..], cas_base);
    }
    return r;
}

fn cfg_to_vec(flags: i64, stage: i64, passes: i64, qstyle: i64, x_out: f64[18]&) {
    for b in 0..15 { x_out[b] = if (flags & (1 << b)) != 0 { 1.0 } else { 0.0 }; }
    x_out[15] = stage / 2.0;
    x_out[16] = (passes - 1) / 6.0;
    x_out[17] = qstyle / 2.0;
}

// 100% noise-free deterministic scalar objective:
//   Exact Brotli-11 (1.0/B) + Gzip-9 (0.15/B) + deterministic V8 heap allocs (180 * %change) + hard size-guard penalties.
fn score_det(r: const CandEval&, base: const CandEval&) -> f64 {
    var pen: f64 = 0.0;
    if r.lines > base.lines { pen += (r.lines - base.lines) * 300.0; }
    if r.raw_b > base.raw_b { pen += (r.raw_b - base.raw_b) * 3.0; }
    let d_br = (r.br11_b - base.br11_b) * 1.0;
    let d_gz = (r.gz9_b - base.gz9_b) * 0.15;
    let d_al = if base.alloc_b > 1 && r.alloc_b > 0 { ((r.alloc_b - base.alloc_b) / (base.alloc_b as f64)) * 180.0 } else { 0.0 };
    return d_br + d_gz + d_al + pen;
}

fn run_offline_check() {
    print("=== Gfork examples/dmax_superopt (--offline-check) ===");
    assert(gfork_opt::superopt_self_test());
    assert(gfork_evolve::ratchet_self_test());
    assert(gfork_opt::helion_prune_tile_ok(256, 4, 32, 3, 16, 32768));
    assert(!gfork_opt::helion_prune_tile_ok(300, 4, 32, 3, 16, 32768));

    // Embedded `dmax.js` tryFastFn micro-fixture (baseline rest-array vs PR #212 fixed-6-arg)
    let js_base: const u8[:] = "const ev = (x, a) => x[0] ? x[1] : x[1](...a)\nconst mk = (op, la, ra) => (...x) => applyOp(op, ev(la, x), ev(ra, x))\n";
    let js_opt: const u8[:] = "const ev = (x,a,b,c,d,e,w) => x[0] ? x[1] : x[1](a,b,c,d,e,w)\nconst mk = (op, la, ra) => (a,b,c,d,e,w) => applyOp(op, ev(la,a,b,c,d,e,w), ev(ra,a,b,c,d,e,w))\n";

    assert(code_features::detect_lang_from_ext("dmax.js") == code_features::LANG_JS);
    var v0: f32[256] = [0.0; 256];
    var v1: f32[256] = [0.0; 256];
    code_features::encode_code_vec(js_base, code_features::LANG_JS, v0);
    code_features::encode_code_vec(js_opt, code_features::LANG_JS, v1);
    let cos_sim = code_features::cosine_sim256(v0, v1);
    assert(cos_sim > 0.5 && cos_sim <= 1.001);
    let js_other: const u8[:] = "for (let i = 0; i < n; ++i) { if (!o[p[i]]) o[p[i]] = null; o = o[p[i]]; }\n";
    var v2: f32[256] = [0.0; 256];
    code_features::encode_code_vec(js_other, code_features::LANG_JS, v2);
    assert(code_features::cosine_sim256(v0, v2) < cos_sim);
    var mdiff: u8[>..] = [];
    let ed = code_features::myers_diff_lines(js_base, js_opt, mdiff);
    assert(ed == 4);

    // Deterministic 3D Pareto + QD + RFF + Tabu + Exp3 + SAVI smoke loop
    var rff = gfork_opt::RffSurrogate {};
    gfork_opt::rff_init(rff, 18, 32, 1.5, 0.05, 2026);
    var qd = gfork_opt::QdArchive {};
    var genomes = csr::CsrBytes {};
    gfork_opt::qd_init(qd, genomes, 2, 4, 4, -200.0, 20.0, -60.0, 10.0, 2026);
    var tabu = gfork_opt::TabuSet {};
    var bandit = gfork_opt::Exp3Hedge {};
    gfork_opt::exp3_init(bandit, 4, 0.3, 0.1, 2026);
    var anneal = gfork_opt::anneal_init(20.0, 0.5, 0.9, 2026);

    let base = CandEval { ok: true, lines: 1933, raw_b: 119835, min_b: 57946, gz9_b: 23842, br11_b: 21602, alloc_b: 38350000 };
    let win  = CandEval { ok: true, flags: 15023, stage: 2, passes: 7, lines: 1929, raw_b: 119004, min_b: 57167, gz9_b: 23745, br11_b: 21474, alloc_b: 19230000 };
    let sc_base = score_det(base, base);
    let sc_win  = score_det(win, base);
    assert(sc_win < sc_base - 150.0);
    assert(gfork_opt::anneal_accept(anneal, sc_base, sc_win));

    var xv: f64[18] = [0.0; 18];
    cfg_to_vec(0, 0, 5, 0, xv);
    gfork_opt::rff_update(rff, xv[..], sc_base);
    gfork_opt::tabu_put(tabu, "0:0:5:0");
    assert(gfork_opt::tabu_has(tabu, "0:0:5:0"));
    cfg_to_vec(win.flags, win.stage, win.passes, win.qstyle, xv);
    gfork_opt::rff_update(rff, xv[..], sc_win);
    let mu, vr = gfork_opt::rff_predict(rff, xv[..]);
    assert(mu < 0.0 && vr >= 0.0);
    let _ = gfork_opt::qd_insert(qd, genomes, 0, -128.0, -49.84, sc_win, "15023:2:7:0");
    assert(gfork_opt::qd_filled_niches(qd) == 1);

    let arm = gfork_opt::exp3_select(bandit);
    gfork_opt::exp3_update(bandit, arm, 0.9);

    let brs: f64[2] = [base.br11_b, win.br11_b];
    let gzs: f64[2] = [base.gz9_b, win.gz9_b];
    let als: f64[2] = [base.alloc_b, win.alloc_b];
    let hv0 = gfork_opt::pareto_hv_3d(brs[0..1], gzs[0..1], als[0..1], 21902.0, 24142.0, 46520000.0);
    let hv1 = gfork_opt::pareto_hv_3d(brs[..], gzs[..], als[..], 21902.0, 24142.0, 46520000.0);
    assert(hv1 > hv0 * 1.5);

    var savi = gfork_opt::savi_init(0.01);
    for _ in 0..24 { let _ = gfork_opt::savi_update_pair(savi, 19.23, 38.35); }
    assert(savi.rejected && gfork_opt::savi_wealth(savi) > 100.0);

    // Temp opt_eval1 CAS roundtrip (outside repo tree)
    var tmp_dir: u8[>..] = [];
    if !env("TEMP", tmp_dir) || tmp_dir.len == 0 {
        if !env("TMPDIR", tmp_dir) || tmp_dir.len == 0 { tmp_dir.append("/tmp"); }
    }
    let cas_root = str(tmp_dir[..], "/gfork_dmax_offline_cas");
    assert(gfork_opt::opt_eval_cas_put("dmax.js", "offline_v1", "15023:2:7:0", true, "{\"br11\":21474}", cas_root[..]));
    var got_rec: u8[>..] = [];
    assert(gfork_opt::opt_eval_cas_get("dmax.js", "offline_v1", "15023:2:7:0", got_rec, cas_root[..]));
    assert(find(got_rec[..], "21474") >= 0);

    print(str("  PASS: superopt_self_test + ratchet_self_test + Helion + JS cos=", cos_sim,
              " ed=", ed, " + 3D-HV ", hv0, "->", hv1, " + SAVI W=", gfork_opt::savi_wealth(savi),
              " + opt_eval1 CAS | Peak RSS KiB=", prof::proc_peak_rss_kib(pid())));
}

fn run_live(dmax_root: const u8[:], worker_js: const u8[:], work_dir: const u8[:], steps: i64) {
    assert(gfork_opt::superopt_self_test());
    assert(gfork_evolve::ratchet_self_test());
    let base_src = str(dmax_root, "/dmax.js");
    assert(file_exists(base_src[..]));
    assert(file_exists(worker_js));

    print(str("=== Gfork CP-159/160/158/166 Live Superopt vs ", base_src[..], " (steps=", steps, ") ==="));
    var cas_base: u8[>..] = [];
    cas::discover_base_dir(base_src[..], cas_base);
    var cas_hits: i64 = 0;

    let arg_root = str("--dmax-root=", dmax_root);
    let arg_work = str("--work-dir=", work_dir);
    let av: (const u8[:])[5] = ["node", "--expose-gc", worker_js, arg_root[..], arg_work[..]];
    var ch, ok_sp = proc::spawn_ex(av[..], "", "", true);
    assert(ok_sp);

    let base = eval_cand(ch, cas_base[..], cas_hits, 0, 0, 5, 0, "0.35");
    assert(base.ok);
    print(str("BASELINE: ", base.lines, " L | raw=", base.raw_b, " B | min=", base.min_b,
              " B | gz9=", base.gz9_b, " B | br11=", base.br11_b, " B | alloc=", base.alloc_b, " B"));

    let op_names: (const u8[:])[15] = [
        "0:ensurePath", "1:mangle+", "2:fastFn6", "3:noWriteVal", "4:runPatchEls",
        "5:isCtlTag", "6:toNameFast", "7:isObj", "8:isStr", "9:isFnSafe",
        "10:mkScript+walk", "11:pruneSubs+bindView", "12:setCap", "13:selDirty", "14:mkModInternal"
    ];

    var rff = gfork_opt::RffSurrogate {};
    gfork_opt::rff_init(rff, 18, 64, 1.8, 0.05, 2026);
    var qd = gfork_opt::QdArchive {};
    var genomes = csr::CsrBytes {};
    gfork_opt::qd_init(qd, genomes, 4, 8, 6, -500.0, 50.0, -60.0, 10.0, 2026);
    var tabu = gfork_opt::TabuSet {};
    var bandit = gfork_opt::Exp3Hedge {};
    gfork_opt::exp3_init(bandit, 15, 0.3, 0.1, 2026);
    var anneal = gfork_opt::anneal_init(35.0, 0.5, 0.92, 2026);

    var pf_br: f64[>..] = [];
    var pf_gz: f64[>..] = [];
    var pf_al: f64[>..] = [];
    var pf_all: f64[>..] = [];
    pf_br.push(base.br11_b); pf_gz.push(base.gz9_b); pf_al.push(base.alloc_b);
    pf_all.push(base.br11_b); pf_all.push(base.gz9_b); pf_all.push(base.alloc_b);
    let ref_br = base.br11_b + 300.0;
    let ref_gz = base.gz9_b + 300.0;
    let ref_al = base.alloc_b * 1.2 + 500000.0;
    let hv3_base = gfork_opt::pareto_hv_3d(pf_br[..], pf_gz[..], pf_al[..], ref_br, ref_gz, ref_al);

    var best_r = base;
    var best_sc: f64 = 0.0;
    var best_size_r = base;
    var xvec: f64[18] = [0.0; 18];

    print("\n--- [Phase 1] Single-Operator Marginal Ablation (15 Clean Operators, Noise-Free) ---");
    var seed_mask: i64 = 0;
    for bit in 0..15 {
        let fl = 1 << bit;
        let r = eval_cand(ch, cas_base[..], cas_hits, fl, 1, 5, 1, "0.35");
        if !r.ok {
            print(str("  [OP FAIL] ", op_names[bit]));
            continue;
        }
        let sc = score_det(r, base);
        let d_br = r.br11_b - base.br11_b;
        let d_gz = r.gz9_b - base.gz9_b;
        let d_al_pct = (r.alloc_b - base.alloc_b) / max(base.alloc_b as f64, 1.0) * 100.0;
        print(str("  ", op_names[bit], ": dL=", r.lines - base.lines, " dRaw=", r.raw_b - base.raw_b,
                  " dMin=", r.min_b - base.min_b, " dGz9=", d_gz, " dBr11=", d_br,
                  " dAlloc=", d_al_pct, "% | sc=", sc));
        cfg_to_vec(fl, 1, 5, 1, xvec);
        gfork_opt::rff_update(rff, xvec[..], sc);
        let gk = str(fl, ":1:5:1");
        gfork_opt::tabu_put(tabu, gk[..]);
        let _ = gfork_opt::qd_insert(qd, genomes, bit % 4, d_br, d_al_pct, sc, gk[..]);
        pf_br.push(r.br11_b); pf_gz.push(r.gz9_b); pf_al.push(r.alloc_b);
        pf_all.push(r.br11_b); pf_all.push(r.gz9_b); pf_all.push(r.alloc_b);
        seed_mask = seed_mask | fl;
        if sc < best_sc { best_sc = sc; best_r = r; }
        if r.lines <= base.lines && r.raw_b <= base.raw_b && r.br11_b < best_size_r.br11_b { best_size_r = r; }
    }

    print(str("\n--- [Phase 2] Surrogate-Guided QD + Exp3Hedge + STOKE MCMC (", steps, " steps) ---"));
    var cur_flags = seed_mask;
    var cur_stage: i64 = 1;
    var cur_passes: i64 = 5;
    var cur_qstyle: i64 = 1;
    var cur_sc: f64 = 1e30;
    let seed_st: i64[5] = [0, 1, 1, 1, 2];
    let seed_qs: i64[5] = [0, 0, 1, 2, 0];
    for si in 0..5 {
        let r = eval_cand(ch, cas_base[..], cas_hits, seed_mask, seed_st[si], 5, seed_qs[si], "0.35");
        if r.ok {
            let sc = score_det(r, base);
            let d_al_pct = (r.alloc_b - base.alloc_b) / max(base.alloc_b as f64, 1.0) * 100.0;
            cfg_to_vec(seed_mask, seed_st[si], 5, seed_qs[si], xvec);
            gfork_opt::rff_update(rff, xvec[..], sc);
            let gk = str(seed_mask, ":", seed_st[si], ":5:", seed_qs[si]);
            gfork_opt::tabu_put(tabu, gk[..]);
            let _ = gfork_opt::qd_insert(qd, genomes, si % 4, r.br11_b - base.br11_b, d_al_pct, sc, gk[..]);
            pf_br.push(r.br11_b); pf_gz.push(r.gz9_b); pf_al.push(r.alloc_b);
            pf_all.push(r.br11_b); pf_all.push(r.gz9_b); pf_all.push(r.alloc_b);
            if sc < cur_sc { cur_sc = sc; cur_stage = seed_st[si]; cur_qstyle = seed_qs[si]; }
            if sc < best_sc { best_sc = sc; best_r = r; }
            if r.lines <= base.lines && r.raw_b <= base.raw_b && r.br11_b < best_size_r.br11_b { best_size_r = r; }
        }
    }

    var rng_s: u64 = 0x2026D4A9;
    var tabu_skips: i64 = 0;
    for step in 0..steps {
        var pick_fl = cur_flags;
        var pick_st = cur_stage;
        var pick_pa = cur_passes;
        var pick_qs = cur_qstyle;
        var pick_arm: i64 = 0;
        var best_lcb: f64 = 1e30;
        var found_new = false;
        for _ in 0..10 {
            let arm = gfork_opt::exp3_select(bandit);
            let cand_fl = cur_flags ^ (1 << arm);
            var cand_st = cur_stage;
            var cand_pa = cur_passes;
            var cand_qs = cur_qstyle;
            rng_s = code_features::mix64(rng_s + 1);
            if (rng_s & 7) == 0 { cand_st = ((rng_s >> 4) % 3) as i64; }
            if (rng_s & 7) == 1 { cand_qs = ((rng_s >> 8) % 3) as i64; }
            if (rng_s & 15) == 2 { cand_pa = 3 + (((rng_s >> 12) % 5) as i64); }
            let gk = str(cand_fl, ":", cand_st, ":", cand_pa, ":", cand_qs);
            if gfork_opt::tabu_has(tabu, gk[..]) {
                tabu_skips += 1;
                continue;
            }
            cfg_to_vec(cand_fl, cand_st, cand_pa, cand_qs, xvec);
            let mu, vr = gfork_opt::rff_predict(rff, xvec[..]);
            let lcb = mu - 0.5 * sqrt(vr);
            if !found_new || lcb < best_lcb {
                found_new = true;
                best_lcb = lcb;
                pick_fl = cand_fl; pick_st = cand_st; pick_pa = cand_pa; pick_qs = cand_qs;
                pick_arm = arm;
            }
        }
        if !found_new { continue; }
        let gk = str(pick_fl, ":", pick_st, ":", pick_pa, ":", pick_qs);
        gfork_opt::tabu_put(tabu, gk[..]);
        let r = eval_cand(ch, cas_base[..], cas_hits, pick_fl, pick_st, pick_pa, pick_qs, "0.35");
        if !r.ok { gfork_opt::exp3_update(bandit, pick_arm, 0.0); continue; }
        let sc = score_det(r, base);
        let d_al_pct = (r.alloc_b - base.alloc_b) / max(base.alloc_b as f64, 1.0) * 100.0;
        cfg_to_vec(pick_fl, pick_st, pick_pa, pick_qs, xvec);
        gfork_opt::rff_update(rff, xvec[..], sc);
        let _ = gfork_opt::qd_insert(qd, genomes, step % 4, r.br11_b - base.br11_b, d_al_pct, sc, gk[..]);
        pf_br.push(r.br11_b); pf_gz.push(r.gz9_b); pf_al.push(r.alloc_b);
        pf_all.push(r.br11_b); pf_all.push(r.gz9_b); pf_all.push(r.alloc_b);

        let rew = clamp(0.5 + (cur_sc - sc) / 100.0, 0.0, 1.0);
        gfork_opt::exp3_update(bandit, pick_arm, rew);
        if gfork_opt::anneal_accept(anneal, cur_sc, sc) {
            cur_flags = pick_fl; cur_stage = pick_st; cur_passes = pick_pa; cur_qstyle = pick_qs;
            cur_sc = sc;
        }
        if sc < best_sc {
            best_sc = sc; best_r = r;
            print(str("  [step ", step, " NEW BEST] fl=", r.flags, " st=", r.stage, " pa=", r.passes, " q=", r.qstyle,
                      " -> ", r.lines, " L dRaw=", r.raw_b - base.raw_b, " dMin=", r.min_b - base.min_b,
                      " dGz9=", r.gz9_b - base.gz9_b, " br11=", r.br11_b, " (d=", r.br11_b - base.br11_b,
                      ") dAlloc=", d_al_pct, "% | sc=", sc));
        }
        if r.lines <= base.lines && r.raw_b <= base.raw_b && r.br11_b < best_size_r.br11_b {
            best_size_r = r;
        }
        if (step % 8) == 7 { let _ = gfork_opt::qd_migrate_ring(qd); }
    }

    let hv3_final = gfork_opt::pareto_hv_3d(pf_br[..], pf_gz[..], pf_al[..], ref_br, ref_gz, ref_al);
    var ranks: i64[>..] = [];
    gfork_opt::pareto_nondominated_rank(pf_all[..], pf_br.len, 3, ranks);
    var front0_cnt: i64 = 0;
    for rk in ranks { if rk == 0 { front0_cnt += 1; } }
    print("\n--- [Phase 2 Summary] ---");
    print(str("  Exact 3D Pareto HV: ", hv3_base, " -> ", hv3_final,
              " (+", ((hv3_final - hv3_base) / max(hv3_base, 1.0) * 100.0), "%)"));
    print(str("  NSGA-II Rank-0: ", front0_cnt, "/", pf_br.len,
              " | QdArchive Niches: ", gfork_opt::qd_filled_niches(qd), " | Tabu Skips: ", tabu_skips,
              " | opt_eval1 CAS Hits: ", cas_hits, " | RffSurrogate N=", rff.n_obs,
              " | Peak RSS KiB: ", prof::proc_peak_rss_kib(pid())));
    print(str("  Best-Size-Only: fl=", best_size_r.flags, " st=", best_size_r.stage, " pa=", best_size_r.passes,
              " q=", best_size_r.qstyle, " -> br11=", best_size_r.br11_b, " (d=", best_size_r.br11_b - base.br11_b, ")"));

    print("\n--- [Phase 3] Layer-0 SaviTest Paired CRN Certification (alpha = 0.01, n = 24) ---");
    var pcmd: u8[>..] = [];
    format(pcmd, "BENCH_PAIR 0 0 5 0 ", best_r.flags, " ", best_r.stage, " ", best_r.passes, " ", best_r.qstyle, " 24\n");
    let _ = proc::write(ch, pcmd[..]);
    var pline: u8[>..] = [];
    if proc::read_line_timeout(ch, pline, 120000) > 0 && pline.len > 5 && pline[0] == 'P' {
        var savi_lat = gfork_opt::savi_init(0.01);
        var savi_mem = gfork_opt::savi_init(0.01);
        var pos: i64 = 5;
        var bl: f64[>..] = []; var cl: f64[>..] = [];
        var bm: f64[>..] = []; var cm: f64[>..] = [];
        for _ in 0..24 {
            if pos >= pline.len { break; }
            let la = parse_f64_tok(pline[..], pos);
            let lb = parse_f64_tok(pline[..], pos);
            let ma = parse_f64_tok(pline[..], pos);
            let mb = parse_f64_tok(pline[..], pos);
            bl.push(la); cl.push(lb); bm.push(ma); cm.push(mb);
            let _ = gfork_opt::savi_update_pair(savi_lat, lb, la);
            let _ = gfork_opt::savi_update_pair(savi_mem, mb, ma);
        }
        let sb = prof::summarize(bl[..]);
        let sc = prof::summarize(cl[..]);
        let mb_s = prof::summarize(bm[..]);
        let mc_s = prof::summarize(cm[..]);
        print(str("  Latency p50 (us): base=", sb.p50_val, " -> winner=", sc.p50_val,
                  " | SAVI ", savi_lat.wins, "/", savi_lat.n_pairs, " W=", gfork_opt::savi_wealth(savi_lat), " cert=", savi_lat.rejected));
        print(str("  Heap alloc p50 (B): base=", mb_s.p50_val, " -> winner=", mc_s.p50_val,
                  " | SAVI ", savi_mem.wins, "/", savi_mem.n_pairs, " W=", gfork_opt::savi_wealth(savi_mem), " cert=", savi_mem.rejected));
    }

    var wcmd: u8[>..] = [];
    format(wcmd, "WRITE_WINNER ", best_r.flags, " ", best_r.stage, " ", best_r.passes, " ", best_r.qstyle, "\n");
    let _ = proc::write(ch, wcmd[..]);
    var wline: u8[>..] = [];
    let _ = proc::read_line_timeout(ch, wline, 30000);
    let win_path = str(work_dir, "/winner.src.js");
    var orig_src: u8[>..] = [];
    var win_src: u8[>..] = [];
    if read_file(base_src[..], orig_src) && read_file(win_path[..], win_src) {
        var bvec: f32[256] = [0.0; 256];
        var wvec: f32[256] = [0.0; 256];
        code_features::encode_code_vec(orig_src[..], code_features::LANG_JS, bvec);
        code_features::encode_code_vec(win_src[..], code_features::LANG_JS, wvec);
        let cos_sim = code_features::cosine_sim256(bvec, wvec);
        var mdiff: u8[>..] = [];
        let ed = code_features::myers_diff_lines(orig_src[..], win_src[..], mdiff);
        print(str("\nWINNER: ", wline[..]));
        print(str("  CP-160 Structural cosine=", cos_sim, " | Myers edit distance=", ed, " lines"));
    }

    let _ = proc::write(ch, "QUIT\n");
    proc::close_stdin(ch);
    let _ = proc::kill_tree(ch);
}

fn main() {
    let av = args();
    var dmax_root: u8[>..] = [];
    var worker_js: u8[>..] = [];
    var work_dir: u8[>..] = [];
    var steps: i64 = 48;
    var offline = false;
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        if a == "--offline-check" { offline = true; i += 1; continue; }
        if starts_with(a, "--dmax-root=") { dmax_root.clear(); dmax_root.append(a[12..]); i += 1; continue; }
        if starts_with(a, "--worker=") { worker_js.clear(); worker_js.append(a[9..]); i += 1; continue; }
        if starts_with(a, "--work-dir=") { work_dir.clear(); work_dir.append(a[11..]); i += 1; continue; }
        if starts_with(a, "--steps=") {
            let v, ok = parse_int(a[8..]);
            if ok && v >= 1 && v <= 512 { steps = v; }
            i += 1; continue;
        }
        i += 1;
    }
    if offline || dmax_root.len == 0 {
        run_offline_check();
        return;
    }
    if worker_js.len == 0 { worker_js.append("examples/dmax_superopt/worker.mjs"); }
    if work_dir.len == 0 { work_dir.append(".work/dmax_superopt"); }
    run_live(dmax_root[..], worker_js[..], work_dir[..], steps);
}
