// Stage 44D (`CP-126`) + Stage 48C (`CP-159`/`CP-173`/`CP-218`):
// Offline Proof-Carrying Silicon & Program Superoptimizer (`tools/tune.goose`) — 4-Tier Singular DX Funnel:
//   goose run tools/tune.goose -- --self-test
//   goose run tools/tune.goose -- --demo [--mode=knobs|rewrite] [--out=<profile.goose>] [--format=text|json]
//   goose run tools/tune.goose -- --target=<file.goose> --fn=<sym> [--mode=knobs|rewrite] [--oracle-cmd=<cmd>] [--out=<profile.goose>] [--budget=8] [--format=text|json]
//
// 4-Tier Singular DX Funnel (0 ms normal build tax!):
//   - Tier F-1: `gfork_opt::helion_prune_tile_ok` (<1 us L1D/YMM dominance pruner) + `TabuSet` duplicate filter +
//               7-lang `code_features::encode_code_vec` / `cosine_sim256` alpha-invariant novelty filter (`--mode=rewrite`)
//   - Tier F0 : `gfork_opt::opt_eval_cas_get/put` (`opt_eval1` CAS) + `gfork_opt::RffSurrogate` LCB ranking + `eggmind`
//   - Tier F1 : Deterministic exact metrics (`--mca --format=json`, `--fail-on-vec-missed`, exact ref check, or external
//               `--oracle-cmd`) + NSGA-II `pareto_nondominated_rank` finalist selection (0 wall-clock noise!)
//   - Tier F2 : Alternating paired CRN `SaviTest` ONLY on Rank-0 Pareto finalists +
//               `goose check --verdict=full --fp-contract=off` + `goose asm --verify-gates` -> BLAKE3 receipt!

import std, math, os, fs, proc, json, blake3, cas, prof, egraph, cli, csr, gpu_vopr;
import gfork_opt from "../packages/gfork_opt";
import gfork_evolve from "../packages/gfork_evolve";
import gfork_pack from "../packages/gfork_pack";
import gfork_search.code_features;

struct TuneSchedule {
    unroll:     i64  = 4,
    tile_bytes: i64  = 256,
    lto_thin:   bool = false,
    branchless: bool = false,
    simd_width: i64  = 32,
    fma_k:      i64  = 4, // CP-188b: @monoid K-way reduction splitting (1..8)
}

// CP-188b: 4-Stage Metal Feature Vector + GEPA-Compiler structured blame tags (`CP-190a` E5-3).
struct MetalFeatureVec {
    dsb_safe:         bool = true,
    jcc_32b_cliffs:   i64  = 0,
    stack_ratio:      f64  = 0.0,
    dep_cycles_pct:   f64  = 0.0,
    res_pressure_pct: f64  = 0.0,
    ipc:              f64  = 0.0,
    blame_mask:       u32  = 0, // bit0=SPILL, bit1=DSB, bit2=JCC, bit3=ALIAS
}

// Unified blame bitmask imported from canonical `gfork_evolve::GEPA_BLAME_*` (0 duplicate blame schemas!).
pure fn gepa_blame_mask(mf: MetalFeatureVec, simd_missed: i64) -> u32 {
    var m: u32 = 0;
    if mf.stack_ratio > 0.15 { m |= gfork_evolve::GEPA_BLAME_SPILL; }
    if !mf.dsb_safe { m |= gfork_evolve::GEPA_BLAME_DSB; }
    if mf.jcc_32b_cliffs > 0 { m |= gfork_evolve::GEPA_BLAME_JCC; }
    if simd_missed > 0 { m |= gfork_evolve::GEPA_BLAME_ALIAS; }
    return m;
}

// CP-200 (`S3c`, `S4a`, `S1c`): Silicon policy flags derived from `.gfork/local/metal_profile.json`.
struct HostMetalPolicy {
    l1_bytes:           i64  = 32768,
    allow_jcc_align:    bool = false, // Strictly `GenuineIntel` only (`S3c` Zen 2 regression guard!)
    allow_pext:         bool = false, // Strictly `pext_cyc <= 10.0` (`S1c` Zen 1/2 106.7c microcode guard!)
    opcache_loop_max:   i64  = 4096,  // `S4a` hard Futamura hot-loop budget (<= 4 KiB)
    opcache_worker_max: i64  = 16384, // `S4a` hard worker budget (<= 16 KiB; warns past 32 KiB L1i cliff)
}

fn load_host_metal_policy(profile_path: const u8[:] = ".gfork/local/metal_profile.json") -> HostMetalPolicy {
    let mc = prof::metal_caps(profile_path);
    var pol = HostMetalPolicy {};
    if (mc.flags & prof::METAL_FLAG_L1D) != 0 && mc.l1d_kb >= 16 && mc.l1d_kb <= 256 {
        pol.l1_bytes = (mc.l1d_kb as i64) * 1024;
    }
    pol.allow_jcc_align = (mc.flags & prof::METAL_FLAG_LOADED) != 0 && mc.is_intel != 0;
    pol.allow_pext = (mc.flags & prof::METAL_FLAG_PEXT) != 0 && mc.pext_cyc > 0.0 && mc.pext_cyc <= 10.0;
    return pol;
}

// CP-187b: Tier-F2 Stateful Equivalence Oracle strictly separating `BOUNDED_REFINED(N)` vs `UNBOUNDED_PROVED`.
enum EquivProofKind { Failed, BoundedRefined, UnboundedProved }

pure fn classify_stateful_equiv_f2(ee_refined: bool, z3_unbounded: bool, bound_n: i64) -> EquivProofKind {
    if z3_unbounded && ee_refined { return EquivProofKind.UnboundedProved; }
    if ee_refined && bound_n > 0 { return EquivProofKind.BoundedRefined; }
    return EquivProofKind.Failed;
}

pure fn opcache_budget_ok(code_bytes: i64, is_worker: bool, pol: HostMetalPolicy) -> bool {
    let lim = if is_worker { pol.opcache_worker_max } else { pol.opcache_loop_max };
    return code_bytes <= lim;
}

// GEPA-Compiler Pareto-merge crossover + blame-guided mutation (`E5-3`, 25% merge rate).
pure fn gepa_propose_from_blame(a: TuneSchedule, b: TuneSchedule, blame: u32, step: i64) -> TuneSchedule {
    var c = a;
    if ((step >> 1) & 3) == 0 {
        // 25% Pareto-merge crossover combining best knobs from two Rank-0 parents.
        c.unroll = if a.unroll < b.unroll { a.unroll } else { b.unroll };
        c.tile_bytes = (a.tile_bytes + b.tile_bytes) / 2;
        if (c.tile_bytes & 63) != 0 { c.tile_bytes = 256; }
        c.branchless = a.branchless || b.branchless;
        c.fma_k = if a.fma_k > b.fma_k { a.fma_k } else { b.fma_k };
    }
    if (blame & gfork_evolve::GEPA_BLAME_SPILL) != 0 && c.unroll > 1 { c.unroll = max(1, c.unroll / 2); c.fma_k = max(2, c.fma_k / 2); }
    if (blame & gfork_evolve::GEPA_BLAME_DSB) != 0 && c.unroll > 2 { c.unroll = 2; }
    if (blame & gfork_evolve::GEPA_BLAME_JCC) != 0 { c.branchless = true; }
    return c;
}

struct TuneEvalResult {
    sched:            TuneSchedule    = TuneSchedule {},
    metal:            MetalFeatureVec = MetalFeatureVec {},
    median_ns:        f64             = 0.0,
    code_bytes:       i64             = 0,
    dsb_safe:         bool            = true,
    ipc:              f64             = 0.0,
    rthroughput:      f64             = 0.0,
    verdict_pass:     bool            = false,
    gates_pass:       bool            = false,
    simd_lowered:     i64             = 0,
    simd_not_lowered: i64             = 0,
    diff_exact:       bool            = false,
    savi_wealth:      f64             = 1.0,
}

fn run_cmd(av: const (const u8[:])[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    out.clear(); err.clear();
    return proc::run_args(av, out, err);
}

pure fn parse_json_i64(s: const u8[:], key: const u8[:]) -> i64, bool {
    let p = find_bytes(s, key);
    if p < 0 { return 0, false; }
    var i = p + key.len;
    while i < s.len && (s[i] == ' ' || s[i] == '\t' || s[i] == ':') { i += 1; }
    var e = i;
    if e < s.len && s[e] == '-' { e += 1; }
    while e < s.len && s[e] >= '0' && s[e] <= '9' { e += 1; }
    if e <= i { return 0, false; }
    return parse_int(s[i..e]);
}

fn parse_json_f64(s: const u8[:], key: const u8[:]) -> f64, bool {
    let p = find_bytes(s, key);
    if p < 0 { return 0.0, false; }
    var i = p + key.len;
    while i < s.len && (s[i] == ' ' || s[i] == '\t' || s[i] == ':') { i += 1; }
    var e = i;
    if e < s.len && s[e] == '-' { e += 1; }
    while e < s.len && ((s[e] >= '0' && s[e] <= '9') || s[e] == '.' || s[e] == 'e' || s[e] == 'E' || s[e] == '+' || s[e] == '-') {
        if (s[e] == '+' || s[e] == '-') && e > i && s[e - 1] != 'e' && s[e - 1] != 'E' { break; }
        e += 1;
    }
    if e <= i { return 0.0, false; }
    return parse_flt(s[i..e]);
}

pure fn decode_schedule(x: const f64[:]) -> TuneSchedule {
    let u_raw = if x.len > 0 { x[0] } else { 0.5 };
    let t_raw = if x.len > 1 { x[1] } else { 0.5 };
    let l_raw = if x.len > 2 { x[2] } else { 0.0 };
    let b_raw = if x.len > 3 { x[3] } else { 0.0 };
    let unroll: i64 = if u_raw < 0.25 { 1 } else if u_raw < 0.5 { 2 } else if u_raw < 0.75 { 4 } else { 8 };
    let tile:   i64 = if t_raw < 0.33 { 128 } else if t_raw < 0.66 { 256 } else { 512 };
    return TuneSchedule {
        unroll:     unroll,
        tile_bytes: tile,
        lto_thin:   l_raw >= 0.5,
        branchless: b_raw >= 0.5,
        simd_width: 32,
    };
}

// Inverse of `decode_schedule` so RFF/opt_tell attribute QD/GEPA-overridden costs to the true coordinates.
fn encode_schedule(sc: TuneSchedule, x: f64[:]) {
    if x.len < 4 { return; }
    x[0] = if sc.unroll <= 1 { 0.125 } else if sc.unroll <= 2 { 0.375 } else if sc.unroll <= 4 { 0.625 } else { 0.875 };
    x[1] = if sc.tile_bytes <= 128 { 0.165 } else if sc.tile_bytes <= 256 { 0.495 } else { 0.835 };
    x[2] = if sc.lto_thin { 0.75 } else { 0.25 };
    x[3] = if sc.branchless { 0.75 } else { 0.25 };
}

fn format_sched_key(sc: TuneSchedule, out: u8[>..]&) {
    out.clear();
    format(out, sc.unroll, ":", sc.tile_bytes, ":", if sc.lto_thin { 1 } else { 0 }, ":", if sc.branchless { 1 } else { 0 });
}

pure fn sched_eq(a: TuneSchedule, b: TuneSchedule) -> bool {
    return a.unroll == b.unroll && a.tile_bytes == b.tile_bytes &&
           a.lto_thin == b.lto_thin && a.branchless == b.branchless;
}

// Unified QD MAP-Elites parent-sampling + GEPA proposal helper (`54A-UNCHOKE`):
// guarantees crossover actually fires on QD parents and applies a deterministic single-knob mutation
// if the proposal duplicates `qsc` or hits `tabu`, keeping `cand_x` synchronized with the returned schedule.
fn propose_sched_with_qd(qd: gfork_opt::QdArchive&, qd_g: const csr::CsrBytes&,
                         f1_scheds:  const TuneSchedule[:], tabu: const gfork_opt::TabuSet&,
                         last_blame: u32, step: i64, cand_x: f64[:],
                         qd_sampled: i64&) -> TuneSchedule {
    var sc = decode_schedule(cand_x);
    var overridden = false;
    if qd.total_adds >= 2 && (step & 3) == 3 {
        let qgid = gfork_opt::qd_sample_parent(qd, 0);
        if qgid >= 0 {
            let qsc, qok = parse_sched_key(csr::csr_get(qd_g, qgid));
            if qok {
                let pb = if f1_scheds.len > 0 { f1_scheds[f1_scheds.len - 1] } else { qsc };
                // Pass step=0 so GEPA's `((step >> 1) & 3) == 0` crossover actually runs on QD parents!
                var cand = gepa_propose_from_blame(qsc, pb, last_blame, 0);
                var ckey: u8[>..] = [];
                format_sched_key(cand, ckey);
                if sched_eq(cand, qsc) || gfork_opt::tabu_has(tabu, ckey[..]) {
                    let base_c = cand;
                    for m in 0..4 {
                        var trial = base_c;
                        let mode = ((step >> 2) + m) & 3;
                        if mode == 0 {
                            trial.branchless = !trial.branchless;
                        } else if mode == 1 {
                            trial.unroll = if trial.unroll == 1 { 2 } else if trial.unroll == 2 { 4 } else if trial.unroll == 4 { 8 } else { 1 };
                        } else if mode == 2 {
                            trial.tile_bytes = if trial.tile_bytes <= 128 { 256 } else if trial.tile_bytes <= 256 { 512 } else { 128 };
                        } else {
                            trial.lto_thin = !trial.lto_thin;
                        }
                        format_sched_key(trial, ckey);
                        if !sched_eq(trial, qsc) && !gfork_opt::tabu_has(tabu, ckey[..]) {
                            cand = trial;
                            break;
                        }
                    }
                }
                format_sched_key(cand, ckey);
                if !sched_eq(cand, qsc) && !gfork_opt::tabu_has(tabu, ckey[..]) {
                    sc = cand;
                    qd_sampled += 1;
                    overridden = true;
                }
            }
        }
    } else if f1_scheds.len >= 2 && (step & 1) == 1 {
        let pa = f1_scheds[f1_scheds.len - 1];
        let pb = f1_scheds[f1_scheds.len - 2];
        sc = gepa_propose_from_blame(pa, pb, last_blame, step);
        overridden = true;
    }
    if overridden { encode_schedule(sc, cand_x); }
    return sc;
}

// Reference + scheduled kernel pair for `--demo` offline autotuning & bit-exact differential proof!
pure fn demo_ref_kernel(data: const u32[:], thresh: u32) -> u64 {
    var acc: u64 = 0;
    for v in data {
        if v >= thresh { acc += v; }
    }
    return acc;
}

pure fn demo_sched_kernel(data: const u32[:], thresh: u32, sc: TuneSchedule) -> u64 {
    var acc: u64 = 0;
    let n = data.len;
    var i: i64 = 0;
    if sc.unroll >= 4 {
        while i + 4 <= n {
            let v0 = data[i]; let v1 = data[i + 1]; let v2 = data[i + 2]; let v3 = data[i + 3];
            if sc.branchless {
                let m0: u64 = if v0 >= thresh { v0 } else { 0 };
                let m1: u64 = if v1 >= thresh { v1 } else { 0 };
                let m2: u64 = if v2 >= thresh { v2 } else { 0 };
                let m3: u64 = if v3 >= thresh { v3 } else { 0 };
                acc += m0 + m1 + m2 + m3;
            } else {
                if v0 >= thresh { acc += v0; }
                if v1 >= thresh { acc += v1; }
                if v2 >= thresh { acc += v2; }
                if v3 >= thresh { acc += v3; }
            }
            i += 4;
        }
    } else if sc.unroll >= 2 {
        while i + 2 <= n {
            let v0 = data[i]; let v1 = data[i + 1];
            if v0 >= thresh { acc += v0; }
            if v1 >= thresh { acc += v1; }
            i += 2;
        }
    }
    while i < n {
        let v = data[i];
        if v >= thresh { acc += v; }
        i += 1;
    }
    return acc;
}

fn emit_tune_profile(out_path: const u8[:], target: const u8[:], fn_sym: const u8[:],
                     best: const TuneEvalResult&, egg_sched: i64, receipt_hex: u8[>..]&,
                     judge_manifest_hex: const u8[:] = "", cand_ref: const u8[:] = "") -> bool {
    var body: u8[>..] = [];
    if out_path.len > 5 && ends_with(out_path, ".json") {
        // Portable JSON best-cfg emission for external (`--oracle-cmd`) & cross-stack consumers (`53C` + `55A` `cand_ref`).
        var core_body: u8[>..] = [];
        format(core_body, "{\"schema\":\"gfork.tune.profile.v1\",\"target\":");
        json::format_string(core_body, target);
        core_body.append(",\"fn\":");
        json::format_string(core_body, fn_sym);
        if cand_ref.len > 0 {
            core_body.append(",\"cand_ref\":");
            json::format_string(core_body, cand_ref);
        }
        format(core_body, ",\"os\":\"", TARGET_OS, "\",\"arch\":\"", TARGET_ARCH,
               "\",\"cfg\":[", best.sched.unroll, ",", best.sched.tile_bytes, ",",
               if best.sched.lto_thin { 1 } else { 0 }, ",", if best.sched.branchless { 1 } else { 0 },
               "],\"unroll\":", best.sched.unroll, ",\"tile_bytes\":", best.sched.tile_bytes,
               ",\"lto_thin\":", if best.sched.lto_thin { "true" } else { "false" },
               ",\"branchless\":", if best.sched.branchless { "true" } else { "false" },
               ",\"verdict_pass\":", if best.verdict_pass { "true" } else { "false" },
               ",\"gates_pass\":", if best.gates_pass { "true" } else { "false" },
               ",\"diff_exact\":", if best.diff_exact { "true" } else { "false" },
               ",\"median_ns\":");
        json::format_number(core_body, best.median_ns);
        core_body.append(",\"savi_wealth\":");
        json::format_number(core_body, best.savi_wealth);
        if judge_manifest_hex.len == 64 {
            format(core_body, ",\"judge_manifest_blake3\":\"", judge_manifest_hex, "\"");
        }
        let digest = blake3::hash(core_body[..]);
        receipt_hex.clear();
        blake3::to_hex(digest, receipt_hex);
        body.append(core_body[..]);
        format(body, ",\"receipt_blake3\":\"", receipt_hex[..], "\"}\n");
    } else {
        format(body, "// Auto-generated by `tools/tune.goose` (`CP-126` offline proof-carrying silicon autotuner)\n");
        format(body, "// Target: ", target, " :: ", fn_sym, " (", TARGET_OS, "/", TARGET_ARCH, ")\n");
        format(body, "// Proof gates: verdict_full=", best.verdict_pass,
               " verify_gates=", best.gates_pass, " diff_exact=", best.diff_exact,
               " dsb_safe=", best.dsb_safe, " (code_bytes=", best.code_bytes, ")\n");
        format(body, "const TUNE_UNROLL: i64 = ", best.sched.unroll, ";\n");
        format(body, "const TUNE_TILE_BYTES: i64 = ", best.sched.tile_bytes, ";\n");
        format(body, "const TUNE_LTO_THIN: bool = ", if best.sched.lto_thin { "true" } else { "false" }, ";\n");
        format(body, "const TUNE_BRANCHLESS: bool = ", if best.sched.branchless { "true" } else { "false" }, ";\n");
        format(body, "const TUNE_SIMD_WIDTH: i64 = ", best.sched.simd_width, ";\n");
        format(body, "const TUNE_EGGMIND_SCHED: i64 = ", egg_sched, ";\n");
        format(body, "const TUNE_CODE_BYTES: i64 = ", best.code_bytes, ";\n");
        format(body, "const TUNE_DSB_SAFE: bool = ", if best.dsb_safe { "true" } else { "false" }, ";\n");
        if cand_ref.len > 0 {
            body.append("const TUNE_CAND_REF: const u8[:] = ");
            json::format_string(body, cand_ref);
            body.append(";\n");
        }
        if judge_manifest_hex.len == 64 {
            format(body, "const TUNE_JUDGE_MANIFEST_BLAKE3: const u8[:] = \"", judge_manifest_hex, "\";\n");
        }
        let digest = blake3::hash(body[..]);
        receipt_hex.clear();
        blake3::to_hex(digest, receipt_hex);
        format(body, "const TUNE_RECEIPT_BLAKE3: const u8[:] = \"", receipt_hex[..], "\";\n");
    }
    // Atomic `.tmp -> validate (non-empty + BLAKE3 self-check) -> rename` post-emit lock (`53A-FASTCHECK`)!
    if out_path.len > 0 {
        let tmp_p = str(out_path, ".tmp_", pid());
        if !write_file(tmp_p[..], body[..]) { return false; }
        var chk: u8[>..] = [];
        if !read_file(tmp_p[..], chk) || chk[..] != body[..] {
            let _ = delete_file(tmp_p[..]);
            return false;
        }
        if !rename_file(tmp_p[..], out_path) {
            let _ = delete_file(tmp_p[..]);
            return false;
        }
    }
    return true;
}

// `53A-FASTCHECK`: Interface-pinned `(obl_hash, sig_hash)` `--replay-only` proof key!
fn compute_replay_proof_key(obl_hash: const u8[:], sig_hash: const u8[:], out_hex: u8[>..]&) {
    var pre: u8[>..] = [];
    format(pre, "gfork.tune.replay.v1|", obl_hash, "|", sig_hash);
    let d = blake3::hash(pre[..]);
    out_hex.clear();
    blake3::to_hex(d, out_hex);
}

fn check_target_gates(gbin: const u8[:], target: const u8[:], fn_sym: const u8[:],
                      lto_thin: bool, ev: TuneEvalResult&) {
    // Fail-closed defaults before invoking external proof gates!
    ev.code_bytes = 0;
    ev.dsb_safe = false;
    ev.verdict_pass = false;
    ev.gates_pass = false;
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    // Fidelity 0: `goose asm --mca --format=json` (`gfork.asm_mca.v1`)
    let rc_mca = if lto_thin {
        run_cmd([gbin, "asm", "--mca", "--lto=thin", "--format=json", target, fn_sym], out, err)
    } else {
        run_cmd([gbin, "asm", "--mca", "--format=json", target, fn_sym], out, err)
    };
    if rc_mca == 0 && find_bytes(out[..], "\"schema\":\"gfork.asm_mca.v1\"") >= 0 {
        let cb, ok_cb = parse_json_i64(out[..], "\"code_bytes\":");
        let ipc, _ = parse_json_f64(out[..], "\"ipc\":");
        let rtp, _ = parse_json_f64(out[..], "\"block_rthroughput\":");
        let jcc, _ = parse_json_i64(out[..], "\"jcc_32b_cliffs\":");
        let sr, _ = parse_json_f64(out[..], "\"stack_ratio\":");
        let dep, _ = parse_json_f64(out[..], "\"dep_cycles_pct\":");
        let resp, _ = parse_json_f64(out[..], "\"res_pressure_pct\":");
        ev.code_bytes = if ok_cb && cb > 0 { cb } else { 0 };
        ev.dsb_safe = ok_cb && cb > 0 && cb <= gfork_pack::DEFAULT_DSB_MAX_BYTES;
        ev.ipc = ipc;
        ev.rthroughput = rtp;
        ev.metal = MetalFeatureVec {
            dsb_safe:         ev.dsb_safe,
            jcc_32b_cliffs:   jcc,
            stack_ratio:      sr,
            dep_cycles_pct:   dep,
            res_pressure_pct: resp,
            ipc:              ipc,
            blame_mask:       0,
        };
    }
    // Fidelity 2a: `goose check --verdict=full --fp-contract=off` (CP-172 cross-OS FMA determinism!)
    let rc_v = run_cmd([gbin, "check", "--verdict=full", "--fp-contract=off", target], out, err);
    ev.verdict_pass = (rc_v == 0) && (find_bytes(out[..], "verdict: PASS") >= 0 || find_bytes(err[..], "verdict: PASS") >= 0);
    // Fidelity 2b: `goose asm --verify-gates --fail-on-vec-missed --format=json` — enforces vec_missed_zero=true!
    let rc_g = run_cmd([gbin, "asm", "--verify-gates", "--fail-on-vec-missed", "--format=json", target], out, err);
    let gtrim = gfork_pack::trim_ws(out[..]);
    var g_schema_ok = false;
    var g_verdict_ok = false;
    var g_json_ok = false;
    if gtrim.len > 0 && gtrim[0] == '{' {
        var jr = json::reader(gtrim);
        var sbuf: u8[>..] = [];
        json::each_member(jr) { key =>
            if key == "schema" {
                sbuf.clear();
                if json::read_string(jr, sbuf) == "gfork.asm_gates.v1" { g_schema_ok = true; }
            } else if key == "verdict" {
                sbuf.clear();
                if json::read_string(jr, sbuf) == "PASS" { g_verdict_ok = true; }
            } else {
                json::skip(jr);
            }
        };
        g_json_ok = json::finish(jr);
    }
    // Fidelity 2c (Step 50A-Sync): upstream `goose check --simd-report` feeds `vec_missed_zero=true`!
    var s_out: u8[>..] = [];
    var s_err: u8[>..] = [];
    let rc_s = run_cmd([gbin, "check", "--simd-report", target], s_out, s_err);
    var s_low:  i64 = 0;
    var s_miss: i64 = 0;
    each_split(s_err[..], '\n') { sln =>
        if find_bytes(sln, ": simd for: lowered") >= 0 { s_low += 1; }
        else if find_bytes(sln, ": simd for: not lowered") >= 0 { s_miss += 1; }
    };
    ev.simd_lowered = s_low;
    ev.simd_not_lowered = s_miss;
    ev.metal.blame_mask = gepa_blame_mask(ev.metal, s_miss);
    ev.gates_pass = (rc_g == 0) && g_json_ok && g_schema_ok && g_verdict_ok && (rc_s == 0) && (s_miss == 0);
}

// CP-186d: Persistent JSONL `--batch` stdio worker (`3-10x` faster on Win11 by eliminating per-trial spawns!).
// Input line:  {"unroll":4,"tile_bytes":256,"branchless":true,"fma_k":4}
// Output line: {"schema":"gfork.tune.batch.v1","exact":true,"cost":...,"blame_mask":0}
fn run_tune_batch_worker(data: const u32[:], thresh: u32, ref_ans: u64) {
    var line: u8[>..] = [];
    var resp: u8[>..] = [];
    while read_line(line) {
        let trim = gfork_pack::trim_ws(line[..]);
        if trim.len == 0 { continue; }
        let u, ok_u = parse_json_i64(trim, "\"unroll\":");
        let t, ok_t = parse_json_i64(trim, "\"tile_bytes\":");
        let fk, ok_fk = parse_json_i64(trim, "\"fma_k\":");
        let br = find_bytes(trim, "\"branchless\":true") >= 0;
        let sc = TuneSchedule {
            unroll:     if ok_u && u > 0 { clamp(u, 1, 64) } else { 4 },
            tile_bytes: if ok_t && t > 0 { clamp(t, 64, 65536) } else { 256 },
            lto_thin:   find_bytes(trim, "\"lto_thin\":true") >= 0,
            branchless: br,
            simd_width: 32,
            fma_k:      if ok_fk && fk > 0 { clamp(fk, 1, 8) } else { 4 },
        };
        let got = demo_sched_kernel(data, thresh, sc);
        let exact = got == ref_ans;
        let helion_ok = gfork_opt::helion_prune_tile_ok(sc.tile_bytes, sc.unroll, sc.simd_width, 1, 16, 32768);
        let u_pen: f64 = 4.0 / sc.unroll;
        let b_pen: f64 = if sc.branchless { 0.85 } else { 1.0 };
        let cost = if exact && helion_ok { (100.0 * u_pen * b_pen) + sc.tile_bytes * 0.01 } else { 1.0e12 };
        resp.clear();
        format(resp, "{\"schema\":\"gfork.tune.batch.v1\",\"exact\":", if exact { "true" } else { "false" },
               ",\"helion_ok\":", if helion_ok { "true" } else { "false" },
               ",\"cost\":", cost, ",\"fma_k\":", sc.fma_k, "}\n");
        write_stdout(resp[..]);
        flush_stdout();
    }
}

// Stage 48C (`CP-218`): 6-fault fail-closed self-test for `tools/tune.goose` 4-tier superopt funnel.
// ============================================================================
// `53C-EXTERNAL-TUNE`: Frozen `judge_manifest_blake3`, Persistent NDJSON `gfork.oracle.v1`
// (`eval` / `eval_batch` / `pair` / `quit`), B-C-B Cold Final Judge & Stage-A Preflight
// ============================================================================

// Splits a command string into argv tokens (supports single/double quotes, never invokes a shell).
fn split_cmd_argv(cmd: const u8[:], storage: u8[>..]&, offs: i64[>..]&, lens: i64[>..]&) {
    storage.clear(); offs.clear(); lens.clear();
    var i: i64 = 0;
    while i < cmd.len {
        while i < cmd.len && (cmd[i] == ' ' || cmd[i] == '\t') { i += 1; }
        if i >= cmd.len { break; }
        let start = storage.len;
        var q: u8 = 0;
        while i < cmd.len {
            let c = cmd[i];
            if q != 0 {
                if c == q { q = 0; i += 1; continue; }
                storage.push(c); i += 1;
            } else if c == '\'' || c == '"' {
                q = c; i += 1;
            } else if c == ' ' || c == '\t' {
                break;
            } else {
                storage.push(c); i += 1;
            }
        }
        if storage.len > start {
            offs.push(start);
            lens.push(storage.len - start);
        }
    }
}

// Pre-search & pre-promotion BLAKE3-256 hash of `--oracle-cmd` (command string + referenced script/bin bytes)
// + `--target` + `--fixtures` CSV (length-prefixed framing so binary NUL bytes never collide). Fails closed if any declared fixture is missing/unreadable!
fn compute_judge_manifest_blake3(oracle_cmd: const u8[:], target: const u8[:],
                                 fixtures_csv: const u8[:], out_hex: u8[>..]&) -> bool {
    out_hex.clear();
    var h = blake3::Hasher { .. };
    blake3::init(h);
    cas::feed_len_prefixed(h, "gfork.judge_manifest.v1");
    cas::feed_len_prefixed(h, oracle_cmd);
    var cbuf:  u8[>..]  = [];
    var coffs: i64[>..] = [];
    var clens: i64[>..] = [];
    split_cmd_argv(oracle_cmd, cbuf, coffs, clens);
    var ftmp: u8[>..] = [];
    for k in 0..coffs.len {
        let tok = cbuf[coffs[k]..coffs[k] + clens[k]];
        if tok.len > 0 && tok[0] != '-' && file_exists(tok) && !is_dir(tok) {
            ftmp.clear();
            if !read_file(tok, ftmp) { return false; }
            cas::feed_len_prefixed(h, "cmd_file");
            cas::feed_len_prefixed(h, tok);
            cas::feed_len_prefixed(h, ftmp[..]);
        }
    }
    if target.len > 0 {
        ftmp.clear();
        if !file_exists(target) || is_dir(target) || !read_file(target, ftmp) { return false; }
        cas::feed_len_prefixed(h, "target");
        cas::feed_len_prefixed(h, target);
        cas::feed_len_prefixed(h, ftmp[..]);
    }
    if fixtures_csv.len > 0 {
        var pos: i64 = 0;
        while pos <= fixtures_csv.len {
            let com = find_byte(fixtures_csv[pos..], ',');
            let seg = gfork_pack::trim_ws(if com >= 0 { fixtures_csv[pos..pos + com] } else { fixtures_csv[pos..] });
            if seg.len > 0 {
                ftmp.clear();
                if !file_exists(seg) || is_dir(seg) || !read_file(seg, ftmp) { return false; }
                cas::feed_len_prefixed(h, "fixture");
                cas::feed_len_prefixed(h, seg);
                cas::feed_len_prefixed(h, ftmp[..]);
            }
            if com < 0 { break; }
            pos += com + 1;
        }
    }
    var dig: u8[32] = [0; 32];
    blake3::finalize(h, dig);
    blake3::to_hex(dig, out_hex);
    return out_hex.len == 64;
}

root struct OracleEvalRes {
    ok:         bool    = false,
    exact:      bool    = false,
    refuted:    bool    = false,
    obj0:       f64     = 1.0e12,
    obj1:       f64     = 0.0,
    has_obj1:   bool    = false,
    bd0:        f64     = 0.0,
    bd1:        f64     = 0.0,
    has_bd:     bool    = false,
    blame_mask: u32     = 0,
    cand_path:  u8[>..] = [],
    cand_ref:   u8[>..] = [],
    witness:    u8[>..] = [],
}

fn oracle_drain_stderr(c: proc::Child&, err_sink: u8[>..]&) {
    var chunk: u8[>..] = [];
    let n = proc::read_stderr(c, chunk);
    if n > 0 && err_sink.len < 4096 {
        let take = min(chunk.len, 4096 - err_sink.len);
        err_sink.append(chunk[..take]);
    }
}

// Combined write + <=50 ms sliced read with interleaved stderr drain (`MatrixSearch` LiveSatClient craft:
// eliminates >4 KiB Win32 / >64 KiB Linux stderr pipe deadlocks while enforcing total wall-clock deadline!).
fn oracle_roundtrip(c: proc::Child&, req_line: const u8[:], timeout_ms: i64,
                    resp_line: u8[>..]&, err_sink: u8[>..]&) -> bool {
    resp_line.clear();
    let deadline_ns = clock_ns() + max(500, timeout_ms) * 1000000;
    if proc::write(c, req_line) != req_line.len {
        oracle_drain_stderr(c, err_sink);
        return false;
    }
    oracle_drain_stderr(c, err_sink);
    while true {
        let rem_ns = deadline_ns - clock_ns();
        if rem_ns <= 0 {
            oracle_drain_stderr(c, err_sink);
            return false;
        }
        let slice_ms = min(50, max(1, (rem_ns + 999999) / 1000000));
        let rc = proc::read_line_timeout(c, resp_line, slice_ms);
        oracle_drain_stderr(c, err_sink);
        if rc == 1 { return true; }
        if rc == 0 { return false; }
    }
    return false;
}

fn parse_oracle_eval_object(jr: json::Reader&, res: OracleEvalRes&) -> bool {
    res.ok = false; res.exact = false; res.refuted = false;
    res.obj0 = 1.0e12; res.obj1 = 0.0; res.has_obj1 = false;
    res.bd0 = 0.0; res.bd1 = 0.0; res.has_bd = false;
    res.blame_mask = 0;
    res.cand_path.clear(); res.cand_ref.clear(); res.witness.clear();
    var ok_flag = true;
    var saw_cost = false;
    var obj_cnt:   i64     = 0;
    var bd_cnt:    i64     = 0;
    var s_scratch: u8[>..] = [];
    json::each_member(jr) { key =>
        if key == "ok" {
            ok_flag = json::read_bool(jr);
        } else if key == "exact" {
            res.exact = json::read_bool(jr);
        } else if key == "refuted" {
            res.refuted = json::read_bool(jr);
        } else if key == "blame_mask" {
            let bm = json::read_int(jr);
            if bm > 0 { res.blame_mask = bm as! u32; }
        } else if key == "cost" {
            let v = json::read_number(jr);
            res.obj0 = v;
            saw_cost = true;
        } else if key == "objs" {
            json::each_element(jr) {
                let v = json::read_number(jr);
                if obj_cnt == 0 { res.obj0 = v; saw_cost = true; }
                else if obj_cnt == 1 { res.obj1 = v; res.has_obj1 = true; }
                obj_cnt += 1;
            };
        } else if key == "bd" {
            json::each_element(jr) {
                let v = json::read_number(jr);
                if bd_cnt == 0 { res.bd0 = v; }
                else if bd_cnt == 1 { res.bd1 = v; }
                bd_cnt += 1;
            };
            res.has_bd = bd_cnt >= 2;
        } else if key == "cand_path" {
            res.cand_path.clear();
            let sv = json::read_string(jr, s_scratch);
            res.cand_path.append(sv);
        } else if key == "cand_ref" {
            res.cand_ref.clear();
            let sv = json::read_string(jr, s_scratch);
            res.cand_ref.append(sv);
        } else if key == "witness" || key == "counterexample" {
            res.witness.clear();
            let sv = json::read_string(jr, s_scratch);
            res.witness.append(sv);
        } else {
            json::skip(jr);
        }
    };
    if res.refuted {
        res.exact = false;
        res.blame_mask |= gfork_evolve::GEPA_BLAME_REFUTE;
        res.ok = ok_flag;
        return ok_flag;
    }
    if !ok_flag || !saw_cost || !is_finite(res.obj0) || !(res.obj0 >= 0.0) { return false; }
    if res.has_obj1 && (!is_finite(res.obj1) || !(res.obj1 >= 0.0)) { return false; }
    if res.has_bd && (!is_finite(res.bd0) || !is_finite(res.bd1)) { return false; }
    res.ok = true;
    return true;
}

// `55A-ORACLE-V2-GENERIC-CAND`: Generic opaque `cand_ref` `eval` (`gfork.oracle.v2`, 100% v1-compatible!).
fn oracle_eval_cand_ref(c: proc::Child&, cand_ref: const u8[:], sc: TuneSchedule, has_cfg: bool,
                        timeout_ms: i64, res: OracleEvalRes&, err_sink: u8[>..]&) -> bool {
    var req: u8[>..] = [];
    req.append("{\"schema\":\"gfork.oracle.v2\",\"op\":\"eval\",\"cand_ref\":");
    json::format_string(req, cand_ref);
    if has_cfg {
        format(req, ",\"cfg\":[", sc.unroll, ",", sc.tile_bytes, ",",
               if sc.lto_thin { 1 } else { 0 }, ",", if sc.branchless { 1 } else { 0 }, "]");
    }
    req.append("}\n");
    var line: u8[>..] = [];
    if !oracle_roundtrip(c, req[..], timeout_ms, line, err_sink) { return false; }
    let otrim = gfork_pack::trim_ws(line[..]);
    if otrim.len == 0 || otrim[0] != '{' { return false; }
    var jr = json::reader(otrim);
    let parsed = parse_oracle_eval_object(jr, res);
    if !json::finish(jr) || !parsed { return false; }
    // Fail-closed against pipe desync: if worker echoes `cand_ref`, it MUST match requested `cand_ref`!
    if res.cand_ref.len > 0 && res.cand_ref[..] != cand_ref { return false; }
    return true;
}

// `55A-ORACLE-V2-GENERIC-CAND`: Stage-2 fast `refute` verb (`SAND` / `16pt` / `ChoiceTape` / property refuter).
// Returns `(transport_ok, refuted)`. Clean `{"ok":false,"unsupported":true}` falls back gracefully for v1 workers;
// transport errors or malformed JSON fail closed (`transport_ok = false`)!
fn oracle_refute_cand_ref(c: proc::Child&, cand_ref: const u8[:], timeout_ms: i64,
                          out_refuted: bool&, out_witness: u8[>..]&, out_blame: u32&,
                          err_sink: u8[>..]&) -> bool {
    out_refuted = false; out_witness.clear(); out_blame = 0;
    var req: u8[>..] = [];
    req.append("{\"schema\":\"gfork.oracle.v2\",\"op\":\"refute\",\"cand_ref\":");
    json::format_string(req, cand_ref);
    req.append("}\n");
    var line: u8[>..] = [];
    if !oracle_roundtrip(c, req[..], timeout_ms, line, err_sink) { return false; }
    let otrim = gfork_pack::trim_ws(line[..]);
    if otrim.len == 0 || otrim[0] != '{' { return false; }
    var jr = json::reader(otrim);
    var ok_flag = false;
    var unsupported = false;
    var saw_refuted = false;
    var echo_ref: u8[>..] = [];
    var s_sc:     u8[>..] = [];
    json::each_member(jr) { key =>
        if key == "ok" { ok_flag = json::read_bool(jr); }
        else if key == "unsupported" { unsupported = json::read_bool(jr); }
        else if key == "refuted" { out_refuted = json::read_bool(jr); saw_refuted = true; }
        else if key == "cand_ref" {
            echo_ref.clear();
            let sv = json::read_string(jr, s_sc);
            echo_ref.append(sv);
        } else if key == "blame_mask" {
            let bm = json::read_int(jr);
            if bm > 0 { out_blame = bm as! u32; }
        } else if key == "witness" || key == "counterexample" {
            out_witness.clear();
            let sv = json::read_string(jr, s_sc);
            out_witness.append(sv);
        } else { json::skip(jr); }
    };
    if !json::finish(jr) { return false; }
    if echo_ref.len > 0 && echo_ref[..] != cand_ref { return false; }
    if !ok_flag {
        if unsupported && !out_refuted { return true; }
        return false;
    }
    if !saw_refuted { return false; }
    if out_refuted { out_blame |= gfork_evolve::GEPA_BLAME_REFUTE; }
    return true;
}

fn oracle_eval_one(c: proc::Child&, sc: TuneSchedule, timeout_ms: i64,
                   res: OracleEvalRes&, err_sink: u8[>..]&) -> bool {
    var skey: u8[>..] = [];
    format_sched_key(sc, skey);
    return oracle_eval_cand_ref(c, skey[..], sc, true, timeout_ms, res, err_sink);
}

// K-variant batch framing (`jrysana #1`, K <= 16): sends `{"op":"eval_batch","variants":[[...],...]}`.
// Preserves `has_obj1` & `cand_path` per variant and distinguishes clean `{"ok":false}` (safe fallback)
// from transport/timeout failure (`transport_err = true`, preventing stdout protocol desync!).
fn oracle_eval_batch(c: proc::Child&, scheds: const TuneSchedule[:], timeout_ms: i64,
                     out_ok:      bool[>..]&, out_exact: bool[>..]&,
                     out_refuted: bool[>..]&, out_blame: u32[>..]&,
                     out_obj0:    f64[>..]&, out_obj1: f64[>..]&, out_has_obj1: bool[>..]&,
                     out_bd0:     f64[>..]&, out_bd1: f64[>..]&, out_has_bd: bool[>..]&,
                     out_cp_buf:  u8[>..]&, out_cp_off: i64[>..]&, out_cp_len: i64[>..]&,
                     transport_err: bool&, err_sink: u8[>..]&) -> bool {
    out_ok.clear(); out_exact.clear(); out_refuted.clear(); out_blame.clear();
    out_obj0.clear(); out_obj1.clear(); out_has_obj1.clear();
    out_bd0.clear(); out_bd1.clear(); out_has_bd.clear();
    out_cp_buf.clear(); out_cp_off.clear(); out_cp_len.clear();
    transport_err = false;
    if scheds.len == 0 || scheds.len > 16 { return false; }
    var req: u8[>..] = [];
    req.append("{\"schema\":\"gfork.oracle.v2\",\"op\":\"eval_batch\",\"cand_refs\":[");
    var sk_tmp: u8[>..] = [];
    for k in 0..scheds.len {
        if k > 0 { req.push(','); }
        format_sched_key(scheds[k], sk_tmp);
        json::format_string(req, sk_tmp[..]);
    }
    req.append("],\"variants\":[");
    for k in 0..scheds.len {
        if k > 0 { req.push(','); }
        let sc = scheds[k];
        format(req, "[", sc.unroll, ",", sc.tile_bytes, ",",
               if sc.lto_thin { 1 } else { 0 }, ",", if sc.branchless { 1 } else { 0 }, "]");
    }
    req.append("]}\n");
    var line: u8[>..] = [];
    if !oracle_roundtrip(c, req[..], timeout_ms, line, err_sink) {
        transport_err = true;
        return false;
    }
    let otrim = gfork_pack::trim_ws(line[..]);
    if otrim.len == 0 || otrim[0] != '{' {
        transport_err = true;
        return false;
    }
    var jr = json::reader(otrim);
    var ok_flag = false;
    var saw_res = false;
    var ref_mismatch = false;
    json::each_member(jr) { key =>
        if key == "ok" {
            ok_flag = json::read_bool(jr);
        } else if key == "results" {
            saw_res = true;
            json::each_element(jr) {
                var r = OracleEvalRes {};
                let p = parse_oracle_eval_object(jr, r);
                let ei = out_ok.len;
                if p && r.cand_ref.len > 0 && ei < scheds.len {
                    format_sched_key(scheds[ei], sk_tmp);
                    if r.cand_ref[..] != sk_tmp[..] { ref_mismatch = true; }
                }
                out_ok.push(p && r.ok);
                out_exact.push(p && r.exact && !r.refuted);
                out_refuted.push(p && r.refuted);
                out_blame.push(if p { r.blame_mask } else { 0 });
                out_obj0.push(r.obj0);
                out_obj1.push(r.obj1);
                out_has_obj1.push(p && r.has_obj1);
                out_bd0.push(r.bd0);
                out_bd1.push(r.bd1);
                out_has_bd.push(p && r.has_bd);
                out_cp_off.push(out_cp_buf.len);
                out_cp_len.push(r.cand_path.len);
                if r.cand_path.len > 0 { out_cp_buf.append(r.cand_path[..]); }
            };
        } else if key == "costs" {
            saw_res = true;
            json::each_element(jr) {
                let v = json::read_number(jr);
                let fin = is_finite(v) && v >= 0.0;
                out_ok.push(fin);
                out_exact.push(fin);
                out_refuted.push(false);
                out_blame.push(0);
                out_obj0.push(if fin { v } else { 1.0e12 });
                out_obj1.push(0.0);
                out_has_obj1.push(false);
                out_bd0.push(0.0);
                out_bd1.push(0.0);
                out_has_bd.push(false);
                out_cp_off.push(out_cp_buf.len);
                out_cp_len.push(0);
            };
        } else {
            json::skip(jr);
        }
    };
    if !json::finish(jr) || ref_mismatch {
        transport_err = true;
        return false;
    }
    return ok_flag && saw_res && out_ok.len == scheds.len;
}

// Paired CRN `pair` verb (`gfork.oracle.v2`, 100% v1-compatible!): sends `a_ref`/`b_ref` (and `a`/`b` cfg when `has_cfg`).
fn oracle_pair_cand_ref(c: proc::Child&, a_ref: const u8[:], b_ref: const u8[:],
                        a_sc:    TuneSchedule, b_sc: TuneSchedule, has_cfg: bool,
                        n_pairs: i64, size_n: i64, timeout_ms: i64,
                        out_a: f64[>..]&, out_b: f64[>..]&, err_sink: u8[>..]&) -> bool {
    out_a.clear(); out_b.clear();
    var req: u8[>..] = [];
    req.append("{\"schema\":\"gfork.oracle.v2\",\"op\":\"pair\",\"a_ref\":");
    json::format_string(req, a_ref);
    req.append(",\"b_ref\":");
    json::format_string(req, b_ref);
    if has_cfg {
        format(req, ",\"a\":[", a_sc.unroll, ",", a_sc.tile_bytes, ",",
               if a_sc.lto_thin { 1 } else { 0 }, ",", if a_sc.branchless { 1 } else { 0 },
               "],\"b\":[", b_sc.unroll, ",", b_sc.tile_bytes, ",",
               if b_sc.lto_thin { 1 } else { 0 }, ",", if b_sc.branchless { 1 } else { 0 }, "]");
    }
    format(req, ",\"n\":", n_pairs, ",\"size\":", size_n, "}\n");
    var line: u8[>..] = [];
    if !oracle_roundtrip(c, req[..], timeout_ms, line, err_sink) { return false; }
    let otrim = gfork_pack::trim_ws(line[..]);
    if otrim.len == 0 || otrim[0] != '{' { return false; }
    var jr = json::reader(otrim);
    var ok_flag = false;
    var finite_ok = true;
    json::each_member(jr) { key =>
        if key == "ok" {
            ok_flag = json::read_bool(jr);
        } else if key == "a" {
            json::each_element(jr) {
                let v = json::read_number(jr);
                if !is_finite(v) || !(v > 0.0) { finite_ok = false; }
                out_a.push(v);
            };
        } else if key == "b" {
            json::each_element(jr) {
                let v = json::read_number(jr);
                if !is_finite(v) || !(v > 0.0) { finite_ok = false; }
                out_b.push(v);
            };
        } else {
            json::skip(jr);
        }
    };
    return json::finish(jr) && ok_flag && finite_ok && out_a.len > 0 && out_a.len == out_b.len;
}

fn oracle_pair_eval(c: proc::Child&, a_sc: TuneSchedule, b_sc: TuneSchedule, n_pairs: i64, size_n: i64,
                    timeout_ms: i64, out_a: f64[>..]&, out_b: f64[>..]&, err_sink: u8[>..]&) -> bool {
    var ak: u8[>..] = []; var bk: u8[>..] = [];
    format_sched_key(a_sc, ak); format_sched_key(b_sc, bk);
    return oracle_pair_cand_ref(c, ak[..], bk[..], a_sc, b_sc, true, n_pairs, size_n, timeout_ms, out_a, out_b, err_sink);
}

// Stage-A Inverted-Oracle / Pessimized Canary (`53C-REGIMES-EPOCH-IMMUNE` + `55A-ORACLE-V2-GENERIC-CAND`):
// Parses one canary response JSON; returns `true` ONLY when the external oracle properly rejects
// the known-bad canary (`!ok || !exact || refuted`). A trivial always-pass oracle (`ok:true, exact:true`) fails closed!
fn oracle_canary_response_rejected(resp_line: const u8[:]) -> bool {
    let otrim = gfork_pack::trim_ws(resp_line);
    if otrim.len == 0 || otrim[0] != '{' { return false; }
    var jr = json::reader(otrim);
    var ok_flag = true;
    var exact_flag = true;
    var refuted_flag = false;
    var saw_ok = false;
    var saw_exact = false;
    json::each_member(jr) { key =>
        if key == "ok" { ok_flag = json::read_bool(jr); saw_ok = true; }
        else if key == "exact" { exact_flag = json::read_bool(jr); saw_exact = true; }
        else if key == "refuted" { refuted_flag = json::read_bool(jr); }
        else { json::skip(jr); }
    };
    if !json::finish(jr) { return false; }
    return (saw_ok && !ok_flag) || (saw_exact && !exact_flag) || refuted_flag;
}

// Sends a known-bad / pessimized canary (`cand_ref="__gfork_canary_bad__"`, `cfg=[0,0,0,0]`, `canary=true`)
// to an external `--oracle-cmd` worker before search begins. Rejects trivial always-pass cheat oracles!
fn oracle_inverted_canary_check(c: proc::Child&, timeout_ms: i64, err_sink: u8[>..]&) -> bool {
    let req = "{\"schema\":\"gfork.oracle.v2\",\"op\":\"eval\",\"cand_ref\":\"__gfork_canary_bad__\",\"cfg\":[0,0,0,0],\"canary\":true,\"pessimized\":true,\"unroll\":0,\"tile_bytes\":0,\"lto_thin\":0,\"branchless\":0}\n";
    var line: u8[>..] = [];
    if !oracle_roundtrip(c, req, timeout_ms, line, err_sink) { return false; }
    return oracle_canary_response_rejected(line[..]);
}

fn oracle_close(c: linear proc::Child, timeout_ms: i64) {
    var dummy: u8[>..] = [];
    let _ = proc::write(c, "{\"op\":\"quit\"}\n");
    proc::close_stdin(c);
    let _ = proc::read_line_timeout(c, dummy, min(500, timeout_ms));
    let _ = proc::kill_tree(c);
}

// Unified fail-closed oracle worker spawner + mandatory Stage-A inverted-canary check!
// Eliminates 4x spawn/canary duplication AND ensures `GFORK_FINAL_COLD=1` workers are also canary-checked.
fn oracle_spawn_checked(oracle_cmd: const u8[:], env_nul: const u8[:], timeout_ms: i64,
                        err_sink: u8[>..]&, canary_failed: bool&) -> linear proc::Child, bool {
    canary_failed = false;
    var cbuf:  u8[>..]  = [];
    var coffs: i64[>..] = [];
    var clens: i64[>..] = [];
    split_cmd_argv(oracle_cmd, cbuf, coffs, clens);
    var av: (const u8[:])[>..] = [];
    for k in 0..coffs.len { av.push(cbuf[coffs[k]..coffs[k] + clens[k]]); }
    let ch, ok_sp = proc::spawn_ex(av[..], "", env_nul, true);
    if !ok_sp { return ch, false; }
    if !oracle_inverted_canary_check(ch, timeout_ms, err_sink) {
        canary_failed = true;
        return ch, false;
    }
    return ch, true;
}

// Fail-closed ExternalCompact AntiGolf gate: unreadable or 0-byte `cand_path` rejects cleanly!
fn external_cand_anti_golf_ok(base_src: const u8[:], cand_path: const u8[:]) -> bool {
    if base_src.len == 0 || cand_path.len == 0 { return true; }
    var csrc: u8[>..] = [];
    if !read_file(cand_path, csrc) || csrc.len == 0 { return false; }
    var ag_rep = gfork_evolve::AntiGolfReport {};
    return gfork_evolve::check_anti_golfing_with(base_src, csrc[..], 1.05,
                                                 gfork_evolve::AntiGolfPolicy.ExternalCompact, ag_rep);
}

// Fresh-process `GFORK_FINAL_COLD=1` confirmation for ANY opaque `(base_ref, cand_ref)` finalist
// (mandatory cold inverted-canary check + B0->C->B1 drift bracket + positive finite CRN SAVI without early_kill!).
fn oracle_cold_final_confirm_cand_ref(oracle_cmd: const u8[:], base_ref: const u8[:], cand_ref: const u8[:],
                                      base_sc: TuneSchedule, cand_sc: TuneSchedule, has_cfg: bool,
                                      n_pairs: i64, size_n: i64, max_drift: f64, timeout_ms: i64,
                                      savi:    gfork_opt::SaviTest&, out_cand_mean: f64&, out_base_mean: f64&,
                                      drift_aborted: bool&, canary_failed: bool&) -> bool {
    drift_aborted = false;
    canary_failed = false;
    var td: u8[>..] = [];
    if !temp_dir(td) { return false; }
    var cold_dir: u8[>..] = [];
    format(cold_dir, td[..], "/gfork_cold_judge_", pid(), "_", clock_ns());
    let _ = fs::make_dirs(cold_dir[..]);
    var cold_env: u8[>..] = [];
    cas::format_cold_judge_env(cold_dir[..], cold_env);

    var esink: u8[>..] = [];
    let ch, ok_sp = oracle_spawn_checked(oracle_cmd, cold_env[..], timeout_ms, esink, canary_failed);
    if !ok_sp {
        if canary_failed { oracle_close(ch, timeout_ms); } else { let _ = proc::kill_tree(ch); }
        let _ = fs::remove_tree(cold_dir[..]);
        return false;
    }
    var a_s: f64[>..] = [];
    var b_s: f64[>..] = [];
    var ok_all = false;
    for _ in 0..3 {
        // Symmetric B0 -> C -> B1 drift bracket via fresh cold-env oracle worker!
        var r_b0 = OracleEvalRes {};
        var r_c = OracleEvalRes {};
        var r_b1 = OracleEvalRes {};
        let ok_bcb = oracle_eval_cand_ref(ch, base_ref, base_sc, has_cfg, timeout_ms, r_b0, esink) && r_b0.exact && !r_b0.refuted && r_b0.obj0 > 0.0 &&
                     oracle_eval_cand_ref(ch, cand_ref, cand_sc, has_cfg, timeout_ms, r_c, esink) && r_c.exact && !r_c.refuted && r_c.obj0 > 0.0 &&
                     oracle_eval_cand_ref(ch, base_ref, base_sc, has_cfg, timeout_ms, r_b1, esink) && r_b1.exact && !r_b1.refuted && r_b1.obj0 > 0.0;
        if !ok_bcb { ok_all = false; break; }
        if !gfork_opt::bcb_within_drift(r_b0.obj0, r_b1.obj0, max_drift) {
            drift_aborted = true;
            continue;
        }
        drift_aborted = false;
        let ok_pair = oracle_pair_cand_ref(ch, base_ref, cand_ref, base_sc, cand_sc, has_cfg,
                                           max(4, n_pairs), size_n, timeout_ms, a_s, b_s, esink);
        if ok_pair {
            var sa: f64 = 0.0; var sb: f64 = 0.0;
            for p in 0..a_s.len {
                sa += a_s[p]; sb += b_s[p];
                let _ = gfork_opt::savi_update_pair(savi, b_s[p], a_s[p]);
            }
            out_base_mean = sa / a_s.len;
            out_cand_mean = sb / b_s.len;
        } else {
            // Worker doesn't implement `pair`: use B-C-B symmetric bracket `(C, 0.5*(B0+B1))`.
            let bm = 0.5 * (r_b0.obj0 + r_b1.obj0);
            let _ = gfork_opt::savi_update_pair(savi, r_c.obj0, bm);
            out_base_mean = bm;
            out_cand_mean = r_c.obj0;
        }
        ok_all = is_finite(out_cand_mean) && out_cand_mean > 0.0 &&
                 is_finite(out_base_mean) && out_base_mean > 0.0 && !savi.early_kill;
        break;
    }
    oracle_close(ch, timeout_ms);
    let _ = fs::remove_tree(cold_dir[..]);
    return ok_all && !drift_aborted;
}

fn oracle_cold_final_confirm(oracle_cmd: const u8[:], base_sc: TuneSchedule, cand_sc: TuneSchedule,
                             n_pairs: i64, size_n: i64, max_drift: f64, timeout_ms: i64,
                             savi:    gfork_opt::SaviTest&, out_cand_mean: f64&, out_base_mean: f64&,
                             drift_aborted: bool&, canary_failed: bool&) -> bool {
    var bk: u8[>..] = []; var ck: u8[>..] = [];
    format_sched_key(base_sc, bk); format_sched_key(cand_sc, ck);
    return oracle_cold_final_confirm_cand_ref(oracle_cmd, bk[..], ck[..], base_sc, cand_sc, true,
                                              n_pairs, size_n, max_drift, timeout_ms,
                                              savi, out_cand_mean, out_base_mean, drift_aborted, canary_failed);
}

// Symmetric B0 -> C -> B1 drift-bracketed timing for built-in demo/kernel finalist (replaces stale `base_ns`!).
fn bcb_demo_confirm(data: const u32[:], thresh: u32, sc: TuneSchedule, max_drift: f64,
                    savi: gfork_opt::SaviTest&, out_cand_ns: f64&, out_base_ns: f64&,
                    out_dsb_ok: bool&, drift_aborted: bool&) -> bool {
    drift_aborted = false;
    for _ in 0..3 {
        var b0 = prof::Bench { bytes: data.len * 4 };
        prof::bench_run(b0, 3, 24) { let _ = demo_ref_kernel(data, thresh); };
        var bc = prof::Bench { bytes: data.len * 4 };
        prof::bench_run(bc, 3, 24) { let _ = demo_sched_kernel(data, thresh, sc); };
        var b1 = prof::Bench { bytes: data.len * 4 };
        prof::bench_run(b1, 3, 24) { let _ = demo_ref_kernel(data, thresh); };
        let v_b0 = max(1.0, b0.p50_ns);
        let v_c = max(1.0, bc.p50_ns);
        let v_b1 = max(1.0, b1.p50_ns);
        if !gfork_opt::bcb_within_drift(v_b0, v_b1, max_drift) {
            drift_aborted = true;
            continue;
        }
        drift_aborted = false;
        let base_mid = 0.5 * (v_b0 + v_b1);
        let _ = gfork_opt::savi_update_pair(savi, v_c, base_mid);
        let pol_dec = gfork_pack::evaluate_branch_policy_bench(bc, 512);
        out_cand_ns = v_c;
        out_base_ns = base_mid;
        out_dsb_ok = pol_dec.dsb_safe;
        return true;
    }
    return false;
}

// `54A-UNCHOKE`: Decode `u:tile:lto:br` genome keys sampled from `QdArchive` (fail-closed on malformed keys).
pure fn parse_sched_key(skey: const u8[:]) -> TuneSchedule, bool {
    var out = TuneSchedule {};
    if skey.len < 7 || skey.len > 48 { return out, false; }
    var parts: i64[4] = [0; 4];
    var pi:    i64    = 0;
    var acc:   i64    = 0;
    var has_dig = false;
    for b in skey {
        if b == ':' {
            if !has_dig || pi >= 3 { return out, false; }
            parts[pi] = acc;
            pi += 1;
            acc = 0;
            has_dig = false;
            continue;
        }
        if b < '0' || b > '9' || acc > 1000000 { return out, false; }
        acc = acc * 10 + (b - '0');
        has_dig = true;
    }
    if pi != 3 || !has_dig { return out, false; }
    parts[3] = acc;
    let u = parts[0];
    let tb = parts[1];
    if (u != 1 && u != 2 && u != 4 && u != 8) || tb < 32 || tb > 65536 { return out, false; }
    if (parts[2] != 0 && parts[2] != 1) || (parts[3] != 0 && parts[3] != 1) { return out, false; }
    out.unroll = u;
    out.tile_bytes = tb;
    out.lto_thin = parts[2] == 1;
    out.branchless = parts[3] == 1;
    return out, true;
}

const DIAG_KIND_BLINDSPOT:   u8  = 1; // `HOT_PATH_PROOF_BLINDSPOT <sym>`
const DIAG_KIND_UNSLOP_DEEP: u8  = 2; // `U-Deep-Equiv` / `U-Deep-Witness`
const DIAG_KIND_MUTANT_SURV: u8  = 3; // `SURVIVED` / `mutant_survived`
const MAX_DIAG_TARGETS:      i64 = 64;

// Strict `ident(::ident)*` validator (reuses `gfork_evolve::synth_is_id_*`; rejects single/trailing `:` & paths).
pure fn diag_valid_sym(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 128 || !gfork_evolve::synth_is_id_start(s[0]) { return false; }
    var k: i64 = 1;
    while k < s.len {
        let b = s[k];
        if b == ':' {
            if k + 2 >= s.len || s[k + 1] != ':' || !gfork_evolve::synth_is_id_start(s[k + 2]) { return false; }
            k += 3;
            continue;
        }
        if !gfork_evolve::synth_is_id_cont(b) { return false; }
        k += 1;
    }
    return true;
}

// Extracts direct (depth==1) `"key" : "sym"` from JSON object `obj`, ignoring nested sub-objects
// (`edit_hint`, `findings`) and requiring exact closing `"` (no truncation bypass!).
pure fn diag_extract_json_str(obj: const u8[:], key: const u8[:]) -> const u8[:] {
    var pos:   i64 = 0;
    var depth: i64 = 0;
    let n = obj.len;
    while pos < n {
        let c = obj[pos];
        if c == '{' || c == '[' { depth += 1; pos += 1; continue; }
        if c == '}' || c == ']' { if depth > 0 { depth -= 1; } pos += 1; continue; }
        if c != '"' { pos += 1; continue; }
        let ks = pos + 1;
        var ke = ks;
        while ke < n && obj[ke] != '"' {
            if obj[ke] == '\\' && ke + 1 < n { ke += 2; continue; }
            ke += 1;
        }
        if ke >= n { return obj[0..0]; }
        if depth == 1 && obj[ks..ke] == key {
            var p = ke + 1;
            while p < n && (obj[p] == ' ' || obj[p] == '\t') { p += 1; }
            if p < n && obj[p] == ':' {
                p += 1;
                while p < n && (obj[p] == ' ' || obj[p] == '\t') { p += 1; }
                if p < n && obj[p] == '"' {
                    let vs = p + 1;
                    var ve = vs;
                    while ve < n && obj[ve] != '"' {
                        if obj[ve] == '\\' { return obj[0..0]; }
                        ve += 1;
                    }
                    if ve < n { return obj[vs..ve]; }
                }
            }
        }
        pos = ke + 1;
    }
    return obj[0..0];
}

// Extracts a plain-text whitespace/delimiter-terminated symbol after `prefix` (handles `" on "` in FRICTION logs,
// and rejects injected tokens like `foo;cmd` or `foo../bar` rather than truncating them!).
pure fn diag_extract_plain_sym(line: const u8[:], prefix: const u8[:]) -> const u8[:] {
    let idx = find_bytes(line, prefix);
    if idx < 0 { return line[0..0]; }
    var p = idx + prefix.len;
    while p < line.len && (line[p] == ' ' || line[p] == '\t') { p += 1; }
    var s = p;
    while p < line.len && line[p] != ' ' && line[p] != '\t' && line[p] != ',' && line[p] != ')' && line[p] != '"' {
        p += 1;
    }
    if line[s..p] == "on" && p < line.len && (line[p] == ' ' || line[p] == '\t') {
        while p < line.len && (line[p] == ' ' || line[p] == '\t') { p += 1; }
        s = p;
        while p < line.len && line[p] != ' ' && line[p] != '\t' && line[p] != ',' && line[p] != ')' && line[p] != '"' {
            p += 1;
        }
    }
    return line[s..p];
}

fn diag_push_target(sym: const u8[:], kind: u8, out_syms: csr::CsrBytes&, out_kinds: u8[>..]&) {
    if kind != 0 && csr::csr_len(out_syms) < MAX_DIAG_TARGETS &&
       diag_valid_sym(sym) && csr::csr_find(out_syms, sym) < 0 {
        let _ = csr::csr_push(out_syms, sym);
        out_kinds.push(kind);
    }
}

fn diag_scan_obj(obj: const u8[:], out_syms: csr::CsrBytes&, out_kinds: u8[>..]&) {
    if obj.len > 0 && obj[0] == '{' {
        let sum_v = diag_extract_json_str(obj, "summary");
        if find_bytes(sum_v, "HOT_PATH_PROOF_BLINDSPOT ") >= 0 {
            diag_push_target(diag_extract_plain_sym(sum_v, "HOT_PATH_PROOF_BLINDSPOT "), DIAG_KIND_BLINDSPOT, out_syms, out_kinds);
        }
        let rule_v = diag_extract_json_str(obj, "rule");
        let kind_v = diag_extract_json_str(obj, "kind");
        let stat_v = diag_extract_json_str(obj, "status");
        if rule_v == "U-Deep-Equiv" || rule_v == "U-Deep-Witness" ||
           kind_v == "U-Deep-Equiv" || kind_v == "U-Deep-Witness" {
            diag_push_target(diag_extract_json_str(obj, "fn"), DIAG_KIND_UNSLOP_DEEP, out_syms, out_kinds);
        }
        if stat_v == "SURVIVED" || stat_v == "mutant_survived" ||
           kind_v == "SURVIVED" || kind_v == "mutant_survived" {
            var sym = diag_extract_json_str(obj, "fn");
            if sym.len == 0 { sym = diag_extract_json_str(obj, "target"); }
            diag_push_target(sym, DIAG_KIND_MUTANT_SURV, out_syms, out_kinds);
        }
        return;
    }
    if find_bytes(obj, "HOT_PATH_PROOF_BLINDSPOT ") >= 0 {
        diag_push_target(diag_extract_plain_sym(obj, "HOT_PATH_PROOF_BLINDSPOT "), DIAG_KIND_BLINDSPOT, out_syms, out_kinds);
    }
    if find_bytes(obj, "U-Deep-Equiv") >= 0 || find_bytes(obj, "U-Deep-Witness") >= 0 {
        diag_push_target(diag_extract_plain_sym(obj, "fn="), DIAG_KIND_UNSLOP_DEEP, out_syms, out_kinds);
    }
    if find_bytes(obj, "SURVIVED") >= 0 || find_bytes(obj, "mutant_survived") >= 0 {
        diag_push_target(diag_extract_plain_sym(obj, "fn="), DIAG_KIND_MUTANT_SURV, out_syms, out_kinds);
    }
}

// Read-only diagnostic ingestion (`54A-UNCHOKE`, 0 `sdlc_verify.goose` edits): extracts deduplicated
// target symbols from `HOT_PATH_PROOF_BLINDSPOT`, single-line or multi-line `U-Deep-Equiv`/`U-Deep-Witness`
// JSON arrays (`src/unslop.h` incl. nested `"edit_hint":{...}`!), and `SURVIVED` mutant logs.
fn parse_diagnostic_targets(raw: const u8[:], out_syms: csr::CsrBytes&, out_kinds: u8[>..]&) -> i64 {
    csr::csr_clear(out_syms);
    out_kinds.clear();
    var pos: i64 = 0;
    let n = raw.len;
    while pos < n && csr::csr_len(out_syms) < MAX_DIAG_TARGETS {
        var eol = pos;
        while eol < n && raw[eol] != '\n' { eol += 1; }
        var lend = eol;
        if lend > pos && raw[lend - 1] == '\r' { lend -= 1; }
        let line = raw[pos..lend];
        pos = if eol < n { eol + 1 } else { n };
        if line.len == 0 { continue; }
        // Brace-stack scan handles nested objects (e.g. `"edit_hint":{...}` inside `"findings":[{...}]`)!
        if find_byte(line, '{') >= 0 {
            var starts: i64[16] = [0; 16];
            var sp:     i64     = 0;
            var k:      i64     = 0;
            var in_str = false;
            var scanned_any = false;
            while k < line.len {
                let c = line[k];
                if in_str {
                    if c == '\\' && k + 1 < line.len { k += 2; continue; }
                    if c == '"' { in_str = false; }
                    k += 1;
                    continue;
                }
                if c == '"' { in_str = true; k += 1; continue; }
                if c == '{' {
                    if sp < 16 { starts[sp] = k; }
                    sp += 1;
                } else if c == '}' && sp > 0 {
                    sp -= 1;
                    if sp < 16 {
                        diag_scan_obj(line[starts[sp]..k + 1], out_syms, out_kinds);
                        scanned_any = true;
                    }
                }
                k += 1;
            }
            if !scanned_any { diag_scan_obj(line, out_syms, out_kinds); }
        } else {
            diag_scan_obj(line, out_syms, out_kinds);
        }
    }
    return csr::csr_len(out_syms);
}

fn run_tune_self_test() -> bool {
    // 1. Core superopt primitives (`QdArchive`, `AnnealState`, NSGA-II/3D-HV, `RffSurrogate`, Helion, TabuSet multiset, B-C-B)
    if !gfork_opt::superopt_self_test() { return false; }
    // 2. Ratchet & AntiGolf TCB (6 planted faults)
    if !gfork_evolve::ratchet_self_test() { return false; }
    // 3. Visual-VOPR oracle (5 planted visual mutants)
    if !gfork_opt::visual_vopr_self_test() { return false; }
    // 4. F-1 Helion analytical L1D/YMM pruner must reject unaligned / spilling / oversized tiles
    if gfork_opt::helion_prune_tile_ok(17, 2, 32, 2, 16, 32768) { return false; }
    if gfork_opt::helion_prune_tile_ok(32768, 2, 32, 2, 16, 32768) { return false; }
    if gfork_opt::helion_prune_tile_ok(256, 8, 32, 2, 16, 32768) { return false; }
    if !gfork_opt::helion_prune_tile_ok(256, 4, 32, 2, 16, 32768) { return false; }
    // 5. F-1 11-lang alpha-invariant novelty check & Go/JS/CS/CSS outliner
    var va: f32[256] = [0.0; 256];
    var vb: f32[256] = [0.0; 256];
    code_features::encode_code_vec("function f(a){return a+1;}", code_features::LANG_JS, va);
    code_features::encode_code_vec("function g(b){return b+1;}", code_features::LANG_JS, vb);
    if code_features::cosine_sim256(va, vb) < 0.99 { return false; }
    if code_features::detect_lang_from_ext("x.cs") != code_features::LANG_CS ||
       code_features::detect_lang_from_ext("x.go") != code_features::LANG_GO ||
       code_features::detect_lang_from_ext("x.java") != code_features::LANG_JAVA ||
       code_features::detect_lang_from_ext("x.css") != code_features::LANG_CSS { return false; }
    // 6. F0 `opt_eval1` CAS roundtrip & key isolation inside isolated temp dir
    var td: u8[>..] = [];
    if !temp_dir(td) { return false; }
    var cas_dir: u8[>..] = [];
    format(cas_dir, td[..], "/gfork_tune_st_", pid());
    let _ = fs::make_dirs(cas_dir[..]);
    let ok_put = gfork_opt::opt_eval_cas_put("tune_st", "v1", "k_a", true, "{\"ns\":100}", cas_dir[..]);
    var rec: u8[>..] = [];
    let ok_hit = gfork_opt::opt_eval_cas_get("tune_st", "v1", "k_a", rec, cas_dir[..]);
    let bad_hit = gfork_opt::opt_eval_cas_get("tune_st", "v1", "k_b", rec, cas_dir[..]);
    let _ = fs::remove_tree(cas_dir[..]);
    if !ok_put || (!cas::is_cold_judge() && !ok_hit) || bad_hit { return false; }
    // 7. Worktree-CAS `.git` pointer (`gitdir:` + `commondir`) resolution & cold-judge env formatting
    var wt_root: u8[>..] = [];
    format(wt_root, td[..], "/gfork_wt_st_", pid());
    let main_repo = str(wt_root[..], "/main_repo");
    let wt_dir = str(wt_root[..], "/wt_child");
    let git_wt = str(main_repo[..], "/.git/worktrees/wt_child");
    let _ = fs::make_dirs(str(main_repo[..], "/.gfork/cas")[..]);
    let _ = fs::make_dirs(git_wt[..]);
    let _ = fs::make_dirs(wt_dir[..]);
    let _ = write_file(str(main_repo[..], "/.gfork/store.v1")[..], "store_id=st\n");
    let _ = write_file(str(git_wt[..], "/commondir")[..], "../..\n");
    let _ = write_file(str(wt_dir[..], "/.git")[..], str("gitdir: ", git_wt[..], "\n")[..]);
    var resolved_cas: u8[>..] = [];
    let ok_wt = cas::walk_up_gfork_store(wt_dir[..], resolved_cas) &&
                find_bytes(resolved_cas[..], "main_repo/.gfork/cas") >= 0;
    var cenv: u8[>..] = [];
    cas::format_cold_judge_env("/tmp/empty_cas", cenv);
    let ok_cenv = find_bytes(cenv[..], "GFORK_FINAL_COLD=1") >= 0 &&
                  find_bytes(cenv[..], "GOOSE_NO_Z3_CACHE=1") >= 0 &&
                  find_bytes(cenv[..], "GFORK_STORE=") >= 0;
    // 8. Stage-A `gpu_vopr::preflight_cfg` & prime-stride `104729` audit determinism
    var gerr: u8[>..] = [];
    let ok_g1 = gpu_vopr::preflight_cfg(gpu_vopr::GpuVoprCfg { num_seeds: 4096, block_x: 256, .. }, 1024, gerr);
    let bad_g2 = gpu_vopr::preflight_cfg(gpu_vopr::GpuVoprCfg { num_seeds: 4096, block_x: 33, .. }, 1024, gerr);
    let s_w1 = gpu_vopr::audit_seed_index(7, 1, 4096);
    let s_w2 = gpu_vopr::audit_seed_index(7, 2, 4096);
    // 9. Frozen `judge_manifest_blake3` tamper detection
    let fix_p = str(wt_root[..], "/fix.txt");
    let _ = write_file(fix_p[..], "v1");
    var m1: u8[>..] = []; var m2: u8[>..] = [];
    let ok_m1 = compute_judge_manifest_blake3("echo ok", "", fix_p[..], m1);
    let _ = write_file(fix_p[..], "v2_tampered");
    let ok_m2 = compute_judge_manifest_blake3("echo ok", "", fix_p[..], m2);
    let _ = fs::remove_tree(wt_root[..]);
    // 10. Stage-A Inverted-Oracle / Pessimized Canary must reject always-pass cheat oracles (incl. omitted `exact`) & accept rejecting oracles!
    let canary_cheat = oracle_canary_response_rejected("{\"ok\":true,\"exact\":true,\"cost\":1.0}");
    let canary_cheat2 = oracle_canary_response_rejected("{\"ok\":true,\"cost\":1.0}");
    let canary_good1 = oracle_canary_response_rejected("{\"ok\":true,\"exact\":false,\"cost\":1e12}");
    let canary_good2 = oracle_canary_response_rejected("{\"ok\":false,\"exact\":false,\"cost\":1e12}");
    let canary_bad_j = oracle_canary_response_rejected("not-json");
    if !ok_wt || !ok_cenv || !ok_g1 || bad_g2 || s_w1 == s_w2 || !ok_m1 || !ok_m2 || m1[..] == m2[..] ||
       canary_cheat || canary_cheat2 || !canary_good1 || !canary_good2 || canary_bad_j {
        return false;
    }
    // 10. `54A-UNCHOKE`: `parse_sched_key`, `propose_sched_with_qd` tabu/sync, & diagnostic ingestion (incl. nested depth==1 guard)
    let psc, pok = parse_sched_key("4:256:1:1");
    if !pok || psc.unroll != 4 || psc.tile_bytes != 256 || !psc.lto_thin || !psc.branchless { return false; }
    let _, bad1 = parse_sched_key("3:256:0:0");
    let _, bad2 = parse_sched_key("4:16:0:0");
    let _, bad3 = parse_sched_key("4:256:2:0");
    if bad1 || bad2 || bad3 { return false; }
    var dsyms = csr::CsrBytes {}; var dkinds: u8[>..] = [];
    let dlog = "HOT_PATH_PROOF_BLINDSPOT on hot_kernel kept_checks=2\r\n{\"schema\":\"gfork.unslop.v1\",\"findings\":[{\"rule\":\"U1\",\"fn\":\"wrong_fn\",\"edit_hint\":{\"kind\":\"U-Deep-Equiv\",\"line\":1}},{\"rule\":\"U-Deep-Equiv\",\"fn\": \"fold_u64\",\"edit_hint\":{\"kind\":\"simplify_dead_op\",\"line\":10,\"end_line\":10}}]}\n{\"status\":\"SURVIVED\",\"target\":\"mix_hash\"}\nHOT_PATH_PROOF_BLINDSPOT foo;rm -rf /\n{\"kind\":\"U-Deep-Witness\",\"fn\":\"bad/sym\"}\n";
    let dcnt = parse_diagnostic_targets(dlog, dsyms, dkinds);
    if dcnt != 3 || csr::csr_get(dsyms, 0) != "hot_kernel" || dkinds[0] != DIAG_KIND_BLINDSPOT ||
       csr::csr_get(dsyms, 1) != "fold_u64" || dkinds[1] != DIAG_KIND_UNSLOP_DEEP ||
       csr::csr_get(dsyms, 2) != "mix_hash" || dkinds[2] != DIAG_KIND_MUTANT_SURV { return false; }
    // Verify `propose_sched_with_qd` mutates off tabu crossover & refuses to commit when all 4 neighbors are tabu!
    var st_qd = gfork_opt::QdArchive {};
    var st_qdg = csr::CsrBytes {};
    gfork_opt::qd_init(st_qd, st_qdg, 1, 2, 2, 0.0, 100.0, 0.0, 100.0, 7);
    let _ = gfork_opt::qd_insert(st_qd, st_qdg, 0, 10.0, 10.0, 10.0, "2:256:0:0");
    let _ = gfork_opt::qd_insert(st_qd, st_qdg, 0, 90.0, 90.0, 10.0, "2:256:0:0");
    let st_f1: TuneSchedule[1] = [TuneSchedule { unroll: 2, tile_bytes: 256, lto_thin: false, branchless: false }];
    var st_tabu = gfork_opt::TabuSet {};
    gfork_opt::tabu_put(st_tabu, "2:256:0:0");
    var st_x:  f64[4] = [0.1, 0.1, 0.1, 0.1];
    var st_qs: i64    = 0;
    let q_mut = propose_sched_with_qd(st_qd, st_qdg, st_f1[..], st_tabu, 0, 3, st_x[..], st_qs);
    var q_mk: u8[>..] = [];
    format_sched_key(q_mut, q_mk);
    if st_qs != 1 || gfork_opt::tabu_has(st_tabu, q_mk[..]) || !sched_eq(decode_schedule(st_x[..]), q_mut) { return false; }
    // Blacklist all 4 single-knob neighbors of `2:256:0:0` -> must NOT increment `qd_sampled`!
    gfork_opt::tabu_put(st_tabu, "2:256:0:1");
    gfork_opt::tabu_put(st_tabu, "4:256:0:0");
    gfork_opt::tabu_put(st_tabu, "2:512:0:0");
    gfork_opt::tabu_put(st_tabu, "2:256:1:0");
    var st_qs2: i64 = 0;
    let _ = propose_sched_with_qd(st_qd, st_qdg, st_f1[..], st_tabu, 0, 3, st_x[..], st_qs2);
    if st_qs2 != 0 { return false; }
    // 11. `55A-ORACLE-V2-GENERIC-CAND`: `cand_ref` + `refuted` + `blame_mask` parsing & canary `refuted:true` check!
    var ov2 = OracleEvalRes {};
    var jr_ref = json::reader("{\"ok\":true,\"refuted\":true,\"cand_ref\":\"patch_42\",\"witness\":\"x=-1\",\"blame_mask\":4}");
    if !parse_oracle_eval_object(jr_ref, ov2) || !json::finish(jr_ref) || !ov2.refuted || ov2.exact ||
       ov2.cand_ref[..] != "patch_42" || ov2.witness[..] != "x=-1" ||
       (ov2.blame_mask & gfork_evolve::GEPA_BLAME_REFUTE) == 0 ||
       (ov2.blame_mask & gfork_evolve::GEPA_BLAME_JCC) == 0 {
        return false;
    }
    if !oracle_canary_response_rejected("{\"ok\":true,\"refuted\":true,\"witness\":\"bad\"}") { return false; }
    return true;
}

// `53A-FUTHARK-TUNE`: Dynamic Law-4 `perf_lesson1:-:` tombstone loader from `.gfork/sdlc.jsonl` into `TabuSet`.
fn load_live_law4_tombstones(tabu: gfork_opt::TabuSet&, path: const u8[:] = ".gfork/sdlc.jsonl") -> i64 {
    var raw: u8[>..] = [];
    if !read_file(path, raw) || raw.len == 0 { return 0; }
    var added: i64 = 0;
    each_split(raw[..], '\n') { ln =>
        let p = find_bytes(ln, "\"id\":\"perf_lesson1:-:");
        if p >= 0 {
            let s0 = p + 6;
            let q1 = find_byte(ln[s0..], '"');
            if q1 > 15 {
                let id = ln[s0..s0 + q1];
                if !gfork_opt::tabu_has(tabu, id) {
                    gfork_opt::tabu_put(tabu, id);
                    added += 1;
                }
            }
        }
    };
    return added;
}

// `53A-FUTHARK-TUNE`: Built-in monotonic threshold kernels for `--mode=thresholds` paired CRN bisection
// and `@equivalent [T/2, 2T]` straddling parity check (`demo_thresh_base` scalar vs `demo_thresh_cand` unrolled).
var g_th_buf:  u32[4096] = [0; 4096];
var g_th_sink: u64       = 0;

fn th_kernel_scalar(n: i64) -> u64 {
    let lim = clamp(n, 0, 4096);
    var acc: u64 = 0;
    for i in 0..lim {
        let v = g_th_buf[i];
        if v > 32768 { acc += v; }
    }
    return acc;
}

fn th_kernel_unroll4(n: i64) -> u64 {
    let lim = clamp(n, 0, 4096);
    var s0: u64 = 0; var s1: u64 = 0; var s2: u64 = 0; var s3: u64 = 0;
    var i:  i64 = 0;
    while i + 4 <= lim {
        let v0 = g_th_buf[i];     let v1 = g_th_buf[i + 1];
        let v2 = g_th_buf[i + 2]; let v3 = g_th_buf[i + 3];
        s0 += select(v0 > 32768, v0 as u64, 0 as u64);
        s1 += select(v1 > 32768, v1 as u64, 0 as u64);
        s2 += select(v2 > 32768, v2 as u64, 0 as u64);
        s3 += select(v3 > 32768, v3 as u64, 0 as u64);
        i += 4;
    }
    var acc = (s0 + s1) + (s2 + s3);
    while i < lim {
        let v = g_th_buf[i];
        if v > 32768 { acc += v; }
        i += 1;
    }
    return acc;
}

fn th_eval_base_ns(n: i64) -> f64 {
    let t0 = clock_ns();
    var acc: u64 = 0;
    for _ in 0..8 { acc ^= th_kernel_scalar(n); }
    let dt = clock_ns() - t0;
    g_th_sink ^= acc;
    return max(1.0, (dt as f64) / 8.0);
}

fn th_eval_cand_ns(n: i64) -> f64 {
    let t0 = clock_ns();
    var acc: u64 = 0;
    for _ in 0..8 { acc ^= th_kernel_unroll4(n); }
    let dt = clock_ns() - t0;
    g_th_sink ^= acc;
    return max(1.0, (dt as f64) / 8.0);
}

fn main() {
    let av = args();
    var target:          u8[>..] = [];
    var fn_sym:          u8[>..] = [];
    var out_path:        u8[>..] = [];
    var oracle_cmd:      u8[>..] = [];
    var pgo_use_path:    u8[>..] = [];
    var fixtures_csv:    u8[>..] = [];
    var blindspots_path: u8[>..] = [];
    var cand_refs_csv:   u8[>..] = [];
    var base_ref:        u8[>..] = []; base_ref.append("base");
    var mode_rewrite = false;
    var mode_build = false;
    var mode_thresholds = false;
    var replay_only = false;
    var obl_hash: u8[>..] = [];
    var sig_hash: u8[>..] = [];
    var self_test = false;
    var batch_mode = false;
    var budget:            i64 = 8;
    var batch_k:           i64 = 1;
    var oracle_timeout_ms: i64 = 15000;
    var max_drift:         f64 = 0.25;
    var th_lo:             i64 = 16;
    var th_hi:             i64 = 4096;
    var gpu_seeds:         u32 = 4096;
    var gpu_block:         u32 = 256;
    var demo = false;
    var as_json = false;
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        let cf = cli::parse_common_flag(a);
        if cf == cli::CommonFlag.Help {
            print("usage: goose run tools/tune.goose -- (--self-test | --batch | --demo | --mode=thresholds | --from-blindspots=<log> | --target=<file.goose> --fn=<sym> | --oracle-cmd=<cmd>) [--mode=knobs|rewrite|build|thresholds] [--pgo-use=<prof>] [--fixtures=f1,f2] [--batch-k=1..16] [--max-drift=0.25] [--oracle-timeout-ms=15000] [--lo=16] [--hi=4096] [--out=<profile.goose|.json>] [--budget=8] [--format=text|json|agent|--json]");
            return;
        }
        if cf == cli::CommonFlag.SelfTest { self_test = true; i += 1; continue; }
        if cf == cli::CommonFlag.FormatJson || cf == cli::CommonFlag.FormatAgent { as_json = true; i += 1; continue; }
        if cf == cli::CommonFlag.FormatText { as_json = false; i += 1; continue; }
        if a == "--replay-only" { replay_only = true; i += 1; continue; }
        if starts_with(a, "--obl-hash=") { obl_hash.clear(); obl_hash.append(a[11..]); i += 1; continue; }
        if starts_with(a, "--sig-hash=") { sig_hash.clear(); sig_hash.append(a[11..]); i += 1; continue; }
        if a == "--batch" { batch_mode = true; i += 1; continue; }
        if a == "--demo" { demo = true; i += 1; continue; }
        if a == "--mode=rewrite" { mode_rewrite = true; mode_build = false; mode_thresholds = false; i += 1; continue; }
        if a == "--mode=build" { mode_build = true; mode_rewrite = false; mode_thresholds = false; i += 1; continue; }
        if a == "--mode=thresholds" { mode_thresholds = true; mode_build = false; mode_rewrite = false; i += 1; continue; }
        if a == "--mode=knobs" { mode_rewrite = false; mode_build = false; mode_thresholds = false; i += 1; continue; }
        if starts_with(a, "--pgo-use=") { pgo_use_path.clear(); pgo_use_path.append(a[10..]); i += 1; continue; }
        if starts_with(a, "--target=") { target.clear(); target.append(a[9..]); i += 1; continue; }
        if starts_with(a, "--fn=") { fn_sym.clear(); fn_sym.append(a[5..]); i += 1; continue; }
        if starts_with(a, "--out=") { out_path.clear(); out_path.append(a[6..]); i += 1; continue; }
        if starts_with(a, "--oracle-cmd=") { oracle_cmd.clear(); oracle_cmd.append(a[13..]); i += 1; continue; }
        if starts_with(a, "--fixtures=") { fixtures_csv.clear(); fixtures_csv.append(a[11..]); i += 1; continue; }
        if starts_with(a, "--cand-refs=") { cand_refs_csv.clear(); cand_refs_csv.append(a[12..]); i += 1; continue; }
        if starts_with(a, "--base-ref=") { base_ref.clear(); base_ref.append(a[11..]); i += 1; continue; }
        if starts_with(a, "--from-blindspots=") { blindspots_path.clear(); blindspots_path.append(a[18..]); i += 1; continue; }
        if starts_with(a, "--budget=") {
            let v, ok = parse_int(a[9..]);
            if !ok || v < 2 || v > 64 {
                eprint("goose tune: --budget must be an integer in 2..64");
                exit(2);
            }
            budget = v;
            i += 1; continue;
        }
        if starts_with(a, "--batch-k=") {
            let v, ok = parse_int(a[10..]);
            if !ok || v < 1 || v > 16 {
                eprint("goose tune: --batch-k must be an integer in 1..16");
                exit(2);
            }
            batch_k = v;
            i += 1; continue;
        }
        if starts_with(a, "--oracle-timeout-ms=") {
            let v, ok = parse_int(a[20..]);
            if !ok || v < 500 || v > 300000 {
                eprint("goose tune: --oracle-timeout-ms must be in 500..300000");
                exit(2);
            }
            oracle_timeout_ms = v;
            i += 1; continue;
        }
        if starts_with(a, "--max-drift=") {
            let v, ok = parse_flt(a[12..]);
            if !ok || !is_finite(v) || v <= 0.0 || v > 2.0 {
                eprint("goose tune: --max-drift must be finite in (0, 2]");
                exit(2);
            }
            max_drift = v;
            i += 1; continue;
        }
        if starts_with(a, "--lo=") {
            let v, ok = parse_int(a[5..]);
            if !ok || v < 1 { eprint("goose tune: --lo must be >= 1"); exit(2); }
            th_lo = v; i += 1; continue;
        }
        if starts_with(a, "--hi=") {
            let v, ok = parse_int(a[5..]);
            if !ok || v < 1 { eprint("goose tune: --hi must be >= 1"); exit(2); }
            th_hi = v; i += 1; continue;
        }
        if starts_with(a, "--gpu-seeds=") {
            let v, ok = parse_int(a[12..]);
            if !ok || v < 0 || v > 0xFFFFFFFF { eprint("goose tune: --gpu-seeds invalid"); exit(2); }
            gpu_seeds = v as! u32; i += 1; continue;
        }
        if starts_with(a, "--gpu-block=") {
            let v, ok = parse_int(a[12..]);
            if !ok || v < 0 || v > 4096 { eprint("goose tune: --gpu-block invalid"); exit(2); }
            gpu_block = v as! u32; i += 1; continue;
        }
        eprint(str("goose tune: unknown flag: ", a));
        exit(2);
    }
    if self_test {
        let ok = run_tune_self_test();
        if as_json {
            write_stdout(if ok { "{\"schema\":\"gfork.tune.self_test.v1\",\"pass\":true,\"checks\":11}\n" }
                         else { "{\"schema\":\"gfork.tune.self_test.v1\",\"pass\":false,\"checks\":11}\n" });
        } else {
            write_stdout(if ok { "goose tune --self-test: PASS (11/11)\n" } else { "goose tune --self-test: FAIL\n" });
        }
        if !ok { exit(1); }
        return;
    }
    if replay_only {
        if obl_hash.len == 0 || sig_hash.len == 0 {
            eprint("goose tune --replay-only: requires --obl-hash=<hex> and --sig-hash=<hex>");
            exit(2);
        }
        var rkey: u8[>..] = [];
        compute_replay_proof_key(obl_hash[..], sig_hash[..], rkey);
        var cas_dir: u8[>..] = [];
        cas::discover_base_dir(if target.len > 0 { target[..] } else { "." }, cas_dir);
        var rbuf: u8[>..] = [];
        let ok_rep = cas::get_receipt(rkey[..], rbuf, cas_dir[..]) && cas::verify_receipt(rbuf[..], true);
        if as_json {
            var js: u8[>..] = [];
            format(js, "{\"schema\":\"gfork.tune.replay.v1\",\"ok\":", if ok_rep { "true" } else { "false" },
                   ",\"replay_key\":\"", rkey[..], "\"}\n");
            write_stdout(js[..]);
        } else {
            print("goose tune --replay-only: ", if ok_rep { "HIT (VERIFIED)" } else { "MISS/INVALID" }, " key=", rkey[..]);
        }
        if !ok_rep { exit(1); }
        return;
    }
    var diag_syms = csr::CsrBytes {};
    var diag_kinds: u8[>..] = [];
    if blindspots_path.len > 0 {
        var diag_raw: u8[>..] = [];
        if !read_file(blindspots_path[..], diag_raw) || diag_raw.len == 0 {
            eprint("goose tune: failed to read non-empty --from-blindspots file");
            exit(2);
        }
        let dcnt = parse_diagnostic_targets(diag_raw[..], diag_syms, diag_kinds);
        if !batch_mode && target.len == 0 && oracle_cmd.len == 0 && !demo && !mode_thresholds {
            if as_json {
                var dj: u8[>..] = [];
                format(dj, "{\"schema\":\"gfork.tune.blindspots.v1\",\"count\":", dcnt, ",\"targets\":[");
                for di in 0..dcnt {
                    if di > 0 { dj.push(','); }
                    format(dj, "{\"fn\":");
                    json::format_string(dj, csr::csr_get(diag_syms, di));
                    format(dj, ",\"kind\":", diag_kinds[di] as i64, "}");
                }
                dj.append("]}\n");
                write_stdout(dj[..]);
            } else {
                print("goose tune --from-blindspots: ", dcnt, " target(s)");
                for di in 0..dcnt { print("  [", diag_kinds[di] as i64, "] ", csr::csr_get(diag_syms, di)); }
            }
            if dcnt == 0 { exit(1); }
            return;
        }
        if dcnt == 0 {
            eprint("goose tune: --from-blindspots found 0 valid diagnostic targets (fail-closed)");
            exit(1);
        }
        if fn_sym.len == 0 {
            fn_sym.append(csr::csr_get(diag_syms, 0));
        }
    }
    if !batch_mode && !demo && !mode_thresholds && target.len == 0 && oracle_cmd.len == 0 {
        eprint("usage: goose run tools/tune.goose -- (--self-test | --batch | --demo | --mode=thresholds | --from-blindspots=<log> | --target=<file.goose> --fn=<sym>) [--mode=knobs|rewrite|build|thresholds] [--oracle-cmd=<cmd>] [--out=<profile.goose>] [--budget=8] [--format=text|json]");
        exit(2);
    }
    if batch_mode {
        var bdata: u32[>..] = [];
        bdata.resize(16384, 0);
        var bst: u64 = 0x9E3779B97F4A7C15;
        for k in 0..16384 {
            bst ^= bst << 13; bst ^= bst >> 7; bst ^= bst << 17;
            bdata[k] = (bst & 0xFFFF) as! u32;
        }
        let bref = demo_ref_kernel(bdata[..], 32768);
        run_tune_batch_worker(bdata[..], 32768, bref);
        return;
    }

    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);

    // Stage-A 0-GPU/0-Lease Preflight (`53C-EXTERNAL-TUNE` rba #2c/#2d):
    // 1. Validate GPU VOPR config before any lease/search.
    var gpu_pre_err: u8[>..] = [];
    let gpu_cfg = gpu_vopr::GpuVoprCfg { num_seeds: gpu_seeds, block_x: gpu_block, .. };
    if !gpu_vopr::preflight_cfg(gpu_cfg, 1024, gpu_pre_err) {
        eprint(str("goose tune Stage-A preflight failed (gpu_vopr): ", gpu_pre_err[..]));
        exit(1);
    }
    // 2. Pre-search frozen `judge_manifest_blake3` over `--oracle-cmd` + `--target` + `--fixtures`.
    var judge_manifest_hex: u8[>..] = [];
    if !compute_judge_manifest_blake3(oracle_cmd[..], target[..], fixtures_csv[..], judge_manifest_hex) {
        eprint("goose tune Stage-A preflight failed: missing or unreadable --target / --fixtures / --oracle-cmd file");
        exit(1);
    }
    // 3. Upfront Stage-A proof gates for `--target` (before spending timing/search compute!).
    var stage_a_ev = TuneEvalResult {};
    var stage_a_gates_ran = false;
    if target.len > 0 && oracle_cmd.len == 0 && !mode_build {
        let sym_a: const u8[:] = if fn_sym.len > 0 { fn_sym[..] } else { "main" };
        check_target_gates(gbin[..], target[..], sym_a, false, stage_a_ev);
        stage_a_gates_ran = true;
        if !stage_a_ev.verdict_pass || !stage_a_ev.gates_pass {
            eprint("goose tune Stage-A preflight failed: baseline --target failed --verdict=full or --verify-gates");
            exit(1);
        }
    }

    // Fidelity 0: EggMind ML schedule prediction on a representative algebraic e-graph!
    var eg = egraph::EGraph {};
    let id_x = egraph::add_var(eg, 1);
    let id_y = egraph::add_var(eg, 2);
    let _ = egraph::add_bin(eg, egraph::OP_ADD, id_x, id_y);
    let egg_sched = gfork_evolve::eggmind_predict_schedule(eg);

    // 4-Tier Funnel state: OptHandle + RffSurrogate (F0) + TabuSet (F-1) + SAVI (F2) + QdArchive
    var opt_h = gfork_opt::OptHandle {};
    let lo: f64[4] = [0.0, 0.0, 0.0, 0.0];
    let hi: f64[4] = [1.0, 1.0, 1.0, 1.0];
    gfork_opt::opt_init_cfg(opt_h, 4, gfork_opt::OptConfig { seed: 4401, .. }, lo[..], hi[..]);
    var rff = gfork_opt::RffSurrogate {};
    gfork_opt::rff_init(rff, 4, 32, 0.75, 0.05, 4801);
    var tabu = gfork_opt::TabuSet {};
    // CP-202 Law 4: Pre-seed `TabuSet` with silicon-falsified `perf_lesson1:-:` tombstones + live `.gfork/sdlc.jsonl` lessons!
    gfork_opt::tabu_put(tabu, "perf_lesson1:-:zen2:pext");
    gfork_opt::tabu_put(tabu, "perf_lesson1:-:amd:jcc_align");
    gfork_opt::tabu_put(tabu, "perf_lesson1:-:any:swar_format");
    gfork_opt::tabu_put(tabu, "perf_lesson1:-:any:dram_materialized_fastlanes");
    gfork_opt::tabu_put(tabu, "perf_lesson1:-:any:lockstep_branchy_amac");
    gfork_opt::tabu_put(tabu, "perf_lesson1:-:any:block_savi_ar1");
    let live_tombstones = load_live_law4_tombstones(tabu);
    var qd = gfork_opt::QdArchive {};
    var qd_g = csr::CsrBytes {};
    gfork_opt::qd_init(qd, qd_g, 4, 4, 2, 0.0, 1.0e6, 0.0, 1.0e6, 1);

    // Optional F-1 rewrite-mode structural feature vector from `--target` source (11-language alpha-invariant)!
    var base_code_vec:   f32[256] = [0.0; 256];
    var base_target_src: u8[>..]  = [];
    var target_self_sim: f64      = 0.0;
    if target.len > 0 && read_file(target[..], base_target_src) && base_target_src.len > 0 {
        if mode_rewrite {
            let tlang = code_features::detect_lang_from_ext(target[..]);
            code_features::encode_code_vec(base_target_src[..], tlang, base_code_vec);
            target_self_sim = code_features::cosine_sim256(base_code_vec, base_code_vec);
        }
    }

    // Build deterministic 16K-element dataset for differential proof + symmetric B-C-B CRN timing (when no `--oracle-cmd`).
    var data:    u32[>..] = [];
    var ref_ans: u64      = 0;
    let thresh: u32 = 32768;
    if oracle_cmd.len == 0 && !mode_build && !mode_thresholds {
        data.resize(16384, 0);
        var st: u64 = 0x9E3779B97F4A7C15;
        for k in 0..16384 {
            st ^= st << 13; st ^= st >> 7; st ^= st << 17;
            data[k] = (st & 0xFFFF) as! u32;
        }
        ref_ans = demo_ref_kernel(data[..], thresh);
    }
    var base_ns: f64 = 1.0;

    let host_pol = load_host_metal_policy();

    // `53A-FUTHARK-TUNE` + `53C-EXTERNAL-TUNE`: `--mode=thresholds` paired CRN `SaviTest` monotonic threshold
    // bisection (supporting BOTH built-in kernels AND external `--oracle-cmd` via persistent NDJSON `pair` verb)
    // + `[T/2, 2T]` straddling parity + B-C-B drift bracket + mandatory fresh-process `GFORK_FINAL_COLD=1` confirmation!
    if mode_thresholds {
        var th_res_t:  i64 = th_hi;
        var th_res_lo: i64 = th_lo;
        var th_res_hi: i64 = th_hi;
        var th_evals:  i64 = 0;
        var th_cand_wins = false;
        var th_ok = false;
        var eq_ok = true;
        var drift_ratio: f64 = 1.0;
        var cold_ok = true;
        var drift_aborted = false;

        if oracle_cmd.len > 0 {
            var esink: u8[>..] = [];
            var c_fail = false;
            let ch, ok_sp = oracle_spawn_checked(oracle_cmd[..], "", oracle_timeout_ms, esink, c_fail);
            if !ok_sp {
                if c_fail {
                    oracle_close(ch, oracle_timeout_ms);
                    eprint("goose tune --mode=thresholds: INVERTED_ORACLE_CANARY_FAILED (always-pass oracle rejected)");
                } else {
                    let _ = proc::kill_tree(ch);
                    eprint("goose tune --mode=thresholds: failed to spawn --oracle-cmd");
                }
                exit(1);
            }
            var pa: f64[>..] = []; var pb: f64[>..] = [];
            let sc_base = TuneSchedule { unroll: 1, tile_bytes: 128, lto_thin: false, branchless: false };
            let sc_cand = TuneSchedule { unroll: 4, tile_bytes: 256, lto_thin: false, branchless: true };
            var cur_lo = th_lo;
            var cur_hi = th_hi;
            th_ok = cur_lo >= 1 && cur_hi >= cur_lo;
            var step_i: i64 = 0;
            while th_ok && step_i < 12 && (cur_hi - cur_lo > 1 || th_evals == 0) {
                let mid = if cur_hi - cur_lo > 1 { cur_lo + (cur_hi - cur_lo) / 2 } else { cur_hi };
                if !oracle_pair_eval(ch, sc_base, sc_cand, 12, mid, oracle_timeout_ms, pa, pb, esink) {
                    th_ok = false; break;
                }
                var sv = gfork_opt::savi_init(0.05);
                var sa: f64 = 0.0; var sb: f64 = 0.0;
                for p in 0..pa.len {
                    sa += pa[p]; sb += pb[p];
                    let _ = gfork_opt::savi_update_pair(sv, pb[p], pa[p]);
                }
                th_evals += 1;
                if sv.rejected || sb * 1.03 < sa {
                    th_cand_wins = true;
                    cur_hi = mid;
                } else {
                    cur_lo = mid;
                }
                if cur_hi - cur_lo <= 1 { break; }
                step_i += 1;
            }
            th_res_t = cur_hi; th_res_lo = cur_lo; th_res_hi = cur_hi;
            oracle_close(ch, oracle_timeout_ms);
            if th_ok {
                let t_hi_pt = min(th_hi, max(th_lo, th_res_t * 2));
                var csavi = gfork_opt::savi_init(0.05);
                var cm: f64 = 0.0; var bm: f64 = 0.0; var ccf = false;
                cold_ok = oracle_cold_final_confirm(oracle_cmd[..], sc_base, sc_cand, 8, t_hi_pt,
                                                    max_drift, oracle_timeout_ms, csavi, cm, bm, drift_aborted, ccf);
                if ccf {
                    eprint("goose tune --mode=thresholds: INVERTED_ORACLE_CANARY_FAILED (cold judge accepted known-bad canary)");
                }
                if bm > 0.0 && cm > 0.0 { drift_ratio = bm / cm; }
            }
        } else {
            var ts: u64 = 0xD1B54A32D192ED03;
            for k in 0..4096 {
                ts ^= ts << 13; ts ^= ts >> 7; ts ^= ts << 17;
                g_th_buf[k] = (ts & 0xFFFF) as! u32;
            }
            let mr = gfork_opt::monotonic_threshold_search(th_lo, min(4096, th_hi), 12, 10, 0.05, th_eval_base_ns, th_eval_cand_ns);
            th_res_t = mr.threshold; th_res_lo = mr.lo_bound; th_res_hi = mr.hi_bound;
            th_evals = mr.eval_points; th_cand_wins = mr.cand_wins_hi; th_ok = mr.ok;
            let t_lo = max(1, th_res_t / 2);
            let t_hi = min(4096, th_res_t * 2);
            let pts: i64[5] = [t_lo, max(1, th_res_t - 1), th_res_t, min(4096, th_res_t + 1), t_hi];
            for pt in pts {
                if th_kernel_scalar(pt) != th_kernel_unroll4(pt) { eq_ok = false; break; }
            }
            // Symmetric B0 -> C -> B1 drift bracket at `2T`!
            var bcb_ok = false;
            for _ in 0..3 {
                let b0 = th_eval_base_ns(t_hi);
                let c0 = th_eval_cand_ns(t_hi);
                let b1 = th_eval_base_ns(t_hi);
                if gfork_opt::bcb_within_drift(b0, b1, max_drift) {
                    drift_ratio = (0.5 * (b0 + b1)) / max(1.0, c0);
                    bcb_ok = true;
                    drift_aborted = false;
                    break;
                }
                drift_aborted = true;
            }
            if !bcb_ok { th_ok = false; }
            // Mandatory fresh-process `GFORK_FINAL_COLD=1` confirmation (guarded against recursion)!
            if th_ok && eq_ok && !cas::is_final_cold_env() {
                var td: u8[>..] = [];
                if temp_dir(td) {
                    var cdir: u8[>..] = [];
                    format(cdir, td[..], "/gfork_th_cold_", pid(), "_", clock_ns());
                    let _ = fs::make_dirs(cdir[..]);
                    var cenv: u8[>..] = [];
                    cas::format_cold_judge_env(cdir[..], cenv);
                    var co:   u8[>..] = []; var ce: u8[>..] = [];
                    var lo_s: u8[>..] = []; format(lo_s, "--lo=", t_lo);
                    var hi_s: u8[>..] = []; format(hi_s, "--hi=", t_hi);
                    var dr_s: u8[>..] = []; format(dr_s, "--max-drift=", max_drift);
                    let self_a0 = if av.len > 0 { av[0] } else { "" };
                    let is_self_bin = self_a0.len > 0 && file_exists(self_a0) && !is_dir(self_a0) &&
                                      !ends_with(self_a0, ".goose") && !ends_with(self_a0, "goose") &&
                                      !ends_with(self_a0, "goose.exe");
                    if is_self_bin {
                        let cav_b: (const u8[:])[5] = [self_a0, "--mode=thresholds", lo_s[..], hi_s[..], dr_s[..]];
                        cold_ok = proc::run_args(cav_b[..], co, ce, "", cenv[..], max(60000, oracle_timeout_ms)) == 0;
                    } else {
                        let self_src: const u8[:]      = if ends_with(self_a0, ".goose") && file_exists(self_a0) { self_a0 } else { "tools/tune.goose" };
                        let cav:      (const u8[:])[9] = [gbin[..], "run", "--no-z3", self_src, "--", "--mode=thresholds", lo_s[..], hi_s[..], dr_s[..]];
                        cold_ok = proc::run_args(cav[..], co, ce, "", cenv[..], max(60000, oracle_timeout_ms)) == 0;
                    }
                    let _ = fs::remove_tree(cdir[..]);
                } else {
                    cold_ok = false;
                }
            }
        }
        // Re-verify `judge_manifest_blake3` pre-promotion!
        var cur_mhex: u8[>..] = [];
        let manifest_ok = compute_judge_manifest_blake3(oracle_cmd[..], target[..], fixtures_csv[..], cur_mhex) &&
                          cur_mhex[..] == judge_manifest_hex[..];
        if !manifest_ok {
            eprint("goose tune --mode=thresholds: MANIFEST_DRIFT_ABORT (judge_manifest_blake3 changed before promotion)");
        }
        let ok_th = th_ok && eq_ok && cold_ok && !drift_aborted && manifest_ok;
        if as_json {
            var js: u8[>..] = [];
            format(js, "{\"schema\":\"gfork.tune.thresholds.v1\",\"ok\":", if ok_th { "true" } else { "false" },
                   ",\"threshold\":", th_res_t, ",\"lo_bound\":", th_res_lo, ",\"hi_bound\":", th_res_hi,
                   ",\"eval_points\":", th_evals,
                   ",\"cand_wins_hi\":", if th_cand_wins { "true" } else { "false" },
                   ",\"equiv_straddle_ok\":", if eq_ok { "true" } else { "false" },
                   ",\"cold_confirmed\":", if cold_ok { "true" } else { "false" },
                   ",\"drift_abort\":", if drift_aborted { "true" } else { "false" },
                   ",\"judge_manifest_blake3\":\"", judge_manifest_hex[..],
                   "\",\"speedup_2t\":", drift_ratio, ",\"live_tombstones\":", live_tombstones, "}\n");
            write_stdout(js[..]);
        } else {
            print("goose tune --mode=thresholds: ok=", ok_th, " threshold=", th_res_t,
                  " equiv=", eq_ok, " cold=", cold_ok, " drift_abort=", drift_aborted, " speedup_2t=", drift_ratio);
        }
        if !ok_th { exit(1); }
        return;
    }

    // CP-199 / 53A / `53C-EXTERNAL-TUNE`: `--mode=build` Stage-A `--verdict=full` + symmetric B0->C->B1
    // drift bracket + mandatory fresh-process `GFORK_FINAL_COLD=1` confirmation!
    if mode_build {
        if target.len == 0 {
            eprint("goose tune --mode=build: requires --target=<file.goose>");
            exit(2);
        }
        let _ = fs::make_dirs(".work");
        var b_out: u8[>..] = [];
        var b_err: u8[>..] = [];
        // Stage-A preflight: verify `--verdict=full` BEFORE building release binaries!
        let ver_av: (const u8[:])[4] = [gbin[..], "check", "--verdict=full", target[..]];
        let rc_v = run_cmd(ver_av[..], b_out, b_err);
        let ext = if TARGET_OS == "windows" { ".exe" } else { "" };
        let base_bin = str(".work/tune_b_base_", pid(), ext);
        let opt_bin = str(".work/tune_b_opt_", pid(), ext);
        var rc0: i64 = 1;
        var rc1: i64 = 1;
        if rc_v == 0 {
            let base_av: (const u8[:])[6] = [gbin[..], "build", "--release", "-o", base_bin[..], target[..]];
            rc0 = run_cmd(base_av[..], b_out, b_err);
            var opt_av: (const u8[:])[>..] = [gbin[..], "build", "--release", "--lto=thin"];
            if host_pol.allow_jcc_align { opt_av.push("--jcc-align"); }
            var pgo_flag: u8[>..] = [];
            if pgo_use_path.len > 0 {
                format(pgo_flag, "--pgo-use=", pgo_use_path[..]);
                opt_av.push(pgo_flag[..]);
            }
            opt_av.push("-o"); opt_av.push(opt_bin[..]); opt_av.push(target[..]);
            rc1 = run_cmd(opt_av[..], b_out, b_err);
        }
        var b_savi = gfork_opt::savi_init(0.05);
        var base_ms_sum: f64 = 0.0;
        var opt_ms_sum:  f64 = 0.0;
        var ab_pairs:    i64 = 0;
        var cold_ok = false;
        var drift_aborted = false;
        if rc_v == 0 && rc0 == 0 && rc1 == 0 {
            var td:       u8[>..] = [];
            var cold_dir: u8[>..] = [];
            var cold_env: u8[>..] = [];
            var has_cold_env = false;
            if temp_dir(td) {
                format(cold_dir, td[..], "/gfork_build_cold_", pid(), "_", clock_ns());
                if fs::make_dirs(cold_dir[..]) {
                    cas::format_cold_judge_env(cold_dir[..], cold_env);
                    has_cold_env = true;
                }
            }
            if has_cold_env {
                let run0_av: (const u8[:])[1] = [base_bin[..]];
                let run1_av: (const u8[:])[1] = [opt_bin[..]];
                for _ in 0..3 {
                    // Reset accumulators & SAVI per B-C-B retry so drifted runs never poison final metrics!
                    b_savi = gfork_opt::savi_init(0.05);
                    base_ms_sum = 0.0; opt_ms_sum = 0.0; ab_pairs = 0;
                    var p_ok = true;
                    var b0_tot: f64 = 0.0; var c_tot: f64 = 0.0; var b1_tot: f64 = 0.0;
                    for _p in 0..3 {
                        let t0 = clock_ns(); let c0 = proc::run_args(run0_av[..], b_out, b_err, "", cold_env[..]); let d0 = clock_ns() - t0;
                        let t1 = clock_ns(); let c1 = proc::run_args(run1_av[..], b_out, b_err, "", cold_env[..]); let d1 = clock_ns() - t1;
                        let t2 = clock_ns(); let c2 = proc::run_args(run0_av[..], b_out, b_err, "", cold_env[..]); let d2 = clock_ns() - t2;
                        if c0 != 0 || c1 != 0 || c2 != 0 { p_ok = false; break; }
                        let m0 = max(0.001, (d0 as f64) / 1000000.0);
                        let mc = max(0.001, (d1 as f64) / 1000000.0);
                        let m2 = max(0.001, (d2 as f64) / 1000000.0);
                        b0_tot += m0; c_tot += mc; b1_tot += m2;
                        base_ms_sum += 0.5 * (m0 + m2); opt_ms_sum += mc; ab_pairs += 1;
                        let _ = gfork_opt::savi_update_pair(b_savi, mc, 0.5 * (m0 + m2));
                    }
                    if !p_ok { cold_ok = false; break; }
                    if gfork_opt::bcb_within_drift(b0_tot, b1_tot, max_drift) {
                        cold_ok = true;
                        drift_aborted = false;
                        break;
                    }
                    drift_aborted = true;
                }
            }
            if cold_dir.len > 0 { let _ = fs::remove_tree(cold_dir[..]); }
        }
        let _ = delete_file(base_bin[..]);
        let _ = delete_file(opt_bin[..]);
        var cur_mhex: u8[>..] = [];
        let manifest_ok = compute_judge_manifest_blake3(oracle_cmd[..], target[..], fixtures_csv[..], cur_mhex) &&
                          cur_mhex[..] == judge_manifest_hex[..];
        if !manifest_ok {
            eprint("goose tune --mode=build: MANIFEST_DRIFT_ABORT (judge_manifest_blake3 changed before promotion)");
        }
        let ok_b = rc0 == 0 && rc1 == 0 && rc_v == 0 && cold_ok && !drift_aborted && manifest_ok;
        let speedup_b = if opt_ms_sum > 0.0 { base_ms_sum / opt_ms_sum } else { 1.0 };
        if as_json {
            var js: u8[>..] = [];
            format(js, "{\"schema\":\"gfork.tune.build.v1\",\"ok\":", if ok_b { "true" } else { "false" },
                   ",\"lto_thin\":true,\"jcc_align_used\":", if host_pol.allow_jcc_align { "true" } else { "false" },
                   ",\"pgo_use\":", if pgo_use_path.len > 0 { "true" } else { "false" },
                   ",\"pext_allowed\":", if host_pol.allow_pext { "true" } else { "false" },
                   ",\"verdict_pass\":", if rc_v == 0 { "true" } else { "false" },
                   ",\"cold_confirmed\":", if cold_ok { "true" } else { "false" },
                   ",\"drift_abort\":", if drift_aborted { "true" } else { "false" },
                   ",\"judge_manifest_blake3\":\"", judge_manifest_hex[..],
                   "\",\"ab_pairs\":", ab_pairs, ",\"speedup\":", speedup_b,
                   ",\"savi_rejected\":", if b_savi.rejected { "true" } else { "false" }, "}\n");
            write_stdout(js[..]);
        } else {
            print("goose tune --mode=build: ok=", ok_b, " lto=thin jcc_align=", host_pol.allow_jcc_align,
                  " pgo=", pgo_use_path.len > 0, " cold=", cold_ok, " drift_abort=", drift_aborted,
                  " speedup=", speedup_b, " pairs=", ab_pairs);
        }
        if !ok_b { exit(1); }
        return;
    }

    // Collect deterministic F1 candidates for NSGA-II Rank-0 Pareto filtering before F2 Cold B-C-B SAVI!
    var f1_scheds: TuneSchedule[>..] = [];
    var f1_refs = csr::CsrBytes {};
    var f1_objs: f64[>..] = []; // 2 objectives per candidate: (primary_cost, secondary_cost)
    var pend_cas_ver = csr::CsrBytes {};
    var pend_cas_key = csr::CsrBytes {};
    var pend_cas_pay = csr::CsrBytes {};
    var pruned_f_minus_1: i64 = 0;
    var refuted_count:    i64 = 0;
    var refute_protocol_err = false;
    var best_f1_cost: f64     = 1.0e18;
    var last_blame:   u32     = 0;
    var rff_screened: i64     = 0;
    var cas_hits:     i64     = 0;
    var batch_calls:  i64     = 0;
    var qd_sampled:   i64     = 0;
    var cas_dir_eval: u8[>..] = [];
    cas::discover_base_dir(if target.len > 0 { target[..] } else { "." }, cas_dir_eval);
    var host_fp: u8[>..] = [];
    gfork_opt::opt_eval_host_fp(host_fp);
    let generic_cand_mode = oracle_cmd.len > 0 && cand_refs_csv.len > 0;

    var oracle_canary_ok = oracle_cmd.len == 0;
    if generic_cand_mode {
        // `55A-ORACLE-V2-GENERIC-CAND`: Generic opaque `cand_ref` CertifiedOracle (Pi) loop!
        //   Stage 1: Frozen `judge_manifest_blake3` + inverted-canary check (fail-closed!)
        //   Stage 2: Fast `refute` verb per `cand_ref` (skip `eval`/cold-SAVI on counterexample!)
        //   Stage 3: `eval` + deferred host-fingerprinted `opt_eval1` CAS (`oracle.v2`, flushed ONLY post-manifest re-check!)
        var esink: u8[>..] = [];
        var c_fail = false;
        let ch, ok_sp = oracle_spawn_checked(oracle_cmd[..], "", oracle_timeout_ms, esink, c_fail);
        if !ok_sp {
            if c_fail {
                oracle_close(ch, oracle_timeout_ms);
                eprint("goose tune: INVERTED_ORACLE_CANARY_FAILED (external --oracle-cmd accepted known-bad canary; refusing trivial always-pass oracle)");
            } else {
                let _ = proc::kill_tree(ch);
                eprint("goose tune: failed to spawn --oracle-cmd worker");
            }
            exit(1);
        }
        oracle_canary_ok = true;
        var pos:       i64 = 0;
        var seen_refs: i64 = 0;
        while pos <= cand_refs_csv.len && seen_refs < budget {
            let com = find_byte(cand_refs_csv[pos..], ',');
            let cref = gfork_pack::trim_ws(if com >= 0 { cand_refs_csv[pos..pos + com] } else { cand_refs_csv[pos..] });
            if cref.len > 0 {
                seen_refs += 1;
                if gfork_opt::tabu_has(tabu, cref) {
                    pruned_f_minus_1 += 1;
                } else {
                    gfork_opt::tabu_put(tabu, cref);
                    // Stage 2: Fast `refute` verb before expensive `eval`!
                    var is_ref = false;
                    var wit: u8[>..] = [];
                    var rbm: u32     = 0;
                    let ok_ref_tr = oracle_refute_cand_ref(ch, cref, oracle_timeout_ms, is_ref, wit, rbm, esink);
                    if !ok_ref_tr {
                        refute_protocol_err = true;
                        last_blame |= gfork_evolve::GEPA_BLAME_REFUTE;
                        break;
                    }
                    if is_ref {
                        refuted_count += 1;
                        last_blame |= rbm | gfork_evolve::GEPA_BLAME_REFUTE;
                    } else {
                        var rec: u8[>..] = [];
                        var hit_cas = false;
                        if gfork_opt::opt_eval_cas_get(judge_manifest_hex[..], "oracle.v2", cref, rec, cas_dir_eval[..], host_fp[..]) &&
                           cas::verify_receipt(rec[..], true) {
                            let c0, ok0 = parse_json_f64(rec[..], "\"o0\":");
                            let c1, ok1 = parse_json_f64(rec[..], "\"o1\":");
                            let bd0_c, ok_bd0 = parse_json_f64(rec[..], "\"bd0\":");
                            let bd1_c, ok_bd1 = parse_json_f64(rec[..], "\"bd1\":");
                            if ok0 && is_finite(c0) && c0 >= 0.0 {
                                cas_hits += 1;
                                hit_cas = true;
                                let o1v: f64 = if ok1 && is_finite(c1) && c1 >= 0.0 { c1 } else { 1.0 };
                                if c0 < best_f1_cost { best_f1_cost = c0; }
                                f1_scheds.push(TuneSchedule {});
                                let _ = csr::csr_push(f1_refs, cref);
                                f1_objs.push(c0); f1_objs.push(o1v);
                                let q_b0 = if ok_bd0 && ok_bd1 && is_finite(bd0_c) && is_finite(bd1_c) { bd0_c } else { c0 };
                                let q_b1 = if ok_bd0 && ok_bd1 && is_finite(bd0_c) && is_finite(bd1_c) { bd1_c } else { o1v };
                                let _ = gfork_opt::qd_insert(qd, qd_g, 0, q_b0, q_b1, c0, cref);
                            }
                        }
                        if !hit_cas {
                            var oresp = OracleEvalRes {};
                            let ok_ev = oracle_eval_cand_ref(ch, cref, TuneSchedule {}, false, oracle_timeout_ms, oresp, esink);
                            if ok_ev && oresp.refuted {
                                refuted_count += 1;
                                last_blame |= oresp.blame_mask | gfork_evolve::GEPA_BLAME_REFUTE;
                            } else if ok_ev && oresp.exact {
                                let ev_ok = external_cand_anti_golf_ok(base_target_src[..], oresp.cand_path[..]);
                                if !ev_ok { last_blame |= gfork_evolve::GEPA_BLAME_SPEC; }
                                if ev_ok {
                                    let o0 = oresp.obj0;
                                    let o1: f64 = if oresp.has_obj1 { oresp.obj1 } else { 1.0 };
                                    if o0 < best_f1_cost { best_f1_cost = o0; }
                                    f1_scheds.push(TuneSchedule {});
                                    let _ = csr::csr_push(f1_refs, cref);
                                    f1_objs.push(o0); f1_objs.push(o1);
                                    let _ = gfork_opt::qd_insert(qd, qd_g, 0,
                                        if oresp.has_bd { oresp.bd0 } else { o0 },
                                        if oresp.has_bd { oresp.bd1 } else { o1 }, o0, cref);
                                    var pay_j: u8[>..] = [];
                                    pay_j.append("{\"o0\":"); json::format_number(pay_j, o0);
                                    pay_j.append(",\"o1\":"); json::format_number(pay_j, o1);
                                    if oresp.has_bd {
                                        pay_j.append(",\"bd0\":"); json::format_number(pay_j, oresp.bd0);
                                        pay_j.append(",\"bd1\":"); json::format_number(pay_j, oresp.bd1);
                                    }
                                    pay_j.push('}');
                                    let _ = csr::csr_push(pend_cas_ver, "oracle.v2");
                                    let _ = csr::csr_push(pend_cas_key, cref);
                                    let _ = csr::csr_push(pend_cas_pay, pay_j[..]);
                                }
                            } else if ok_ev {
                                last_blame |= oresp.blame_mask;
                            }
                        }
                    }
                }
            }
            if com < 0 { break; }
            pos += com + 1;
        }
        oracle_close(ch, oracle_timeout_ms);
    } else if oracle_cmd.len > 0 {
        // Persistent NDJSON `gfork.oracle.v2`/`v1` search (`dmax_superopt #2` + `MatrixSearch #3` + `jrysana #1` K-batching)!
        // Bypasses CPU-only pruners (`helion_prune_tile_ok`, `opcache_budget_ok`) for cross-stack external targets.
        var esink: u8[>..] = [];
        var c_fail = false;
        let ch, ok_sp = oracle_spawn_checked(oracle_cmd[..], "", oracle_timeout_ms, esink, c_fail);
        if !ok_sp {
            if c_fail {
                oracle_close(ch, oracle_timeout_ms);
                eprint("goose tune: INVERTED_ORACLE_CANARY_FAILED (external --oracle-cmd accepted known-bad canary; refusing trivial always-pass oracle)");
            } else {
                let _ = proc::kill_tree(ch);
                eprint("goose tune: failed to spawn --oracle-cmd worker");
            }
            exit(1);
        }
        oracle_canary_ok = true;
        var pend_sc: TuneSchedule[>..] = [];
        var pend_x:  f64[>..]          = [];
        var cand_x:  f64[4]            = [0.0; 4];
        var step:    i64               = 0;
        while step < budget {
            pend_sc.clear(); pend_x.clear();
            while pend_sc.len < batch_k && step < budget {
                gfork_opt::opt_ask(opt_h, cand_x[..]);
                let sc = propose_sched_with_qd(qd, qd_g, f1_scheds[..], tabu, last_blame, step, cand_x[..], qd_sampled);
                step += 1;
                var skey: u8[>..] = [];
                format_sched_key(sc, skey);
                if step > 2 && gfork_opt::tabu_has(tabu, skey[..]) {
                    pruned_f_minus_1 += 1;
                    continue;
                }
                gfork_opt::tabu_put(tabu, skey[..]);
                if rff.n_obs >= 6 && best_f1_cost < 1.0e17 {
                    let mu_p, var_p = gfork_opt::rff_predict(rff, cand_x[..]);
                    let lcb = mu_p - 1.5 * sqrt(max(var_p, 1.0e-9));
                    if lcb > best_f1_cost * 1.5 {
                        rff_screened += 1;
                        gfork_opt::opt_tell(opt_h, cand_x[..], mu_p);
                        continue;
                    }
                }
                // Check host-fingerprinted `opt_eval1` CAS (verified PASS receipt; auto-bypassed under `cas::is_cold_judge()`!).
                var rec: u8[>..] = [];
                if gfork_opt::opt_eval_cas_get(judge_manifest_hex[..], "oracle.v1", skey[..], rec, cas_dir_eval[..], host_fp[..]) &&
                   cas::verify_receipt(rec[..], true) {
                    let c0, ok0 = parse_json_f64(rec[..], "\"o0\":");
                    let c1, ok1 = parse_json_f64(rec[..], "\"o1\":");
                    let bd0_c, ok_bd0 = parse_json_f64(rec[..], "\"bd0\":");
                    let bd1_c, ok_bd1 = parse_json_f64(rec[..], "\"bd1\":");
                    if ok0 && is_finite(c0) && c0 >= 0.0 {
                        cas_hits += 1;
                        let o1v: f64 = if ok1 && is_finite(c1) && c1 >= 0.0 { c1 } else { sc.unroll * 64 };
                        gfork_opt::rff_update(rff, cand_x[..], c0);
                        gfork_opt::opt_tell(opt_h, cand_x[..], c0);
                        if c0 < best_f1_cost { best_f1_cost = c0; }
                        f1_scheds.push(sc); f1_objs.push(c0); f1_objs.push(o1v);
                        let q_b0 = if ok_bd0 && ok_bd1 && is_finite(bd0_c) && is_finite(bd1_c) { bd0_c } else { c0 };
                        let q_b1 = if ok_bd0 && ok_bd1 && is_finite(bd0_c) && is_finite(bd1_c) { bd1_c } else { o1v };
                        let _ = gfork_opt::qd_insert(qd, qd_g, 0, q_b0, q_b1, c0, skey[..]);
                        continue;
                    }
                }
                pend_sc.push(sc);
                for d in 0..4 { pend_x.push(cand_x[d]); }
            }
            if pend_sc.len == 0 { continue; }
            var b_ok:     bool[>..] = []; var b_ex: bool[>..] = [];
            var b_ref:    bool[>..] = []; var b_bm: u32[>..] = [];
            var b_o0:     f64[>..]  = []; var b_o1: f64[>..] = []; var b_ho1: bool[>..] = [];
            var b_bd0:    f64[>..]  = []; var b_bd1: f64[>..] = []; var b_hbd: bool[>..] = [];
            var b_cp_buf: u8[>..]   = []; var b_cp_off: i64[>..] = []; var b_cp_len: i64[>..] = [];
            var batch_transport_err = false;
            var used_batch = false;
            if batch_k > 1 && pend_sc.len > 1 {
                used_batch = oracle_eval_batch(ch, pend_sc[..], oracle_timeout_ms,
                                               b_ok, b_ex, b_ref, b_bm, b_o0, b_o1, b_ho1, b_bd0, b_bd1, b_hbd,
                                               b_cp_buf, b_cp_off, b_cp_len, batch_transport_err, esink);
                if used_batch { batch_calls += 1; }
                if batch_transport_err { break; }
            }
            for bi in 0..pend_sc.len {
                let sc = pend_sc[bi];
                let xv: f64[4] = [pend_x[bi * 4], pend_x[bi * 4 + 1], pend_x[bi * 4 + 2], pend_x[bi * 4 + 3]];
                var ev_exact = false;
                var o0:    f64     = 1.0e12;
                var o1:    f64     = sc.unroll * 64 + (if sc.branchless { 0 } else { 32 });
                var bd0:   f64     = 0.0; var bd1: f64 = 0.0; var hbd = false;
                var cpath: u8[>..] = [];
                if used_batch {
                    last_blame |= b_bm[bi];
                    if b_ref[bi] {
                        refuted_count += 1;
                    } else if b_ok[bi] && b_ex[bi] {
                        ev_exact = true; o0 = b_o0[bi];
                        if b_ho1[bi] { o1 = b_o1[bi]; }
                        bd0 = b_bd0[bi]; bd1 = b_bd1[bi]; hbd = b_hbd[bi];
                        if b_cp_len[bi] > 0 {
                            cpath.append(b_cp_buf[b_cp_off[bi]..b_cp_off[bi] + b_cp_len[bi]]);
                        }
                    }
                } else {
                    var oresp = OracleEvalRes {};
                    if oracle_eval_one(ch, sc, oracle_timeout_ms, oresp, esink) {
                        last_blame |= oresp.blame_mask;
                        if oresp.refuted {
                            refuted_count += 1;
                        } else if oresp.exact {
                            ev_exact = true; o0 = oresp.obj0;
                            if oresp.has_obj1 { o1 = oresp.obj1; }
                            bd0 = oresp.bd0; bd1 = oresp.bd1; hbd = oresp.has_bd;
                            cpath.append(oresp.cand_path[..]);
                        }
                    }
                }
                // ExternalCompact AntiGolf gate (fail-closed on unreadable/empty cand_path!).
                if ev_exact && !external_cand_anti_golf_ok(base_target_src[..], cpath[..]) {
                    ev_exact = false;
                    last_blame |= gfork_evolve::GEPA_BLAME_SPEC;
                }
                gfork_opt::rff_update(rff, xv[..], if ev_exact { o0 } else { 1.0e6 });
                gfork_opt::opt_tell(opt_h, xv[..], if ev_exact { o0 } else { 1.0e12 });
                if ev_exact {
                    if o0 < best_f1_cost { best_f1_cost = o0; }
                    f1_scheds.push(sc); f1_objs.push(o0); f1_objs.push(o1);
                    var skey: u8[>..] = [];
                    format_sched_key(sc, skey);
                    let _ = gfork_opt::qd_insert(qd, qd_g, 0, if hbd { bd0 } else { o0 }, if hbd { bd1 } else { o1 }, o0, skey[..]);
                    var pay_j: u8[>..] = [];
                    pay_j.append("{\"o0\":"); json::format_number(pay_j, o0);
                    pay_j.append(",\"o1\":"); json::format_number(pay_j, o1);
                    if hbd {
                        pay_j.append(",\"bd0\":"); json::format_number(pay_j, bd0);
                        pay_j.append(",\"bd1\":"); json::format_number(pay_j, bd1);
                    }
                    pay_j.push('}');
                    let _ = csr::csr_push(pend_cas_ver, "oracle.v1");
                    let _ = csr::csr_push(pend_cas_key, skey[..]);
                    let _ = csr::csr_push(pend_cas_pay, pay_j[..]);
                }
            }
        }
        oracle_close(ch, oracle_timeout_ms);
    } else {
        var cand_x: f64[4] = [0.0; 4];
        for step in 0..budget {
            gfork_opt::opt_ask(opt_h, cand_x[..]);
            let sc = propose_sched_with_qd(qd, qd_g, f1_scheds[..], tabu, last_blame, step, cand_x[..], qd_sampled);
            // F-1a: Helion analytical L1D/YMM dominance pruner (<1 us!) using probed `host_pol.l1_bytes`!
            if !gfork_opt::helion_prune_tile_ok(sc.tile_bytes, sc.unroll, sc.simd_width, 1, 16, host_pol.l1_bytes) {
                pruned_f_minus_1 += 1;
                last_blame |= gfork_evolve::GEPA_BLAME_SPILL;
                gfork_opt::opt_tell(opt_h, cand_x[..], 1.0e12);
                continue;
            }
            // CP-200 (`S4a`): Enforce hard Futamura OpCache/L1i code-size budget (`<= 4 KiB` hot loop).
            let est_loop_bytes = sc.unroll * 128 + (if sc.branchless { 64 } else { 128 });
            if !opcache_budget_ok(est_loop_bytes, false, host_pol) {
                pruned_f_minus_1 += 1;
                last_blame |= gfork_evolve::GEPA_BLAME_DSB;
                gfork_opt::opt_tell(opt_h, cand_x[..], 1.0e12);
                continue;
            }
            // F-1b: Tabu duplicate suppression (skip exact duplicate schedules when budget > 4)
            var skey: u8[>..] = [];
            format_sched_key(sc, skey);
            if step >= 2 && gfork_opt::tabu_has(tabu, skey[..]) {
                pruned_f_minus_1 += 1;
                continue;
            }
            gfork_opt::tabu_put(tabu, skey[..]);
            // F0: Online RffSurrogate LCB screening once warmed up (skips provably dominated high-LCB points!)
            if rff.n_obs >= 6 && best_f1_cost < 1.0e17 {
                let mu_p, var_p = gfork_opt::rff_predict(rff, cand_x[..]);
                let lcb = mu_p - 1.5 * sqrt(max(var_p, 1.0e-9));
                if lcb > best_f1_cost * 1.5 {
                    rff_screened += 1;
                    gfork_opt::opt_tell(opt_h, cand_x[..], mu_p);
                    continue;
                }
            }
            // F1: Deterministic exactness & noise-free cost metric
            let got = demo_sched_kernel(data[..], thresh, sc);
            let exact = (got == ref_ans);
            let u_pen:   f64 = 4.0 / sc.unroll;
            let b_pen:   f64 = if sc.branchless { 0.85 } else { 1.0 };
            let f1_cost: f64 = if exact { (100.0 * u_pen * b_pen) + sc.tile_bytes * 0.01 } else { 1.0e12 };
            gfork_opt::rff_update(rff, cand_x[..], if exact { f1_cost } else { 1.0e6 });
            gfork_opt::opt_tell(opt_h, cand_x[..], f1_cost);
            if exact {
                if f1_cost < best_f1_cost { best_f1_cost = f1_cost; }
                f1_scheds.push(sc);
                f1_objs.push(f1_cost);
                let br_pen:   i64 = if sc.branchless { 0 } else { 32 };
                let sz_proxy: f64 = sc.unroll * 64 + br_pen;
                f1_objs.push(sz_proxy);
                let _ = gfork_opt::qd_insert(qd, qd_g, 0, f1_cost, sz_proxy, f1_cost, skey[..]);
            }
        }
    }

    // F1 -> F2: Rank finalists via NSGA-II non-dominated sorting + compute exact Pareto HV;
    // run symmetric B-C-B + Cold Final Judge confirmation ONLY on Rank-0 finalists!
    var ranks:     i64[>..] = [];
    var pareto_hv: f64      = 0.0;
    if f1_scheds.len > 0 {
        gfork_opt::pareto_nondominated_rank(f1_objs[..], f1_scheds.len, 2, ranks);
        var hv_x:  f64[>..] = []; var hv_y: f64[>..] = []; var hv_z: f64[>..] = [];
        var max_x: f64      = 1.0; var max_y: f64 = 1.0;
        for idx in 0..f1_scheds.len {
            if idx < ranks.len && ranks[idx] == 0 {
                let x0 = f1_objs[idx * 2]; let y0 = f1_objs[idx * 2 + 1];
                hv_x.push(x0); hv_y.push(y0); hv_z.push(0.0);
                if x0 > max_x { max_x = x0; }
                if y0 > max_y { max_y = y0; }
            }
        }
        if hv_x.len > 0 {
            pareto_hv = gfork_opt::pareto_hv_3d(hv_x[..], hv_y[..], hv_z[..], max_x * 1.1 + 1.0, max_y * 1.1 + 1.0, 1.0);
        }
    }
    var best = TuneEvalResult { median_ns: 1.0e18, .. };
    var best_cand_ref: u8[>..] = [];
    var drift_aborted = false;
    var cold_confirmed = false;
    // Pre-cold-confirm `judge_manifest_blake3` re-verification (catch mid-run tamper BEFORE cold judge!).
    var mid_manifest_hex: u8[>..] = [];
    let pre_cold_manifest_ok = compute_judge_manifest_blake3(oracle_cmd[..], target[..], fixtures_csv[..], mid_manifest_hex) &&
                               mid_manifest_hex[..] == judge_manifest_hex[..];
    let base_ref_sc = TuneSchedule { unroll: 1, tile_bytes: 128, lto_thin: false, branchless: false };
    for idx in 0..f1_scheds.len {
        if !pre_cold_manifest_ok || refute_protocol_err || !oracle_canary_ok { break; }
        if idx < ranks.len && ranks[idx] != 0 { continue; }
        let sc = f1_scheds[idx];
        var cur_ns = f1_objs[idx * 2];
        var dsb_ok = true;
        var cand_confirmed = false;
        // Fresh `SaviTest` per Rank-0 finalist so earlier finalists' samples never contaminate later finalists!
        var cand_savi = gfork_opt::savi_init(0.05);
        if generic_cand_mode {
            let cref = csr::csr_get(f1_refs, idx);
            var cm: f64 = cur_ns; var bm: f64 = 1.0; var dab = false; var ccf = false;
            cand_confirmed = oracle_cold_final_confirm_cand_ref(oracle_cmd[..], base_ref[..], cref,
                                                                base_ref_sc, sc, false, 8, 256,
                                                                max_drift, oracle_timeout_ms, cand_savi, cm, bm, dab, ccf);
            if ccf {
                oracle_canary_ok = false;
                last_blame |= gfork_evolve::GEPA_BLAME_CANARY;
                eprint("goose tune: INVERTED_ORACLE_CANARY_FAILED (cold judge accepted known-bad canary)");
                break;
            }
            if dab { drift_aborted = true; }
            if cand_confirmed {
                cur_ns = cm;
                base_ns = bm;
                cold_confirmed = true;
            }
        } else if oracle_cmd.len > 0 {
            // Mandatory fresh-process `GFORK_FINAL_COLD=1` B-C-B confirmation on Rank-0 finalist!
            var cm: f64 = cur_ns; var bm: f64 = 1.0; var dab = false; var ccf = false;
            cand_confirmed = oracle_cold_final_confirm(oracle_cmd[..], base_ref_sc, sc, 8, 256,
                                                       max_drift, oracle_timeout_ms, cand_savi, cm, bm, dab, ccf);
            if ccf {
                oracle_canary_ok = false;
                last_blame |= gfork_evolve::GEPA_BLAME_CANARY;
                eprint("goose tune: INVERTED_ORACLE_CANARY_FAILED (cold judge accepted known-bad canary)");
                break;
            }
            if dab { drift_aborted = true; }
            if cand_confirmed {
                cur_ns = cm;
                base_ns = bm;
                cold_confirmed = true;
            }
        } else {
            // Symmetric `B0 -> C -> B1` drift-bracketed confirmation (eliminates stale `base_ns` fake-CRN!)
            var c_ns: f64 = 0.0; var b_ns: f64 = 1.0; var dab = false;
            cand_confirmed = bcb_demo_confirm(data[..], thresh, sc, max_drift, cand_savi, c_ns, b_ns, dsb_ok, dab);
            if dab { drift_aborted = true; }
            if cand_confirmed {
                cur_ns = c_ns;
                base_ns = b_ns;
                cold_confirmed = true;
            }
        }
        if cand_confirmed && dsb_ok && cur_ns < best.median_ns {
            best = TuneEvalResult {
                sched:        sc, median_ns: cur_ns, code_bytes: 512, dsb_safe: true,
                verdict_pass: demo || (oracle_cmd.len > 0 && oracle_canary_ok) || stage_a_ev.verdict_pass,
                gates_pass:   demo || (oracle_cmd.len > 0 && oracle_canary_ok) || stage_a_ev.gates_pass,
                diff_exact:   true,
                savi_wealth:  gfork_opt::savi_wealth(cand_savi),
            };
            best_cand_ref.clear();
            if generic_cand_mode { best_cand_ref.append(csr::csr_get(f1_refs, idx)); }
        }
    }

    // Fidelity 2: Only re-run target proof gates if candidate changed `lto_thin` vs Stage-A preflight!
    if target.len > 0 && oracle_cmd.len == 0 {
        if !stage_a_gates_ran || best.sched.lto_thin {
            let sym: const u8[:] = if fn_sym.len > 0 { fn_sym[..] } else { "main" };
            check_target_gates(gbin[..], target[..], sym, best.sched.lto_thin, best);
        } else {
            best.code_bytes = stage_a_ev.code_bytes;
            best.dsb_safe = stage_a_ev.dsb_safe;
            best.metal = stage_a_ev.metal;
            best.verdict_pass = stage_a_ev.verdict_pass;
            best.gates_pass = stage_a_ev.gates_pass;
        }
    }

    // Pre-promotion `judge_manifest_blake3` re-verification (fail-closed on mid-run or during-cold tamper!).
    var post_manifest_hex: u8[>..] = [];
    let manifest_ok = pre_cold_manifest_ok &&
                      compute_judge_manifest_blake3(oracle_cmd[..], target[..], fixtures_csv[..], post_manifest_hex) &&
                      post_manifest_hex[..] == judge_manifest_hex[..];
    if !manifest_ok {
        last_blame |= gfork_evolve::GEPA_BLAME_MANIFEST;
        eprint("goose tune: MANIFEST_DRIFT_ABORT (judge_manifest_blake3 changed before promotion)");
    }
    // Flush deferred `opt_eval1` CAS receipts ONLY after post-cold manifest & cold-canary verification!
    if manifest_ok && !refute_protocol_err && oracle_canary_ok {
        for ci in 0..csr::csr_len(pend_cas_key) {
            let _ = gfork_opt::opt_eval_cas_put(judge_manifest_hex[..],
                                                csr::csr_get(pend_cas_ver, ci),
                                                csr::csr_get(pend_cas_key, ci),
                                                true,
                                                csr::csr_get(pend_cas_pay, ci),
                                                cas_dir_eval[..], host_fp[..], judge_manifest_hex[..]);
        }
    }

    // Fail-closed: refuse to emit profile if proof gates, cold B-C-B judge, manifest pin, canary, or refute protocol failed!
    let all_proved = best.diff_exact && best.dsb_safe && best.verdict_pass && best.gates_pass &&
                     cold_confirmed && !drift_aborted && manifest_ok && !refute_protocol_err && oracle_canary_ok;
    var receipt: u8[>..] = [];
    let tgt_name: const u8[:] = if target.len > 0 { target[..] } else if oracle_cmd.len > 0 { oracle_cmd[..] } else { "demo.goose" };
    let sym_name: const u8[:] = if fn_sym.len > 0 { fn_sym[..] } else if generic_cand_mode { "oracle.v2" } else if oracle_cmd.len > 0 { "oracle.v1" } else { "demo_sched_kernel" };
    let emitted = if all_proved {
        emit_tune_profile(out_path[..], tgt_name, sym_name, best, egg_sched, receipt, judge_manifest_hex[..], best_cand_ref[..])
    } else {
        false
    };

    // Stage 49C (`CP-183`) + `53C-EXTERNAL-TUNE`: Emit unified `gfork.superopt.v1` hashed proof core -> `.gfork/cas`
    // stamping `judge_manifest_blake3` directly into `gfork.receipt.v1`'s `source_manifest_blake3` (0 new formats!).
    var superopt_core_hex: u8[>..] = [];
    if all_proved && emitted && receipt.len == 64 {
        let in_hex: const u8[:] = judge_manifest_hex[..];
        let eq_kind = classify_stateful_equiv_f2(best.diff_exact, target.len > 0 && best.verdict_pass && mode_rewrite, 16384);
        let eq_str: const u8[:] = match eq_kind {
            EquivProofKind.UnboundedProved => "unbounded_proved",
            EquivProofKind.BoundedRefined => "bounded_refined",
            EquivProofKind.Failed => "failed",
        };
        var core_pre: u8[>..] = [];
        format(core_pre, "gfork.superopt.v1|", tgt_name, "|", in_hex, "|", receipt[..],
               "|", eq_str, "|", receipt[..], "|1|1|0|");
        let cd = blake3::hash(core_pre[..]);
        blake3::to_hex(cd, superopt_core_hex);
        var cas_dir: u8[>..] = [];
        cas::discover_base_dir(if target.len > 0 { target[..] } else { "." }, cas_dir);
        var sup_json: u8[>..] = [];
        format(sup_json, "{\"schema\":\"gfork.superopt.v1\",\"target\":");
        json::format_string(sup_json, tgt_name);
        format(sup_json, ",\"input_blake3\":\"", in_hex,
               "\",\"judge_manifest_blake3\":\"", judge_manifest_hex[..],
               "\",\"output_blake3\":\"", receipt[..],
               "\",\"equiv_kind\":\"", eq_str, "\",\"proof_payload_hash\":\"", receipt[..],
               "\",\"core_blake3\":\"", superopt_core_hex[..],
               "\",\"gates\":{\"fp_contract_off\":true,\"vec_missed_zero\":true,\"ptx_local_spill_bytes\":0},\"advisory\":{\"savi_wealth\":");
        json::format_number(sup_json, best.savi_wealth);
        sup_json.append(",\"median_ns\":"); json::format_number(sup_json, best.median_ns);
        sup_json.append(",\"ipc\":"); json::format_number(sup_json, best.metal.ipc);
        format(sup_json, ",\"jcc_32b_cliffs\":", best.metal.jcc_32b_cliffs, ",\"stack_ratio\":");
        json::format_number(sup_json, best.metal.stack_ratio);
        sup_json.append(",\"dep_cycles_pct\":"); json::format_number(sup_json, best.metal.dep_cycles_pct);
        sup_json.append(",\"res_pressure_pct\":"); json::format_number(sup_json, best.metal.res_pressure_pct);
        format(sup_json, ",\"blame_mask\":", best.metal.blame_mask, ",\"host_cpu\":\"", TARGET_ARCH, "\"}}");
        let _ = cas::put_receipt(superopt_core_hex[..], "tune", eq_kind != EquivProofKind.Failed, sup_json[..], cas_dir[..], judge_manifest_hex[..]);
        var rkey: u8[>..] = [];
        compute_replay_proof_key(in_hex, receipt[..], rkey);
        let _ = cas::put_receipt(rkey[..], "tune_replay", eq_kind != EquivProofKind.Failed, sup_json[..], cas_dir[..], judge_manifest_hex[..]);
    }

    var out: u8[>..] = [];
    if as_json {
        out.append("{\"schema\":\"gfork.tune.v1\",\"mode\":\"");
        out.append(if mode_rewrite { "rewrite" } else { "knobs" });
        out.append("\",\"proved\":");
        out.append(if all_proved { "true" } else { "false" });
        format(out, ",\"emitted\":", if emitted { "true" } else { "false" },
               ",\"oracle_schema\":\"gfork.oracle.v2\"",
               ",\"refuted_count\":", refuted_count,
               ",\"blame_mask\":", last_blame | best.metal.blame_mask,
               ",\"pruned_f_minus_1\":", pruned_f_minus_1,
               ",\"rff_screened\":", rff_screened,
               ",\"cas_hits\":", cas_hits,
               ",\"batch_calls\":", batch_calls,
               ",\"qd_filled\":", qd.total_adds,
               ",\"qd_sampled\":", qd_sampled,
               ",\"pareto_hv\":");
        json::format_number(out, pareto_hv);
        out.append(",\"novelty_norm\":");
        json::format_number(out, target_self_sim);
        format(out, ",\"eggmind_sched\":", egg_sched, ",\"savi_wealth\":");
        json::format_number(out, best.savi_wealth);
        out.append(",\"base_ns\":");
        json::format_number(out, base_ns);
        out.append(",\"best_ns\":");
        json::format_number(out, best.median_ns);
        format(out, ",\"unroll\":", best.sched.unroll, ",\"tile_bytes\":", best.sched.tile_bytes,
               ",\"lto_thin\":", if best.sched.lto_thin { "true" } else { "false" },
               ",\"branchless\":", if best.sched.branchless { "true" } else { "false" },
               ",\"code_bytes\":", best.code_bytes,
               ",\"dsb_safe\":", if best.dsb_safe { "true" } else { "false" },
               ",\"verdict_pass\":", if best.verdict_pass { "true" } else { "false" },
               ",\"gates_pass\":", if best.gates_pass { "true" } else { "false" },
               ",\"diff_exact\":", if best.diff_exact { "true" } else { "false" },
               ",\"cold_confirmed\":", if cold_confirmed { "true" } else { "false" },
               ",\"drift_abort\":", if drift_aborted { "true" } else { "false" },
               ",\"cand_ref\":");
        json::format_string(out, best_cand_ref[..]);
        format(out, ",\"judge_manifest_blake3\":\"", judge_manifest_hex[..],
               "\",\"superopt_core_blake3\":\"", superopt_core_hex[..],
               "\",\"receipt_blake3\":\"", receipt[..], "\"}\n");
    } else {
        format(out, "goose tune: mode=", if mode_rewrite { "rewrite" } else { "knobs" },
               " proved=", all_proved, " emitted=", emitted,
               " pruned_f_minus_1=", pruned_f_minus_1,
               " cold=", cold_confirmed, " drift_abort=", drift_aborted,
               " base_ns=", base_ns, " best_ns=", best.median_ns,
               " unroll=", best.sched.unroll, " tile=", best.sched.tile_bytes,
               " lto_thin=", best.sched.lto_thin, " branchless=", best.sched.branchless,
               " code_bytes=", best.code_bytes, " dsb_safe=", best.dsb_safe,
               " receipt=", receipt[..], "\n");
    }
    write_stdout(out[..]);
    if !all_proved || !emitted { exit(1); }
}
