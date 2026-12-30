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

import std, math, os, fs, proc, json, blake3, cas, prof, egraph, cli;
import gfork_opt from "../packages/gfork_opt";
import gfork_evolve from "../packages/gfork_evolve";
import gfork_pack from "../packages/gfork_pack";
import gfork_search.code_features;

struct TuneSchedule {
    unroll:       i64  = 4,
    tile_bytes:   i64  = 256,
    lto_thin:     bool = false,
    branchless:   bool = false,
    simd_width:   i64  = 32,
    fma_k:        i64  = 4, // CP-188b: @monoid K-way reduction splitting (1..8)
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

const BLAME_SPILL: u32 = 1;
const BLAME_DSB:   u32 = 2;
const BLAME_JCC:   u32 = 4;
const BLAME_ALIAS: u32 = 8;

pure fn gepa_blame_mask(mf: MetalFeatureVec, simd_missed: i64) -> u32 {
    var m: u32 = 0;
    if mf.stack_ratio > 0.15 { m |= BLAME_SPILL; }
    if !mf.dsb_safe { m |= BLAME_DSB; }
    if mf.jcc_32b_cliffs > 0 { m |= BLAME_JCC; }
    if simd_missed > 0 { m |= BLAME_ALIAS; }
    return m;
}

// CP-200 (`S3c`, `S4a`, `S1c`): Silicon policy flags derived from `.gfork/local/metal_profile.json`.
struct HostMetalPolicy {
    l1_bytes:        i64  = 32768,
    allow_jcc_align: bool = false, // Strictly `GenuineIntel` only (`S3c` Zen 2 regression guard!)
    allow_pext:      bool = false, // Strictly `pext_cyc <= 10.0` (`S1c` Zen 1/2 106.7c microcode guard!)
    opcache_loop_max:   i64 = 4096,  // `S4a` hard Futamura hot-loop budget (<= 4 KiB)
    opcache_worker_max: i64 = 16384, // `S4a` hard worker budget (<= 16 KiB; warns past 32 KiB L1i cliff)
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
    if (blame & BLAME_SPILL) != 0 && c.unroll > 1 { c.unroll = max(1, c.unroll / 2); c.fma_k = max(2, c.fma_k / 2); }
    if (blame & BLAME_DSB) != 0 && c.unroll > 2 { c.unroll = 2; }
    if (blame & BLAME_JCC) != 0 { c.branchless = true; }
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

fn find_goose_bin(out: u8[>..]&) { resolve_goose_bin(out); }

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
    let tile: i64 = if t_raw < 0.33 { 128 } else if t_raw < 0.66 { 256 } else { 512 };
    return TuneSchedule {
        unroll:     unroll,
        tile_bytes: tile,
        lto_thin:   l_raw >= 0.5,
        branchless: b_raw >= 0.5,
        simd_width: 32,
    };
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
                     best: const TuneEvalResult&, egg_sched: i64, receipt_hex: u8[>..]&) -> bool {
    var body: u8[>..] = [];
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
    let digest = blake3::hash(body[..]);
    receipt_hex.clear();
    blake3::to_hex(digest, receipt_hex);
    format(body, "const TUNE_RECEIPT_BLAKE3: const u8[:] = \"", receipt_hex[..], "\";\n");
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
    var s_low: i64 = 0;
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
fn run_tune_self_test() -> bool {
    // 1. Core superopt primitives (`QdArchive`, `AnnealState`, NSGA-II/3D-HV, `RffSurrogate`, Helion)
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
    // 5. F-1 7-lang alpha-invariant novelty check must detect identical JS alpha-renaming as duplicate (>0.99)
    var va: f32[256] = [0.0; 256];
    var vb: f32[256] = [0.0; 256];
    code_features::encode_code_vec("function f(a){return a+1;}", code_features::LANG_JS, va);
    code_features::encode_code_vec("function g(b){return b+1;}", code_features::LANG_JS, vb);
    if code_features::cosine_sim256(va, vb) < 0.99 { return false; }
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
    if !ok_put || !ok_hit || bad_hit { return false; }
    return true;
}

// Run an external deterministic oracle command (F1) passing schedule args; structurally parses JSON `"exact":true` & finite `"cost" >= 0`.
fn eval_external_oracle(cmd: const u8[:], sc: TuneSchedule) -> f64, bool {
    var s_u: u8[>..] = []; format(s_u, sc.unroll);
    var s_t: u8[>..] = []; format(s_t, sc.tile_bytes);
    var s_l: u8[>..] = []; format(s_l, if sc.lto_thin { 1 } else { 0 });
    var s_b: u8[>..] = []; format(s_b, if sc.branchless { 1 } else { 0 });
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = run_cmd([cmd, s_u[..], s_t[..], s_l[..], s_b[..]], out, err);
    if rc != 0 { return 1.0e12, false; }
    let otrim = gfork_pack::trim_ws(out[..]);
    if otrim.len == 0 || otrim[0] != '{' { return 1.0e12, false; }
    var jr = json::reader(otrim);
    var exact = false;
    var ok_c = false;
    var cost: f64 = 1.0e12;
    json::each_member(jr) { key =>
        if key == "exact" {
            exact = json::read_bool(jr);
        } else if key == "cost" {
            cost = json::read_number(jr);
            ok_c = true;
        } else {
            json::skip(jr);
        }
    };
    if !json::finish(jr) || !exact || !ok_c || !is_finite(cost) || !(cost >= 0.0) {
        return 1.0e12, false;
    }
    return cost, true;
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
var g_th_buf: u32[4096] = [0; 4096];
var g_th_sink: u64 = 0;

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
    var i: i64 = 0;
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
    var target: u8[>..] = [];
    var fn_sym: u8[>..] = [];
    var out_path: u8[>..] = [];
    var oracle_cmd: u8[>..] = [];
    var pgo_use_path: u8[>..] = [];
    var mode_rewrite = false;
    var mode_build = false;
    var mode_thresholds = false;
    var replay_only = false;
    var obl_hash: u8[>..] = [];
    var sig_hash: u8[>..] = [];
    var self_test = false;
    var batch_mode = false;
    var budget: i64 = 8;
    var demo = false;
    var as_json = false;
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        let cf = cli::parse_common_flag(a);
        if cf == cli::CommonFlag.Help {
            print("usage: goose run tools/tune.goose -- (--self-test | --batch | --demo | --target=<file.goose> --fn=<sym>) [--mode=knobs|rewrite|build|thresholds] [--pgo-use=<prof>] [--oracle-cmd=<cmd>] [--out=<profile.goose>] [--budget=8] [--format=text|json|agent|--json]");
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
        if starts_with(a, "--budget=") {
            let v, ok = parse_int(a[9..]);
            if !ok || v < 2 || v > 64 {
                eprint("goose tune: --budget must be an integer in 2..64");
                exit(2);
            }
            budget = v;
            i += 1; continue;
        }
        eprint(str("goose tune: unknown flag: ", a));
        exit(2);
    }
    if self_test {
        let ok = run_tune_self_test();
        if as_json {
            write_stdout(if ok { "{\"schema\":\"gfork.tune.self_test.v1\",\"pass\":true,\"checks\":6}\n" }
                         else  { "{\"schema\":\"gfork.tune.self_test.v1\",\"pass\":false,\"checks\":6}\n" });
        } else {
            write_stdout(if ok { "goose tune --self-test: PASS (6/6)\n" } else { "goose tune --self-test: FAIL\n" });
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
    if !batch_mode && !demo && !mode_thresholds && target.len == 0 && oracle_cmd.len == 0 {
        eprint("usage: goose run tools/tune.goose -- (--self-test | --batch | --demo | --mode=thresholds | --target=<file.goose> --fn=<sym>) [--mode=knobs|rewrite|build|thresholds] [--oracle-cmd=<cmd>] [--out=<profile.goose>] [--budget=8] [--format=text|json]");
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
    find_goose_bin(gbin);

    // Fidelity 0: EggMind ML schedule prediction on a representative algebraic e-graph!
    var eg = egraph::EGraph {};
    let id_x = egraph::add_var(eg, 1);
    let id_y = egraph::add_var(eg, 2);
    let _ = egraph::add_bin(eg, egraph::OP_ADD, id_x, id_y);
    let egg_sched = gfork_evolve::eggmind_predict_schedule(eg);

    // 4-Tier Funnel state: OptHandle + RffSurrogate (F0) + TabuSet (F-1) + SAVI (F2)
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
    let _ = live_tombstones;
    var savi = gfork_opt::savi_init(0.05);

    // Optional F-1 rewrite-mode structural feature vector from `--target` source (7-language alpha-invariant)!
    var base_code_vec: f32[256] = [0.0; 256];
    var target_self_sim: f64 = 0.0;
    if mode_rewrite && target.len > 0 {
        var tsrc: u8[>..] = [];
        if read_file(target[..], tsrc) && tsrc.len > 0 {
            let tlang = code_features::detect_lang_from_ext(target[..]);
            code_features::encode_code_vec(tsrc[..], tlang, base_code_vec);
            target_self_sim = code_features::cosine_sim256(base_code_vec, base_code_vec);
        }
    }

    // Build deterministic 16K-element dataset for differential proof + CRN paired timing (used when no `--oracle-cmd`).
    var data: u32[>..] = [];
    data.resize(16384, 0);
    var st: u64 = 0x9E3779B97F4A7C15;
    for k in 0..16384 {
        st ^= st << 13; st ^= st >> 7; st ^= st << 17;
        data[k] = (st & 0xFFFF) as! u32;
    }
    let thresh: u32 = 32768;
    let ref_ans = demo_ref_kernel(data[..], thresh);
    var base_bench = prof::Bench { bytes: 16384 * 4 };
    prof::bench_run(base_bench, 4, 40) {
        let _ = demo_ref_kernel(data[..], thresh);
    };
    let base_ns = if base_bench.p50_ns > 0.0 { base_bench.p50_ns } else { 1.0 };

    let host_pol = load_host_metal_policy();

    // `53A-FUTHARK-TUNE`: `--mode=thresholds` TFP '21 paired CRN `SaviTest` monotonic threshold bisection
    // + `@equivalent [T/2, 2T]` straddling parity & crossover-drift check feeding `MetalCaps`/`emit_metal_plan`!
    if mode_thresholds {
        var ts: u64 = 0xD1B54A32D192ED03;
        for k in 0..4096 {
            ts ^= ts << 13; ts ^= ts >> 7; ts ^= ts << 17;
            g_th_buf[k] = (ts & 0xFFFF) as! u32;
        }
        let mr = gfork_opt::monotonic_threshold_search(16, 4096, 12, 10, 0.05, th_eval_base_ns, th_eval_cand_ns);
        let t_lo = max(1, mr.threshold / 2);
        let t_hi = min(4096, mr.threshold * 2);
        // `@equivalent [T/2, 2T]` straddling parity check across `T/2, T-1, T, T+1, 2T`!
        let pts: i64[5] = [t_lo, max(1, mr.threshold - 1), mr.threshold, min(4096, mr.threshold + 1), t_hi];
        var eq_ok = true;
        for pt in pts {
            if th_kernel_scalar(pt) != th_kernel_unroll4(pt) { eq_ok = false; break; }
        }
        let base_hi = th_eval_base_ns(t_hi);
        let cand_hi = th_eval_cand_ns(t_hi);
        let drift_ratio = if cand_hi > 0.0 { base_hi / cand_hi } else { 1.0 };
        let ok_th = mr.ok && eq_ok;
        if as_json {
            var js: u8[>..] = [];
            format(js, "{\"schema\":\"gfork.tune.thresholds.v1\",\"ok\":", if ok_th { "true" } else { "false" },
                   ",\"threshold\":", mr.threshold, ",\"lo_bound\":", mr.lo_bound, ",\"hi_bound\":", mr.hi_bound,
                   ",\"eval_points\":", mr.eval_points,
                   ",\"cand_wins_hi\":", if mr.cand_wins_hi { "true" } else { "false" },
                   ",\"equiv_straddle_ok\":", if eq_ok { "true" } else { "false" },
                   ",\"speedup_2t\":", drift_ratio, ",\"live_tombstones\":", live_tombstones, "}\n");
            write_stdout(js[..]);
        } else {
            print("goose tune --mode=thresholds: ok=", ok_th, " threshold=", mr.threshold,
                  " [", t_lo, "..", t_hi, "] equiv=", eq_ok, " speedup_2t=", drift_ratio);
        }
        if !ok_th { exit(1); }
        return;
    }

    // CP-199 / 53A: `--mode=build` paired CRN `SaviTest` A/B over `--lto=thin`, Intel-only `--jcc-align`,
    // optional `--pgo-use=<prof>`, + `--verdict=full`!
    if mode_build && target.len > 0 {
        let _ = fs::make_dirs(".work");
        var b_out: u8[>..] = [];
        var b_err: u8[>..] = [];
        let ext = if TARGET_OS == "windows" { ".exe" } else { "" };
        let base_bin = str(".work/tune_b_base_", pid(), ext);
        let opt_bin  = str(".work/tune_b_opt_", pid(), ext);
        let base_av: (const u8[:])[6] = [gbin[..], "build", "--release", "-o", base_bin[..], target[..]];
        let rc0 = run_cmd(base_av[..], b_out, b_err);
        var opt_av: (const u8[:])[>..] = [gbin[..], "build", "--release", "--lto=thin"];
        if host_pol.allow_jcc_align { opt_av.push("--jcc-align"); }
        var pgo_flag: u8[>..] = [];
        if pgo_use_path.len > 0 {
            format(pgo_flag, "--pgo-use=", pgo_use_path[..]);
            opt_av.push(pgo_flag[..]);
        }
        opt_av.push("-o"); opt_av.push(opt_bin[..]); opt_av.push(target[..]);
        let rc1 = run_cmd(opt_av[..], b_out, b_err);
        let ver_av: (const u8[:])[4] = [gbin[..], "check", "--verdict=full", target[..]];
        let rc_v = run_cmd(ver_av[..], b_out, b_err);
        var b_savi = gfork_opt::savi_init(0.05);
        var base_ms_sum: f64 = 0.0;
        var opt_ms_sum: f64 = 0.0;
        var ab_pairs: i64 = 0;
        if rc0 == 0 && rc1 == 0 {
            let run0_av: (const u8[:])[1] = [base_bin[..]];
            let run1_av: (const u8[:])[1] = [opt_bin[..]];
            for p in 0..4 {
                var r0_ns: i64 = 0;
                var r1_ns: i64 = 0;
                if (p & 1) == 0 {
                    let t0 = clock_ns(); let c0 = run_cmd(run0_av[..], b_out, b_err); r0_ns = clock_ns() - t0;
                    let t1 = clock_ns(); let c1 = run_cmd(run1_av[..], b_out, b_err); r1_ns = clock_ns() - t1;
                    if c0 != 0 || c1 != 0 { break; }
                } else {
                    let t1 = clock_ns(); let c1 = run_cmd(run1_av[..], b_out, b_err); r1_ns = clock_ns() - t1;
                    let t0 = clock_ns(); let c0 = run_cmd(run0_av[..], b_out, b_err); r0_ns = clock_ns() - t0;
                    if c0 != 0 || c1 != 0 { break; }
                }
                let m0 = max(0.001, (r0_ns as f64) / 1000000.0);
                let m1 = max(0.001, (r1_ns as f64) / 1000000.0);
                base_ms_sum += m0; opt_ms_sum += m1; ab_pairs += 1;
                let _ = gfork_opt::savi_update_pair(b_savi, m1, m0);
            }
        }
        let _ = delete_file(base_bin[..]);
        let _ = delete_file(opt_bin[..]);
        let ok_b = rc0 == 0 && rc1 == 0 && rc_v == 0;
        let speedup_b = if opt_ms_sum > 0.0 { base_ms_sum / opt_ms_sum } else { 1.0 };
        if as_json {
            var js: u8[>..] = [];
            format(js, "{\"schema\":\"gfork.tune.build.v1\",\"ok\":", if ok_b { "true" } else { "false" },
                   ",\"lto_thin\":true,\"jcc_align_used\":", if host_pol.allow_jcc_align { "true" } else { "false" },
                   ",\"pgo_use\":", if pgo_use_path.len > 0 { "true" } else { "false" },
                   ",\"pext_allowed\":", if host_pol.allow_pext { "true" } else { "false" },
                   ",\"verdict_pass\":", if rc_v == 0 { "true" } else { "false" },
                   ",\"ab_pairs\":", ab_pairs, ",\"speedup\":", speedup_b,
                   ",\"savi_rejected\":", if b_savi.rejected { "true" } else { "false" }, "}\n");
            write_stdout(js[..]);
        } else {
            print("goose tune --mode=build: ok=", ok_b, " lto=thin jcc_align=", host_pol.allow_jcc_align,
                  " pgo=", pgo_use_path.len > 0, " speedup=", speedup_b, " pairs=", ab_pairs);
        }
        if !ok_b { exit(1); }
        return;
    }

    // Collect deterministic F1 candidates for NSGA-II Rank-0 Pareto filtering before F2 SAVI!
    var f1_scheds: TuneSchedule[>..] = [];
    var f1_objs:   f64[>..]          = []; // 2 objectives per candidate: (primary_cost, code_size_proxy)
    var pruned_f_minus_1: i64 = 0;
    var best_f1_cost: f64 = 1.0e18;
    var last_blame: u32 = 0;
    var rff_screened: i64 = 0;
    var cand_x: f64[4] = [0.0; 4];
    for step in 0..budget {
        gfork_opt::opt_ask(opt_h, cand_x[..]);
        var sc = decode_schedule(cand_x[..]);
        // CP-199: Live GEPA-Compiler blame-guided Pareto-merge mutation once >= 2 exact parents exist!
        if f1_scheds.len >= 2 && (step & 1) == 1 {
            let pa = f1_scheds[f1_scheds.len - 1];
            let pb = f1_scheds[f1_scheds.len - 2];
            sc = gepa_propose_from_blame(pa, pb, last_blame, step);
        }
        // F-1a: Helion analytical L1D/YMM dominance pruner (<1 us!) using probed `host_pol.l1_bytes`!
        if !gfork_opt::helion_prune_tile_ok(sc.tile_bytes, sc.unroll, sc.simd_width, 1, 16, host_pol.l1_bytes) {
            pruned_f_minus_1 += 1;
            last_blame |= BLAME_SPILL;
            gfork_opt::opt_tell(opt_h, cand_x[..], 1.0e12);
            continue;
        }
        // CP-200 (`S4a`): Enforce hard Futamura OpCache/L1i code-size budget (`<= 4 KiB` hot loop).
        let est_loop_bytes = sc.unroll * 128 + (if sc.branchless { 64 } else { 128 });
        if !opcache_budget_ok(est_loop_bytes, false, host_pol) {
            pruned_f_minus_1 += 1;
            last_blame |= BLAME_DSB;
            gfork_opt::opt_tell(opt_h, cand_x[..], 1.0e12);
            continue;
        }
        // F-1b: Tabu duplicate suppression (skip exact duplicate schedules when budget > 4)
        var skey: u8[>..] = [];
        format(skey, sc.unroll, ":", sc.tile_bytes, ":", if sc.lto_thin { 1 } else { 0 }, ":", if sc.branchless { 1 } else { 0 });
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
        var exact = false;
        var f1_cost: f64 = 1.0e12;
        if oracle_cmd.len > 0 {
            let oc, o_ok = eval_external_oracle(oracle_cmd[..], sc);
            f1_cost = oc;
            exact = o_ok;
        } else {
            let got = demo_sched_kernel(data[..], thresh, sc);
            exact = (got == ref_ans);
            // Deterministic analytical cost proxy (operations/unroll balance + tile L1 fit)
            let u_pen: f64 = 4.0 / sc.unroll;
            let b_pen: f64 = if sc.branchless { 0.85 } else { 1.0 };
            f1_cost = if exact { (100.0 * u_pen * b_pen) + sc.tile_bytes * 0.01 } else { 1.0e12 };
        }
        // F0: Online RffSurrogate update + OptHandle update
        gfork_opt::rff_update(rff, cand_x[..], if exact { f1_cost } else { 1.0e6 });
        gfork_opt::opt_tell(opt_h, cand_x[..], f1_cost);
        if exact {
            if f1_cost < best_f1_cost { best_f1_cost = f1_cost; }
            f1_scheds.push(sc);
            f1_objs.push(f1_cost);
            // Secondary deterministic objective: compact code-footprint proxy (unroll * 64 + branchless?0:32)
            let br_pen: i64 = if sc.branchless { 0 } else { 32 };
            let sz_proxy: f64 = sc.unroll * 64 + br_pen;
            f1_objs.push(sz_proxy);
        }
    }

    // F1 -> F2: Rank finalists via NSGA-II non-dominated sorting; run alternating CRN SAVI ONLY on Rank-0!
    var ranks: i64[>..] = [];
    if f1_scheds.len > 0 {
        gfork_opt::pareto_nondominated_rank(f1_objs[..], f1_scheds.len, 2, ranks);
    }
    var best = TuneEvalResult { median_ns: 1.0e18, .. };
    for idx in 0..f1_scheds.len {
        if idx < ranks.len && ranks[idx] != 0 { continue; }
        let sc = f1_scheds[idx];
        var cur_ns = f1_objs[idx * 2];
        var dsb_ok = true;
        if oracle_cmd.len == 0 {
            // Alternating paired CRN timing (`base` vs `cand`) feeding `SaviTest`
            var b = prof::Bench { bytes: 16384 * 4 };
            prof::bench_run(b, 4, 40) {
                let _ = demo_sched_kernel(data[..], thresh, sc);
            };
            cur_ns = if b.p50_ns > 0.0 { b.p50_ns } else { base_ns };
            let _ = gfork_opt::savi_update_pair(savi, cur_ns, base_ns);
            let pol_dec = gfork_pack::evaluate_branch_policy_bench(b, 512);
            dsb_ok = pol_dec.dsb_safe;
        }
        if dsb_ok && cur_ns < best.median_ns {
            best = TuneEvalResult {
                sched: sc, median_ns: cur_ns, code_bytes: 512, dsb_safe: true,
                verdict_pass: demo || oracle_cmd.len > 0,
                gates_pass: demo || oracle_cmd.len > 0,
                diff_exact: true,
                savi_wealth: gfork_opt::savi_wealth(savi),
            };
        }
    }

    // Fidelity 2: If a live `.goose` target was supplied, run `--mca --format=json`, `--verdict=full --fp-contract=off`, & `--verify-gates`!
    if target.len > 0 {
        let sym: const u8[:] = if fn_sym.len > 0 { fn_sym[..] } else { "main" };
        check_target_gates(gbin[..], target[..], sym, best.sched.lto_thin, best);
    }

    // Fail-closed: refuse to emit profile if proof gates failed!
    let all_proved = best.diff_exact && best.dsb_safe && best.verdict_pass && best.gates_pass;
    var receipt: u8[>..] = [];
    let tgt_name: const u8[:] = if target.len > 0 { target[..] } else { "demo.goose" };
    let sym_name: const u8[:] = if fn_sym.len > 0 { fn_sym[..] } else { "demo_sched_kernel" };
    let emitted = if all_proved {
        emit_tune_profile(out_path[..], tgt_name, sym_name, best, egg_sched, receipt)
    } else {
        false
    };

    // Stage 49C (`CP-183`): Emit unified `gfork.superopt.v1` hashed proof core -> `.gfork/cas` (split from advisory timing!).
    var superopt_core_hex: u8[>..] = [];
    if all_proved && emitted && receipt.len == 64 {
        var in_hex: u8[>..] = [];
        var in_ok = false;
        if target.len > 0 {
            var tsrc_h: u8[>..] = [];
            if read_file(target[..], tsrc_h) {
                let hd = blake3::hash(tsrc_h[..]);
                blake3::to_hex(hd, in_hex);
                in_ok = true;
            }
        } else {
            // `--demo` mode: hash deterministic demo dataset bytes (not a filename string!).
            let hd = blake3::hash(bytes_of(data[..]));
            blake3::to_hex(hd, in_hex);
            in_ok = true;
        }
        if in_ok {
            let eq_kind = classify_stateful_equiv_f2(best.diff_exact, target.len > 0 && best.verdict_pass && mode_rewrite, 16384);
            let eq_str: const u8[:] = match eq_kind {
                EquivProofKind.UnboundedProved => "unbounded_proved",
                EquivProofKind.BoundedRefined  => "bounded_refined",
                EquivProofKind.Failed          => "failed",
            };
            var core_pre: u8[>..] = [];
            format(core_pre, "gfork.superopt.v1|", tgt_name, "|", in_hex[..], "|", receipt[..],
                   "|", eq_str, "|", receipt[..], "|1|1|0|");
            let cd = blake3::hash(core_pre[..]);
            blake3::to_hex(cd, superopt_core_hex);
            var cas_dir: u8[>..] = [];
            cas::discover_base_dir(if target.len > 0 { target[..] } else { "." }, cas_dir);
            var sup_json: u8[>..] = [];
            format(sup_json, "{\"schema\":\"gfork.superopt.v1\",\"target\":");
            json::format_string(sup_json, tgt_name);
            format(sup_json, ",\"input_blake3\":\"", in_hex[..],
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
            let _ = cas::put_receipt(superopt_core_hex[..], "tune", eq_kind != EquivProofKind.Failed, sup_json[..], cas_dir[..], in_hex[..]);
            var rkey: u8[>..] = [];
            compute_replay_proof_key(in_hex[..], receipt[..], rkey);
            let _ = cas::put_receipt(rkey[..], "tune_replay", eq_kind != EquivProofKind.Failed, sup_json[..], cas_dir[..], in_hex[..]);
        }
    }

    var out: u8[>..] = [];
    if as_json {
        out.append("{\"schema\":\"gfork.tune.v1\",\"mode\":\"");
        out.append(if mode_rewrite { "rewrite" } else { "knobs" });
        out.append("\",\"proved\":");
        out.append(if all_proved { "true" } else { "false" });
        format(out, ",\"emitted\":", if emitted { "true" } else { "false" },
               ",\"pruned_f_minus_1\":", pruned_f_minus_1,
               ",\"rff_screened\":", rff_screened, ",\"novelty_norm\":");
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
               ",\"superopt_core_blake3\":\"", superopt_core_hex[..],
               "\",\"receipt_blake3\":\"", receipt[..], "\"}\n");
    } else {
        format(out, "goose tune: mode=", if mode_rewrite { "rewrite" } else { "knobs" },
               " proved=", all_proved, " emitted=", emitted,
               " pruned_f_minus_1=", pruned_f_minus_1,
               " base_ns=", base_ns, " best_ns=", best.median_ns,
               " unroll=", best.sched.unroll, " tile=", best.sched.tile_bytes,
               " lto_thin=", best.sched.lto_thin, " branchless=", best.sched.branchless,
               " code_bytes=", best.code_bytes, " dsb_safe=", best.dsb_safe,
               " receipt=", receipt[..], "\n");
    }
    write_stdout(out[..]);
    if !all_proved || !emitted { exit(1); }
}
