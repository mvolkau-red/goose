// Stage 36B Track 2: Bounded-Budget Compiler Regression Watchdog (`tools/regression_watchdog.goose`).
// Runs deterministic 6-oracle fuzz seeds under a strict monotonic wall-clock budget,
// delta-shrinks any failing reproducer (`ddmin` line minimization using the full 6-oracle check),
// deduplicates reports by BLAKE3-256 fingerprint across seeds and prior runs, emits `.goose` + `.json`
// repro bundles, and supports 1-command `--replay <seed> [--family <0..4>]`.
//
// Usage:
//   goose run tools/regression_watchdog.goose -- [--goose <exe>] [--budget-ms <ms>]
//       [--max-cases <N>] [--seed <u64>] [--family <0..4>] [--replay <seed>]
//       [--out-dir <dir>] [--selftest]
import std;
import os;
import proc;
import fs;
import blake3;
import json;
import sim;
import time;
import cas;
import cli;
import gfork_opt;

const FUZZER_PATH: const u8[:] = "test/compiler_laws_fuzz.goose";
const WATCHDOG_PATH: const u8[:] = "tools/regression_watchdog.goose";

fn parse_u64_arg(s: const u8[:]) -> u64, bool {
    var tmp: u8[>..] = [];
    tmp.append(s);
    return parse_uint(tmp[..], 10);
}

// Split source text into line byte ranges `[lo, hi)` (including trailing `\n` when present).
fn split_lines(src: const u8[:], starts: i64[>..]&, ends: i64[>..]&) {
    starts.clear();
    ends.clear();
    var pos: i64 = 0;
    while pos < src.len {
        let s = pos;
        while pos < src.len && src[pos] != '\n' { pos += 1; }
        if pos < src.len && src[pos] == '\n' { pos += 1; }
        starts.push(s);
        ends.push(pos);
    }
}

// Generic `ddmin` line-level delta shrinker delegating to `sim::shrink_ops_ddmin` (`CP-186a`).
fn delta_shrink<F>(src: const u8[:], out: u8[>..]&, clk: const time::SystemClock&,
                   t0: time::MonoNs, budget_ms: i64) -> i64 {
    var starts: i64[>..] = [];
    var ends: i64[>..] = [];
    split_lines(src, starts, ends);
    let n = starts.len;
    if n <= 1 {
        out.clear();
        out.append(src);
        return n;
    }
    var idxs: i64[>..] = [];
    for i in 0..n { idxs.push(i); }
    var kept_idxs: i64[>..] = [];
    var cand: u8[>..] = [];
    var steps: i64 = 0;
    let _ = sim::shrink_ops_ddmin(idxs[..], kept_idxs) { sub =>
        if steps >= 64 || (budget_ms > 0 && time::mono_elapsed_ms(time::clock_mono(clk), t0) >= budget_ms) {
            true
        } else {
            cand.clear();
            for li in sub { cand.append(src[starts[li]..ends[li]]); }
            steps += 1;
            !F(cand[..])
        }
    };
    out.clear();
    for li in kept_idxs { out.append(src[starts[li]..ends[li]]); }
    return kept_idxs.len;
}

// Evaluates a candidate program against ALL 6 soundness oracles by delegating to
// `test/compiler_laws_fuzz.goose --check-file` (zero oracle drift; catches Z3 prover bugs too).
// Preserves `last_reason_out` untouched when a shrink probe passes (so rejected drops never wipe it).
fn check_candidate_fails_6oracle(goose_s: const u8[:], work_dir: const u8[:], tag: const u8[:],
                                 src: const u8[:], last_reason_out: u8[>..]&) -> bool {
    var fp: u8[>..] = [];
    fs::join(fp, work_dir, str(tag, ".goose"));
    if !write_file(fp, src) { return false; }
    let fp_s: const u8[:] = fp;

    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run_args([goose_s, "run", FUZZER_PATH, "--", goose_s, "--check-file", fp_s], out, err);
    // Exit code 1 = genuine soundness divergence / Z3 verdict FAIL on a compilable candidate;
    // Exit code 3 = uniform syntax/type error (MUST return false so ddmin never collapses to `"}\n"`!).
    if rc == 1 {
        last_reason_out.clear();
        if err.len > 0 { last_reason_out.append(err[..]); }
        else { last_reason_out.append(out[..]); }
        return true;
    }
    return false;
}

// Strip auto-generated `// ... seed=<N>` header lines before hashing so identical bugs across
// different seeds always normalize to the exact same BLAKE3-256 fingerprint.
fn fingerprint_failure(kind: const u8[:], minimized: const u8[:], hex_out: u8[>..]&) {
    var payload: u8[>..] = [];
    payload.append(kind);
    payload.push('\n');
    var pos: i64 = 0;
    while pos < minimized.len {
        let s = pos;
        while pos < minimized.len && minimized[pos] != '\n' { pos += 1; }
        if pos < minimized.len && minimized[pos] == '\n' { pos += 1; }
        let line = minimized[s..pos];
        if line.len >= 2 && line[0] == '/' && line[1] == '/' && find_bytes(line, "seed=") >= 0 {
            continue;
        }
        payload.append(line);
    }
    hex_out.clear();
    blake3::hash_hex(payload[..], hex_out);
}

fn record_dedup_report(out_dir: const u8[:], seen_sigs: u8[>..]&, sig_hex: const u8[:],
                       seed: u64, fam: i64, reason: const u8[:], minimized: const u8[:]) -> bool {
    var key: u8[>..] = [];
    key.push('|');
    key.append(sig_hex);
    key.push('|');
    if find_bytes(seen_sigs[..], key[..]) >= 0 {
        return false; // Duplicate failure class already recorded in this run.
    }
    if !fs::make_dirs(out_dir) {
        eprint("watchdog: failed to create output directory ", out_dir);
        return false;
    }
    let short_sig = if sig_hex.len >= 16 { sig_hex[0..16] } else { sig_hex };

    var jpath: u8[>..] = [];
    fs::join(jpath, out_dir, str("bug_", short_sig, ".json"));
    if file_exists(jpath) {
        seen_sigs.append(key[..]);
        return false; // Duplicate already recorded in a prior run in `out_dir`.
    }

    var gpath: u8[>..] = [];
    fs::join(gpath, out_dir, str("bug_", short_sig, ".goose"));
    if !write_file(gpath, minimized) {
        eprint("watchdog: failed to write reproducer ", gpath);
        return false;
    }

    var j: u8[>..] = [];
    j.append("{\"blake3\":");
    json::format_string(j, sig_hex);
    format(j, ",\"seed\":", seed, ",\"family\":", fam, ",\"replay\":");
    json::format_string(j, str("goose run tools/regression_watchdog.goose -- --replay ", seed, " --family ", fam)[..]);
    j.append(",\"reason\":");
    json::format_string(j, reason);
    j.append(",\"reproducer\":");
    json::format_string(j, gpath[..]);
    j.append("}\n");
    if !write_file(jpath, j) {
        eprint("watchdog: failed to write metadata ", jpath);
        return false;
    }
    seen_sigs.append(key[..]);
    return true;
}

// Self-test: verifies `ddmin` delta-shrinking, BLAKE3 dedup (incl. seed-header normalization &
// cross-run disk dedup), live 6-oracle clean + failing probes (incl. Z3 Oracle 6!), and `--replay` on Family 1.
fn run_selftest(goose_s: const u8[:]) -> i64 {
    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var work: u8[>..] = [];
    fs::join(work, td, str("goose_watchdog_st_", pid()));
    let _ = fs::remove_tree(work);
    assert(fs::make_dirs(work));
    defer { let _ = fs::remove_tree(work); }

    let clk = time::system_clock();
    let t0 = time::clock_mono(clk);

    // 1. Verify `ddmin` delta-shrinking collapses a 12-line noisy program to the 1 trigger line.
    let noisy = "// Family 1 seed=101\n// header 2\nlet a = 1;\nlet b = 2;\nlet c = 3;\n// TRIGGER_FAULT\nlet d = 4;\nlet e = 5;\nlet f = 6;\nlet g = 7;\nlet h = 8;\nlet z = 9;\n";
    var shrunk: u8[>..] = [];
    let kept = delta_shrink(noisy, shrunk, clk, t0, 5000) { cand => find_bytes(cand, "TRIGGER_FAULT") >= 0 };
    assert(kept == 1 && shrunk == "// TRIGGER_FAULT\n");

    // 2. Verify BLAKE3-256 deduplication across different seed headers + cross-run disk dedup.
    var seen: u8[>..] = [];
    var sig1: u8[>..] = [];
    var sig2: u8[>..] = [];
    fingerprint_failure("fam1", "// Family 1 seed=101\n// TRIGGER_FAULT\n", sig1);
    fingerprint_failure("fam1", "// Family 1 seed=999\n// TRIGGER_FAULT\n", sig2);
    assert(sig1.len == 64 && sig1 == sig2);
    var bdir: u8[>..] = [];
    fs::join(bdir, work, "nested/bugs");
    let r1 = record_dedup_report(bdir, seen, sig1[..], 101, 1, "synthetic_mismatch", shrunk[..]);
    let r2 = record_dedup_report(bdir, seen, sig2[..], 202, 1, "synthetic_mismatch", shrunk[..]);
    assert(r1 && !r2);
    var fresh_seen: u8[>..] = [];
    let r3 = record_dedup_report(bdir, fresh_seen, sig1[..], 303, 1, "synthetic_mismatch", shrunk[..]);
    assert(!r3); // Cross-run dedup via existing `.json` file.
    var jpath: u8[>..] = [];
    fs::join(jpath, bdir, str("bug_", sig1[0..16], ".json"));
    var jbody: u8[>..] = [];
    assert(read_file(jpath, jbody));
    assert(find_bytes(jbody[..], "\"seed\":101") >= 0 &&
           find_bytes(jbody[..], "\"family\":1") >= 0 &&
           find_bytes(jbody[..], "--replay 101 --family 1") >= 0);

    // 3. Verify live 6-oracle probe: 0 FP on clean program, rejects ill-formed `"}\n"` syntax error,
    //    AND catches a genuine Z3 Oracle-6 failure on a compilable program!
    var reason: u8[>..] = [];
    let clean_src = "pure fn id(x: i64) -> i64 requires x >= 0 ensures result == x { return x; }\nfn main() { print(id(42)); }\n";
    assert(!check_candidate_fails_6oracle(goose_s, work, "clean_probe", clean_src, reason));
    assert(!check_candidate_fails_6oracle(goose_s, work, "syntax_err_probe", "}\n", reason));

    let z3_fail_src = "import os;\nfn bad() -> i64 ensures result != 0 { return time_ns(); }\nfn main() { let _ = bad(); print(11); }\n";
    // Runtime passes deterministically (`time_ns() != 0` -> `11`), while Z3 Oracle 6 marks `ensures` kept (`z3_rc=1`)!
    assert(check_candidate_fails_6oracle(goose_s, work, "z3_fail_probe", z3_fail_src, reason));
    assert(find_bytes(reason[..], "z3_rc=1") >= 0);

    // 4. Verify watchdog's own `--replay` branch on Family 1 (guards against Family-0-only regression!).
    var ro: u8[>..] = [];
    var re: u8[>..] = [];
    let rc_rep = proc::run_args([goose_s, "run", WATCHDOG_PATH, "--",
                                 "--goose", goose_s, "--replay", "20269135", "--family", "1"], ro, re);
    assert(rc_rep == 0 && find_bytes(ro[..], "6oracle_fam1_seed_20269135") >= 0);

    // 5. `53C-RELATIONAL-TVAL`: Verify honest `--audit-hygiene` `"ok":false` without `--fail-on-orphan` + Exp3Hedge arm shift!
    var h_root: u8[>..] = [];
    fs::join(h_root, work, "hyg_orphan");
    var h_test: u8[>..] = [];
    fs::join(h_test, h_root[..], "test");
    assert(fs::make_dirs(h_test[..]));
    var h_ph: u8[>..] = [];
    fs::join(h_ph, h_test[..], "phase99z_orphan_verify.goose");
    assert(write_file(h_ph[..], "fn main() {}\n"));
    var ho: u8[>..] = []; var he: u8[>..] = [];
    let rc_hyg = proc::run_args([goose_s, "run", WATCHDOG_PATH, "--",
                                 "--audit-hygiene", "--repo-root", h_root[..], "--format=json"], ho, he);
    assert(rc_hyg == 0 && find_bytes(ho[..], "\"ok\":false") >= 0 && find_bytes(ho[..], "\"orphan_phase_tests\":1") >= 0);

    var camp = gfork_opt::FalsifyCampaign {};
    gfork_opt::falsify_campaign_init(camp, 8, 2, 2, 8, 7);
    let p_before = camp.arm_probs[3];
    let dg: f64[2] = [0.5, 0.5];
    let _ = gfork_opt::falsify_campaign_rank_arm(camp, 3, 1.0, dg[..], dg[..], -1.0, 42);
    assert(camp.arm_probs[3] > p_before);

    print("regression_watchdog --selftest: PASS (ddmin 12->1, BLAKE3+disk dedup, 6-oracle clean/syntax/Z3, Family 1 --replay, honest-hygiene, Exp3Hedge)");
    return 0;
}

// Stage 37C-Perf-2 Wave 1: Parse `; [goose asm summary] insns=N simd=N cmov=N stack_mem=N traps=N`
// and enforce CI codegen summary gates (`traps <= max_traps`, `stack_mem <= max_stack`).
struct AsmSummary {
    insns:     i64  = 0,
    simd_ops:  i64  = 0,
    cmov:      i64  = 0,
    stack_mem: i64  = 0,
    traps:     i64  = 0,
    ok:        bool = false,
}

fn parse_kv_i64(line: const u8[:], key: const u8[:]) -> i64, bool {
    let idx = find_bytes(line, key);
    if idx < 0 { return 0, false; }
    let p = idx + key.len;
    var end = p;
    while end < line.len && line[end] >= '0' && line[end] <= '9' { end += 1; }
    if end == p { return 0, false; }
    return parse_int(line[p..end]);
}

fn parse_asm_summary(out: const u8[:]) -> AsmSummary {
    let tag = "[goose asm summary]";
    let idx = find_bytes(out, tag);
    if idx < 0 { return AsmSummary {}; }
    let tail = out[idx..];
    let ins, ok1 = parse_kv_i64(tail, "insns=");
    let smd, ok2 = parse_kv_i64(tail, "simd=");
    let cmv, ok3 = parse_kv_i64(tail, "cmov=");
    let stk, ok4 = parse_kv_i64(tail, "stack_mem=");
    let trp, ok5 = parse_kv_i64(tail, "traps=");
    if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 { return AsmSummary {}; }
    return AsmSummary { insns: ins, simd_ops: smd, cmov: cmv, stack_mem: stk, traps: trp, ok: true };
}

fn run_asm_gate(goose_s: const u8[:], file_s: const u8[:], fn_s: const u8[:],
                max_traps: i64, max_stack: i64, min_simd: i64, quiet: bool = false) -> i64 {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run_args([goose_s, "asm", "--cpu=native", file_s, fn_s], out, err);
    if rc != 0 {
        eprint("watchdog asm-gate: goose asm failed (rc=", rc, ") for ", file_s, " ", fn_s, ": ", err);
        return 1;
    }
    let s = parse_asm_summary(out[..]);
    if !s.ok {
        eprint("watchdog asm-gate: missing `[goose asm summary]` for ", file_s, " ", fn_s);
        return 1;
    }
    let traps_ok = max_traps < 0 || s.traps <= max_traps;
    let stack_ok = max_stack < 0 || s.stack_mem <= max_stack;
    let simd_ok  = min_simd <= 0 || s.simd_ops >= min_simd;
    if !traps_ok || !stack_ok || !simd_ok {
        eprint("watchdog asm-gate FAIL ", fn_s, ": insns=", s.insns, " simd=", s.simd_ops,
               " (min=", min_simd, ") stack_mem=", s.stack_mem, " (max=", max_stack,
               ") traps=", s.traps, " (max=", max_traps, ")");
        return 1;
    }
    if !quiet {
        print("watchdog asm-gate PASS ", fn_s, ": insns=", s.insns, " simd=", s.simd_ops,
              " cmov=", s.cmov, " stack_mem=", s.stack_mem, " traps=", s.traps);
    }
    return 0;
}

pure fn ascii_upper_byte(b: u8) -> u8 {
    return if b >= 'a' && b <= 'z' { b - 32 } else { b };
}

fn ascii_upper_copy(src: const u8[:], out: u8[>..]&) {
    out.clear();
    for b in src { out.push(ascii_upper_byte(b)); }
}

pure fn trim_ascii_slice(s: const u8[:]) -> const u8[:] {
    var lo: i64 = 0;
    var hi = s.len;
    while lo < hi && (s[lo] == ' ' || s[lo] == '\t' || s[lo] == '`') { lo += 1; }
    while hi > lo && (s[hi - 1] == ' ' || s[hi - 1] == '\t' || s[hi - 1] == '`') { hi -= 1; }
    return s[lo..hi];
}

// Track 39B-F*: SILENT-WRONG / VACUOUS-ASSURANCE red-proof ledger closure gate (`--check-ledger <path>`).
// Parses `|`-delimited markdown table rows mentioning `SILENT-WRONG` or `VACUOUS-ASSURANCE` (case-insensitive):
//   - Fails closed if `entries == 0` (empty/malformed ledger never vacuously passes!).
//   - Fails closed if ANY entry lacks an exact `CLOSED` status cell or has an `OPEN` status cell.
//   - Fails closed if ANY `CLOSED` entry lacks `red_proof=<existing_file>` on disk.
//   - Emits deterministic BLAKE3 hex digest of the verified ledger file.
fn check_ledger_file(path: const u8[:]) -> i64 {
    let raw, ok = read_file(path);
    if !ok {
        eprint("watchdog check-ledger FAIL: cannot read ", path);
        return 1;
    }
    var entries: i64 = 0;
    var open_cnt: i64 = 0;
    var bad_proof: i64 = 0;
    var uline: u8[>..] = [];
    var ucell: u8[>..] = [];
    var i: i64 = 0;
    while i < raw.len {
        var eol = i;
        while eol < raw.len && raw[eol] != '\n' { eol += 1; }
        var end = eol;
        if end > i && raw[end - 1] == '\r' { end -= 1; }
        let line = raw[i..end];
        if find_bytes(line, "|") >= 0 {
            ascii_upper_copy(line, uline);
            let is_sw = find_bytes(uline[..], "SILENT-WRONG") >= 0;
            let is_va = find_bytes(uline[..], "VACUOUS-ASSURANCE") >= 0;
            if is_sw || is_va {
                entries += 1;
                var has_closed_cell = false;
                var has_open_cell = false;
                var p: i64 = 0;
                while p < line.len {
                    var q = p;
                    while q < line.len && line[q] != '|' { q += 1; }
                    let cell = trim_ascii_slice(line[p..q]);
                    ascii_upper_copy(cell, ucell);
                    if ucell[..] == "CLOSED" { has_closed_cell = true; }
                    else if ucell[..] == "OPEN" { has_open_cell = true; }
                    p = if q < line.len { q + 1 } else { line.len };
                }
                if has_open_cell || !has_closed_cell {
                    open_cnt += 1;
                    eprint("watchdog check-ledger FAIL: unclosed entry: ", line);
                } else {
                    let rp = find_bytes(line, "red_proof=");
                    if rp < 0 {
                        bad_proof += 1;
                        eprint("watchdog check-ledger FAIL: CLOSED entry missing red_proof=: ", line);
                    } else {
                        let pstart = rp + 10;
                        var pend = pstart;
                        while pend < line.len && line[pend] != ' ' && line[pend] != '\t' &&
                              line[pend] != '|' && line[pend] != ',' && line[pend] != ')' &&
                              line[pend] != ']' && line[pend] != '`' && line[pend] != '"' {
                            pend += 1;
                        }
                        let proof_path = line[pstart..pend];
                        if proof_path.len == 0 || !file_exists(proof_path) {
                            bad_proof += 1;
                            eprint("watchdog check-ledger FAIL: missing red_proof file: ", proof_path);
                        }
                    }
                }
            }
        }
        i = if eol < raw.len { eol + 1 } else { raw.len };
    }
    var dhex: u8[>..] = [];
    blake3::hash_hex(raw[..], dhex);
    if entries == 0 {
        eprint("watchdog check-ledger FAIL ", path, ": 0 SILENT-WRONG/VACUOUS-ASSURANCE table entries found blake3=", dhex[..]);
        return 1;
    }
    if open_cnt > 0 || bad_proof > 0 {
        eprint("watchdog check-ledger FAIL ", path, ": entries=", entries,
               " open=", open_cnt, " missing_proof=", bad_proof, " blake3=", dhex[..]);
        return 1;
    }
    print("watchdog check-ledger PASS ", path, ": entries=", entries,
          " closed=", entries, " blake3=", dhex[..]);
    return 0;
}

fn main() {
    let av = args();
    var goose: u8[>..] = [];
    #if TARGET_OS == "windows" { goose.append("build_win/goose.exe"); }
    else { goose.append("build/goose"); }

    var budget_ms: i64 = 15000;
    var max_cases: i64 = 5;
    var base_seed: u64 = 20261216;
    var has_replay = false;
    var replay_seed: u64 = 0;
    var only_family: i64 = -1;
    var out_dir: u8[>..] = [];
    var selftest = false;
    var asm_file: u8[>..] = [];
    var asm_fn: u8[>..] = [];
    var max_traps: i64 = 0;
    var max_stack: i64 = -1;
    var min_simd: i64 = 0;
    var check_ledger_path: u8[>..] = [];
    var audit_hygiene = false;
    var fail_on_orphan = false;
    var batch_mode = false;
    var as_json = false;
    var repo_root: u8[>..] = [];

    var i: i64 = 1;
    while i < av.len {
        let cf = cli::parse_common_flag(av[i]);
        if cf == cli::CommonFlag.Help {
            print("Usage: regression_watchdog [--goose <exe>] [--budget-ms <ms>] [--max-cases <N>] [--seed <u64>] [--family <0..4>] [--replay <seed>] [--out-dir <dir>] [--asm-gate <file> <fn>] [--check-ledger <path>] [--audit-hygiene] [--batch] [--self-test] [--format=text|json|agent]\n");
            return;
        } else if cf == cli::CommonFlag.SelfTest {
            selftest = true;
            i += 1;
        } else if cf == cli::CommonFlag.FormatJson || cf == cli::CommonFlag.FormatAgent {
            as_json = true;
            i += 1;
        } else if cf == cli::CommonFlag.FormatText {
            as_json = false;
            i += 1;
        } else if av[i] == "--goose" && i + 1 < av.len {
            goose.clear();
            goose.append(av[i + 1]);
            i += 2;
        } else if av[i] == "--budget-ms" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if !ok || v <= 0 { eprint("error: invalid --budget-ms ", av[i + 1]); exit(2); }
            budget_ms = v;
            i += 2;
        } else if av[i] == "--max-cases" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if !ok || v <= 0 { eprint("error: invalid --max-cases ", av[i + 1]); exit(2); }
            max_cases = v;
            i += 2;
        } else if av[i] == "--seed" && i + 1 < av.len {
            let v, ok = parse_u64_arg(av[i + 1]);
            if !ok { eprint("error: invalid --seed ", av[i + 1]); exit(2); }
            base_seed = v;
            i += 2;
        } else if av[i] == "--family" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if !ok || v < 0 || v >= 8 { eprint("error: invalid --family ", av[i + 1]); exit(2); }
            only_family = v;
            i += 2;
        } else if av[i] == "--replay" && i + 1 < av.len {
            let v, ok = parse_u64_arg(av[i + 1]);
            if !ok { eprint("error: invalid --replay ", av[i + 1]); exit(2); }
            has_replay = true;
            replay_seed = v;
            i += 2;
        } else if av[i] == "--out-dir" && i + 1 < av.len {
            out_dir.clear();
            out_dir.append(av[i + 1]);
            i += 2;
        } else if av[i] == "--asm-gate" && i + 2 < av.len {
            asm_file.clear(); asm_file.append(av[i + 1]);
            asm_fn.clear();   asm_fn.append(av[i + 2]);
            i += 3;
        } else if av[i] == "--max-traps" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if !ok { eprint("error: invalid --max-traps ", av[i + 1]); exit(2); }
            max_traps = v;
            i += 2;
        } else if av[i] == "--max-stack" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if !ok { eprint("error: invalid --max-stack ", av[i + 1]); exit(2); }
            max_stack = v;
            i += 2;
        } else if av[i] == "--min-simd" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if !ok { eprint("error: invalid --min-simd ", av[i + 1]); exit(2); }
            min_simd = v;
            i += 2;
        } else if av[i] == "--check-ledger" && i + 1 < av.len {
            check_ledger_path.clear();
            check_ledger_path.append(av[i + 1]);
            i += 2;
        } else if av[i] == "--batch" {
            batch_mode = true;
            i += 1;
        } else if av[i] == "--audit-hygiene" {
            audit_hygiene = true;
            i += 1;
        } else if av[i] == "--fail-on-orphan" {
            fail_on_orphan = true;
            i += 1;
        } else if av[i] == "--repo-root" && i + 1 < av.len {
            repo_root.clear();
            repo_root.append(av[i + 1]);
            i += 2;
        } else {
            eprint("error: unknown option ", av[i]);
            exit(2);
        }
    }

    let g_s: const u8[:] = goose;
    if batch_mode {
        // CP-186d: Persistent JSONL stdio worker (`{"file":"...","fn":"..."}` -> 1-line JSON verdict).
        var line: u8[>..] = [];
        var resp: u8[>..] = [];
        var fp: u8[>..] = [];
        var fnm: u8[>..] = [];
        var sc: u8[>..] = [];
        while read_line(line) {
            if line.len == 0 { continue; }
            fp.clear(); fnm.clear(); sc.clear();
            var jr = json::reader(line[..]);
            json::each_member(jr) { k =>
                if k == "file" { sc.clear(); fp.clear(); fp.append(json::read_string(jr, sc)); }
                else if k == "fn" { sc.clear(); fnm.clear(); fnm.append(json::read_string(jr, sc)); }
                else { json::skip(jr); }
            };
            let ok_j = json::finish(jr);
            line.clear();
            let safe_args = ok_j && fp.len > 0 && fnm.len > 0 && fp[0] != '-' && fnm[0] != '-';
            let rc = if safe_args {
                run_asm_gate(g_s, fp[..], fnm[..], max_traps, max_stack, min_simd, true)
            } else { 2 };
            resp.clear();
            format(resp, "{\"schema\":\"gfork.watchdog.batch.v1\",\"ok\":", if rc == 0 { "true" } else { "false" },
                   ",\"rc\":", rc, "}\n");
            write_stdout(resp[..]);
            flush_stdout();
        }
        return;
    }
    if audit_hygiene {
        let rr: const u8[:] = if repo_root.len > 0 { repo_root[..] } else { "." };
        exit(run_audit_hygiene(rr, fail_on_orphan, as_json));
    }
    if check_ledger_path.len > 0 {
        exit(check_ledger_file(check_ledger_path[..]));
    }
    if asm_file.len > 0 && asm_fn.len > 0 {
        exit(run_asm_gate(g_s, asm_file[..], asm_fn[..], max_traps, max_stack, min_simd));
    }
    if !file_exists(FUZZER_PATH) {
        eprint("error: cannot find ", FUZZER_PATH, " (run from repository root)");
        exit(2);
    }
    let has_path_sep = find_bytes(g_s, "/") >= 0 || find_bytes(g_s, "\\") >= 0;
    if has_path_sep && !file_exists(g_s) {
        eprint("error: goose binary not found: ", g_s);
        exit(2);
    }

    if selftest {
        exit(run_selftest(g_s));
    }

    var td: u8[>..] = [];
    let _ = temp_dir(td);
    if out_dir.len == 0 {
        fs::join(out_dir, td, str("goose_watchdog_bugs_", pid()));
    }

    if has_replay {
        let fam = if only_family >= 0 { only_family } else { 0 };
        let rs = str(replay_seed);
        let fs_s = str(fam);
        let rs_s: const u8[:] = rs;
        let fam_s: const u8[:] = fs_s;
        let od_s: const u8[:] = out_dir;
        var ro: u8[>..] = [];
        var re: u8[>..] = [];
        let rc = proc::run_args([g_s, "run", FUZZER_PATH, "--",
                                 g_s, "1", "--seed", rs_s, "--family", fam_s,
                                 "--keep-fail", od_s], ro, re);
        print(ro);
        if re.len > 0 { eprint(re); }
        exit(rc);
    }

    let rc = run_watchdog_loop(g_s, td[..], out_dir[..], budget_ms, max_cases, base_seed, only_family);
    if rc != 0 { exit(rc); }
}

fn run_watchdog_loop(g_s: const u8[:], td: const u8[:], out_dir: const u8[:],
                     budget_ms: i64, max_cases: i64, base_seed: u64, only_family: i64) -> i64 {
    var work: u8[>..] = [];
    fs::join(work, td, str("goose_watchdog_work_", pid()));
    let _ = fs::remove_tree(work);
    assert(fs::make_dirs(work));
    defer { let _ = fs::remove_tree(work); }

    let clk = time::system_clock();
    let t0 = time::clock_mono(clk);
    var ran: i64 = 0;
    var unique_bugs: i64 = 0;
    var seen_sigs: u8[>..] = [];

    // `53C-RELATIONAL-TVAL`: Wire `gfork_opt::FalsifyCampaign` (`Exp3Hedge` bandit + `IssueMutBank` priors)
    // across all 8 fuzz families when `--family` is not pinned!
    var camp = gfork_opt::FalsifyCampaign {};
    if only_family < 0 {
        gfork_opt::falsify_campaign_init(camp, 16, 2, 2, 8, base_seed);
        var bank = gfork_opt::IssueMutBank {};
        var sdlc_raw: u8[>..] = [];
        if read_file(".gfork/sdlc.jsonl", sdlc_raw) && sdlc_raw.len > 0 {
            let _ = gfork_opt::issue_mut_mine_jsonl(sdlc_raw[..], bank);
            gfork_opt::falsify_campaign_seed_priors(camp, bank.motif_weights[..], 0.5);
        }
    }

    for ci in 0..max_cases {
        let elapsed = time::mono_elapsed_ms(time::clock_mono(clk), t0);
        if ci > 0 && elapsed >= budget_ms {
            print("watchdog: time budget reached (", elapsed, "ms / ", budget_ms, "ms) after ", ran, " case(s)");
            break;
        }
        let seed: u64 = base_seed + (ci as! u64) * 7919;
        let fam = if only_family >= 0 { only_family } else { gfork_opt::falsify_campaign_select_arm(camp) };
        let ss = str(seed);
        let fs_s = str(fam);
        let seed_s: const u8[:] = ss;
        let fam_s: const u8[:] = fs_s;
        let wk_s: const u8[:] = work;
        var fo: u8[>..] = [];
        var fe: u8[>..] = [];
        let rc = proc::run_args([g_s, "run", FUZZER_PATH, "--",
                                 g_s, "1", "--seed", seed_s, "--family", fam_s,
                                 "--keep-fail", wk_s], fo, fe);
        ran += 1;
        if only_family < 0 {
            let desc_arm: f64[2] = [fam / 8.0, if rc != 0 { 0.0 } else { 1.0 }];
            let _ = gfork_opt::falsify_campaign_rank_arm(camp, fam, if rc != 0 { 1.0 } else { 0.0 },
                                                         desc_arm[..], desc_arm[..], if rc != 0 { -1.0 } else { 1.0 }, seed);
        }
        if rc != 0 {
            var fail_path: u8[>..] = [];
            fs::join(fail_path, work, str("fail_f", fam, "_seed_", seed, ".goose"));
            var fsrc: u8[>..] = [];
            var minimized: u8[>..] = [];
            var reason: u8[>..] = [];
            if read_file(fail_path, fsrc) {
                let _ = delta_shrink(fsrc[..], minimized, clk, t0, budget_ms) { cand =>
                    check_candidate_fails_6oracle(g_s, work, "shrink_probe", cand, reason)
                };
                if reason.len == 0 {
                    reason.append(fo[..]);
                    reason.append(fe[..]);
                }
            } else {
                eprint("watchdog: fuzzer failed to launch/save reproducer (rc=", rc, "): ", fo, fe);
                return 2;
            }
            var sig: u8[>..] = [];
            fingerprint_failure(str("fam", fam), minimized[..], sig);
            if record_dedup_report(out_dir, seen_sigs, sig[..], seed, fam, reason[..], minimized[..]) {
                unique_bugs += 1;
                eprint("watchdog: NEW unique failure [", sig[0..16], "] seed=", seed, " fam=", fam);
            }
        }
    }

    let total_ms = time::mono_elapsed_ms(time::clock_mono(clk), t0);
    print("watchdog: ran=", ran, " unique_bugs=", unique_bugs, " elapsed=", total_ms, "ms");
    return if unique_bugs > 0 { 1 } else { 0 };
}

// Phase 48B (`CP-218`): Repo-wide unwired-`.tla` & orphan-`phase*_verify.goose` hygiene gate.
fn collect_files_with_suffix(dir: const u8[:], suffix: const u8[:], out: u8[>..]&) {
    if !is_dir(dir) { return; }
    var raw: u8[>..] = [];
    if !read_dir_fast(dir, raw) { return; }
    var p: i64 = 0;
    while p < raw.len {
        let kind = raw[p];
        p += 1;
        let z = find_byte(raw[p..], 0);
        let nm = if z >= 0 { raw[p..p + z] } else { raw[p..] };
        p = if z >= 0 { p + z + 1 } else { raw.len };
        if nm.len == 0 || nm == "." || nm == ".." { continue; }
        if kind == 'f' && nm.len > suffix.len && nm[nm.len - suffix.len..] == suffix {
            out.append(nm);
            out.push('\n');
        }
    }
}

fn append_file_if_exists(path: const u8[:], dst: u8[>..]&) {
    var tmp: u8[>..] = [];
    if read_file(path, tmp) {
        dst.append(tmp[..]);
        dst.push('\n');
    }
}

pure fn is_path_tok_byte(b: u8) -> bool {
    return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
           b == '_' || b == '.' || b == '-';
}

// Boundary-checked filename lookup so `wired.tla` never matches `my_wired.tla` or `wired.tla2`.
pure fn has_bounded_filename(hay: const u8[:], name: const u8[:]) -> bool {
    if name.len == 0 || hay.len < name.len { return false; }
    var off: i64 = 0;
    while off + name.len <= hay.len {
        let rel = find_bytes(hay[off..], name);
        if rel < 0 { return false; }
        let idx = off + rel;
        let lok = idx == 0 || !is_path_tok_byte(hay[idx - 1]);
        let rok = idx + name.len == hay.len || !is_path_tok_byte(hay[idx + name.len]);
        if lok && rok { return true; }
        off = idx + 1;
    }
    return false;
}

fn run_audit_hygiene(root: const u8[:], fail_on_orphan: bool, as_json: bool = false) -> i64 {
    var ci_blob: u8[>..] = [];
    var ptmp: u8[>..] = [];
    fs::join(ptmp, root, ".github/workflows/ci.yml");
    append_file_if_exists(ptmp[..], ci_blob);
    ptmp.clear(); fs::join(ptmp, root, "test/tla_ci.goose");
    var tla_ci_src: u8[>..] = [];
    let _ = read_file(ptmp[..], tla_ci_src);
    let tla_ci_autodiscovers = find_bytes(tla_ci_src[..], "list_dir(\"docs/design\"") >= 0;
    if tla_ci_src.len > 0 { ci_blob.append(tla_ci_src[..]); ci_blob.push('\n'); }

    // Also include test/*.goose filenames & content references to `.tla` specs.
    var test_dir: u8[>..] = [];
    fs::join(test_dir, root, "test");
    var test_files: u8[>..] = [];
    collect_files_with_suffix(test_dir[..], ".goose", test_files);

    var tla_refs: u8[>..] = [];
    tla_refs.append(ci_blob[..]);
    var tp: i64 = 0;
    while tp < test_files.len {
        let nl = find_byte(test_files[tp..], '\n');
        let nm = if nl >= 0 { test_files[tp..tp + nl] } else { test_files[tp..] };
        tp = if nl >= 0 { tp + nl + 1 } else { test_files.len };
        if nm.len == 0 { continue; }
        ptmp.clear(); fs::join(ptmp, test_dir[..], nm);
        var fsrc: u8[>..] = [];
        if read_file(ptmp[..], fsrc) && find_bytes(fsrc[..], ".tla") >= 0 {
            tla_refs.append(fsrc[..]);
            tla_refs.push('\n');
        }
    }

    // 1. Audit unwired `.tla` specs across `docs/design` & `stdlib/specs`.
    // `53A-VERIF-SOUNDNESS`: Respect `test/tla_ci.goose` dynamic `docs/design/*.tla` discovery when paired `.cfg` exists!
    let tla_dirs: (const u8[:])[2] = ["docs/design", "stdlib/specs"];
    var unwired_tla: i64 = 0;
    var total_tla: i64 = 0;
    for td_rel in tla_dirs {
        var td_full: u8[>..] = [];
        fs::join(td_full, root, td_rel);
        var tlas: u8[>..] = [];
        collect_files_with_suffix(td_full[..], ".tla", tlas);
        var q: i64 = 0;
        while q < tlas.len {
            let nl = find_byte(tlas[q..], '\n');
            let nm = if nl >= 0 { tlas[q..q + nl] } else { tlas[q..] };
            q = if nl >= 0 { q + nl + 1 } else { tlas.len };
            if nm.len < 5 { continue; }
            total_tla += 1;
            var auto_wired = false;
            if td_rel == "docs/design" && tla_ci_autodiscovers {
                var cfg_p: u8[>..] = [];
                fs::join(cfg_p, td_full[..], str(nm[..nm.len - 4], ".cfg")[..]);
                auto_wired = file_exists(cfg_p[..]);
            }
            if !auto_wired && !has_bounded_filename(tla_refs[..], nm) {
                unwired_tla += 1;
                if !as_json { print("UNWIRED_TLA ", td_rel, "/", nm); }
            }
        }
    }

    // 2. Audit orphan `test/phase*_verify.goose` suites not referenced in CI.
    var orphan_tests: i64 = 0;
    var total_phase_tests: i64 = 0;
    tp = 0;
    while tp < test_files.len {
        let nl = find_byte(test_files[tp..], '\n');
        let nm = if nl >= 0 { test_files[tp..tp + nl] } else { test_files[tp..] };
        tp = if nl >= 0 { tp + nl + 1 } else { test_files.len };
        if nm.len > 18 && nm[0..5] == "phase" && nm[nm.len - 13..] == "_verify.goose" {
            total_phase_tests += 1;
            if !has_bounded_filename(ci_blob[..], nm) {
                orphan_tests += 1;
                if !as_json { print("ORPHAN_PHASE_TEST test/", nm); }
            }
        }
    }

    let clean_hyg = unwired_tla == 0 && orphan_tests == 0;
    var pay: u8[>..] = [];
    format(pay, "{\"schema\":\"gfork.watchdog.hygiene.v1\",\"ok\":", if clean_hyg { "true" } else { "false" },
           ",\"total_tla\":", total_tla, ",\"unwired_tla\":", unwired_tla,
           ",\"total_phase_tests\":", total_phase_tests, ",\"orphan_phase_tests\":", orphan_tests, "}");
    var rkey: u8[>..] = [];
    cas::key_hex("watchdog_hygiene1", pay[..], rkey);
    let _ = cas::put_receipt(rkey[..], "regression_watchdog", clean_hyg, pay[..], "", "", 0, cas::VERIFIER_EPOCH);
    if as_json {
        print(pay[..]);
    } else {
        print("watchdog --audit-hygiene: total_tla=", total_tla, " unwired_tla=", unwired_tla,
              " total_phase_tests=", total_phase_tests, " orphan_phase_tests=", orphan_tests);
    }
    if fail_on_orphan && !clean_hyg { return 1; }
    return 0;
}
