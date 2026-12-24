// Stage 47B-2 (`CP-168a`) End-to-End Verification:
//   - External multi-`.cfg` temp git repo: `goose tla init` + `goose tla review`
//   - Catches seeded model result-op (`AtRisk`) mutant, quantified vacuity (`\A ... : P => Q`),
//     CRLF flip, stale/0-consumer symbol, CI `|| true` bypass, and FULL_CFG escalation
//   - Verifies `--format=agent` (`<= 4096` B `semantic_packet`), warm `.gfork/cas` hits,
//     and `--finalize` hard `HEAD` Pointer Check + `--verify-patch` Look-Ahead verification!
import std, os, fs, proc, json;

fn build_tool(goose_bin: const u8[:], src: const u8[:], out_bin: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run_args([goose_bin, "build", "--release", src, "-o", out_bin], out, err, "", "", 180000);
    if rc != 0 {
        eprint("FAIL build ", src, " rc=", rc, "\nout=", out, "\nerr=", err);
        assert(false);
    }
}

fn git_ok(dir: const u8[:], av: const (const u8[:])[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run_args(av, out, err, dir, "", 15000);
    if rc != 0 {
        eprint("FAIL git in ", dir, " rc=", rc, "\nout=", out, "\nerr=", err);
        assert(false);
    }
}

fn main() {
    let exe_ext: const u8[:] = if TARGET_OS == "windows" { ".exe" } else { "" };
    var gbin: u8[>..] = [];
    if !env("GOOSE_BIN", gbin) || gbin.len == 0 {
        gbin.clear();
        if TARGET_OS == "windows" { gbin.append("build_win/goose.exe"); } else { gbin.append("build/goose"); }
    }
    var abs_gbin: u8[>..] = [];
    assert(fs::abs(abs_gbin, gbin[..]));
    for i in 0..abs_gbin.len { if abs_gbin[i] == '\\' { abs_gbin[i] = '/'; } }

    var td: u8[>..] = [];
    assert(temp_dir(td));
    var work: u8[>..] = [];
    fs::join(work, td[..], str("gfork_p47b2_", clock_ns()));
    assert(make_dir(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }
    for i in 0..work.len { if work[i] == '\\' { work[i] = '/'; } }

    let bin_dir = str(work[..], "/bin");
    assert(make_dir(bin_dir[..]));
    let tlc_bin = str(bin_dir[..], "/tlc", exe_ext);
    let t2g_bin = str(bin_dir[..], "/tla2goose", exe_ext);
    let gft_bin = str(bin_dir[..], "/gfork_tla", exe_ext);
    build_tool(abs_gbin[..], "tools/tla/tlc.goose", tlc_bin[..]);
    build_tool(abs_gbin[..], "tools/tla/tla2goose.goose", t2g_bin[..]);
    build_tool(abs_gbin[..], "packages/gfork_tla/cli.goose", gft_bin[..]);

    // 1. Create external multi-`.cfg` git repo
    let repo = str(work[..], "/corp_repo");
    let specs_dir = str(repo[..], "/specs");
    let wf_dir = str(repo[..], "/.github/workflows");
    assert(fs::make_dirs(specs_dir[..]));
    assert(fs::make_dirs(wf_dir[..]));

    git_ok(repo[..], ["git", "init", "-b", "main"]);
    git_ok(repo[..], ["git", "config", "core.autocrlf", "false"]);
    git_ok(repo[..], ["git", "config", "user.email", "test@gfork.dev"]);
    git_ok(repo[..], ["git", "config", "user.name", "Gfork Test"]);

    let lib_tla = str(specs_dir[..], "/SharedDefs.tla");
    let mod_tla = str(specs_dir[..], "/Ledger.tla");
    let mod_cfg1 = str(specs_dir[..], "/Ledger.cfg");
    let mod_cfg2 = str(specs_dir[..], "/Ledger_strict.cfg");
    let ci_yml = str(wf_dir[..], "/ci.yml");

    assert(write_file(lib_tla[..], "---- MODULE SharedDefs ----\nEXTENDS Naturals\nLimitOk(v, m) == v <= m\n====\n"));
    assert(write_file(mod_tla[..], """
---- MODULE Ledger ----
EXTENDS Naturals, SharedDefs
CONSTANT MaxVal
VARIABLE bal, flagged

AtRisk(v) == v >= MaxVal

Init == bal = 0 /\ flagged = FALSE

Deposit ==
    /\ bal < MaxVal
    /\ bal' = bal + 1
    /\ flagged' = AtRisk(bal + 1)

Withdraw ==
    /\ bal > 0
    /\ bal' = bal - 1
    /\ flagged' = AtRisk(bal - 1)

Next == Deposit \/ Withdraw

SafeBal == LimitOk(bal, MaxVal) /\ (flagged <=> AtRisk(bal))
====
"""));
    assert(write_file(mod_cfg1[..], "CONSTANT MaxVal = 2\nINIT Init\nNEXT Next\nINVARIANT SafeBal\n"));
    assert(write_file(mod_cfg2[..], "CONSTANT MaxVal = 3\nINIT Init\nNEXT Next\nINVARIANT SafeBal\n"));
    assert(write_file(ci_yml[..], "name: CI\non: [push]\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"));

    // 2. Test `goose tla init` on the external multi-`.cfg` repo
    var init_out: u8[>..] = [];
    var init_err: u8[>..] = [];
    let av_init: (const u8[:])[] = [gft_bin[..], "init", repo[..], "--ci", "github", "--skill", "both", "--hook", "pre-push", "--json"];
    let irc = proc::run_args(av_init[..], init_out, init_err, repo[..], "", 15000);
    if irc != 0 {
        eprint("FAIL init rc=", irc, " out=", init_out, " err=", init_err);
        assert(false);
    }
    assert(file_exists(str(repo[..], "/.gfork/store.v1")[..]));
    assert(file_exists(str(repo[..], "/.gfork/tla.json")[..]));
    assert(file_exists(str(repo[..], "/.github/workflows/tla-review.yml")[..]));
    assert(file_exists(str(repo[..], "/.agents/skills/tla-review/SKILL.md")[..]));
    assert(file_exists(str(repo[..], "/.cursor/skills/tla-review/SKILL.md")[..]));
    assert(file_exists(str(repo[..], "/.git/hooks/pre-push")[..]));
    assert(find(init_out, "\"configs_discovered\":2") >= 0);
    // Verify minimal skill is <= 55 lines!
    var sk_bytes: u8[>..] = [];
    assert(read_file(str(repo[..], "/.agents/skills/tla-review/SKILL.md")[..], sk_bytes));
    var sk_lines: i64 = 1;
    for b in sk_bytes { if b == '\n' { sk_lines += 1; } }
    assert(sk_lines <= 55);
    print("[1/5] goose tla init (multi-.cfg discovery, .gfork/store.v1, 10-line CI, ", sk_lines, "-line skill, pre-push hook): PASS\n");

    // Commit clean baseline on `main`
    git_ok(repo[..], ["git", "add", "specs/", ".github/", ".agents/", ".cursor/"]);
    git_ok(repo[..], ["git", "commit", "-m", "baseline"]);

    // 3. Create feature branch and seed all 5 bugs:
    //    (a) model result-op `AtRisk` mutant survivor (weakened invariant stops checking `flagged`),
    //    (b) quantified vacuity (`\A i \in 1..2 : (bal = 99) => i > 0`),
    //    (c) stale/0-consumer operator `UnusedAuditOp(z) == z + 1`,
    //    (d) CRLF line ending in `specs/SharedDefs.tla`,
    //    (e) CI `|| true` gate bypass in `.github/workflows/ci.yml`!
    git_ok(repo[..], ["git", "checkout", "-b", "feat/buggy"]);
    assert(write_file(lib_tla[..], "---- MODULE SharedDefs ----\r\nEXTENDS Naturals\r\nLimitOk(v, m) == v <= m\r\n====\r\n"));
    assert(write_file(mod_tla[..], """
---- MODULE Ledger ----
EXTENDS Naturals, SharedDefs
CONSTANT MaxVal
VARIABLE bal, flagged

AtRisk(v) == v >= MaxVal
UnusedAuditOp(z) == z + 1

Init == bal = 0 /\ flagged = FALSE

Deposit ==
    /\ bal < MaxVal
    /\ bal' = bal + 1
    /\ flagged' = AtRisk(bal + 1)

Withdraw ==
    /\ bal > 0
    /\ bal' = bal - 1
    /\ flagged' = AtRisk(bal - 1)

Next == Deposit \/ Withdraw

SafeBal == LimitOk(bal, MaxVal) /\ (\A i \in 1..2 : (bal = i + 90) => i > 0) /\ ((bal > 0) => ((bal = 99) => flagged))
====
"""));
    assert(write_file(ci_yml[..], "name: CI\non: [push]\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: goose tla review || true\n"));
    git_ok(repo[..], ["git", "add", "specs/", ".github/"]);
    git_ok(repo[..], ["git", "commit", "-m", "seed review bugs"]);

    // Run `goose tla review --format=json` (cold)
    var rev_out: u8[>..] = [];
    var rev_err: u8[>..] = [];
    let av_rev: (const u8[:])[] = [gft_bin[..], "review", "--tlc", tlc_bin[..], "--format=json"];
    let rrc = proc::run_args(av_rev[..], rev_out, rev_err, repo[..], "", 60000);
    if rrc == 0 {
        eprint("FAIL: expected buggy review to fail closed! out=", rev_out);
        assert(false);
    }
    if find(rev_out, "\"schema\":\"gfork.review.v1\"") < 0
        || find(rev_out, "\"tag\":\"MUTANT\"") < 0
        || find(rev_out, "AtRisk") < 0
        || find(rev_out, "\"tag\":\"VACUITY\"") < 0
        || find(rev_out, "quantified_implies") < 0
        || find(rev_out, "CRLF") < 0
        || find(rev_out, "UnusedAuditOp") < 0
        || find(rev_out, "\"tag\":\"CI_GATE\"") < 0 {
        eprint("FAIL review missing expected findings! out=\n", rev_out, "\nerr=\n", rev_err);
        assert(false);
    }
    print("[2/5] goose tla review catches AtRisk model-op mutant + quantified vacuity + CRLF + stale op + CI || true: PASS\n");

    // 4. Test `--format=agent` (<= 4096 B) + Warm `.gfork/cas` hit speed!
    var ag_out: u8[>..] = [];
    var ag_err: u8[>..] = [];
    let t_warm0 = clock_ns();
    let av_ag: (const u8[:])[] = [gft_bin[..], "review", "--tlc", tlc_bin[..], "--format=agent"];
    let arc = proc::run_args(av_ag[..], ag_out, ag_err, repo[..], "", 60000);
    let warm_ms = (clock_ns() - t_warm0) / 1000000;
    assert(arc == 1);
    assert(ag_out.len <= 4096);
    assert(find(ag_out, "\"packet\":\"semantic_packet\"") >= 0);
    assert(find(ag_out, "\"cache_hits\":") >= 0);
    assert(find(ag_out, "\"cache_hits\":0") < 0);
    print("[3/5] --format=agent (", ag_out.len, " B <= 4096 B) + warm .gfork/cas hits (", warm_ms, " ms): PASS\n");

    // 5. Test Mandatory `FULL_CFG` Escalation when `.cfg` shrinks a constant!
    assert(write_file(mod_cfg1[..], "CONSTANT MaxVal = 1\nINIT Init\nNEXT Next\nINVARIANT SafeBal\n"));
    var esc_out: u8[>..] = [];
    var esc_err: u8[>..] = [];
    let av_esc: (const u8[:])[] = [gft_bin[..], "review", "--tlc", tlc_bin[..], "--format=json"];
    let _ = proc::run_args(av_esc[..], esc_out, esc_err, repo[..], "", 60000);
    assert(find(esc_out, "\"full_cfg_escalation\":true") >= 0);
    // Restore clean `mod_cfg1`
    assert(write_file(mod_cfg1[..], "CONSTANT MaxVal = 2\nINIT Init\nNEXT Next\nINVARIANT SafeBal\n"));
    print("[4/5] Mandatory FULL_CFG Escalation on constant shrink: PASS\n");

    // 6. Test `--finalize` hard HEAD Pointer Check + Look-Ahead `--verify-patch`!
    var sha_out: u8[>..] = [];
    var sha_err: u8[>..] = [];
    assert(proc::run_args(["git", "rev-parse", "--short=7", "HEAD"], sha_out, sha_err, repo[..], "", 5000) == 0);
    var e = sha_out.len;
    while e > 0 && (sha_out[e - 1] == '\n' || sha_out[e - 1] == '\r') { e -= 1; }
    let head_sha7 = sha_out[..e];

    // 6a. Bad sha7 AND path traversal MUST both fail closed!
    let bad_f = str(repo[..], "/bad_findings.json");
    assert(write_file(bad_f[..], "[{\"severity\":\"HIGH\",\"tag\":\"VACUITY\",\"file\":\"specs/Ledger.tla\",\"line\":22,\"sha7\":\"0000000\",\"title\":\"bad ptr\",\"detail\":\"stale\"}]"));
    var bf_out: u8[>..] = [];
    var bf_err: u8[>..] = [];
    let av_bf: (const u8[:])[] = [gft_bin[..], "review", "--finalize", bad_f[..], "--format=review-md"];
    let bfrc = proc::run_args(av_bf[..], bf_out, bf_err, repo[..], "", 15000);
    assert(bfrc != 0);
    assert(find(bf_out, "POINTER_CHECK") >= 0);

    let trav_f = str(repo[..], "/trav_findings.json");
    assert(write_file(trav_f[..], str("[{\"severity\":\"HIGH\",\"tag\":\"VACUITY\",\"file\":\"../escape.tla\",\"line\":1,\"sha7\":\"", head_sha7, "\",\"title\":\"trav\",\"detail\":\"bad\"}]")[..]));
    var tf_out: u8[>..] = [];
    var tf_err: u8[>..] = [];
    let av_tf: (const u8[:])[] = [gft_bin[..], "review", "--finalize", trav_f[..], "--format=review-md"];
    let tfrc = proc::run_args(av_tf[..], tf_out, tf_err, repo[..], "", 15000);
    assert(tfrc != 0);
    assert(find(tf_out, "POINTER_CHECK") >= 0);

    // 6b. Valid HEAD pointer + real fix patch fixing the vacuous clause -> MUST PASS!
    let good_f = str(repo[..], "/good_findings.json");
    let good_j = str("[{\"severity\":\"HIGH\",\"tag\":\"VACUITY\",\"file\":\"specs/Ledger.tla\",\"line\":23,\"sha7\":\"",
                     head_sha7, "\",\"title\":\"Quantified vacuity\",\"detail\":\"bal = 99 never holds\"}]");
    assert(write_file(good_f[..], good_j[..]));

    // Generate an authentic unified diff (`fix.diff`) fixing the vacuous invariant & weak spec.
    let fix_diff = str(repo[..], "/fix.diff");
    var orig_ledger: u8[>..] = [];
    assert(read_file(mod_tla[..], orig_ledger));
    let fixed_ledger = str(
        "---- MODULE Ledger ----\n",
        "EXTENDS Naturals, SharedDefs\n",
        "CONSTANT MaxVal\n",
        "VARIABLE bal, flagged\n\n",
        "AtRisk(v) == v >= MaxVal\n",
        "UnusedAuditOp(z) == z + 1\n\n",
        "Init == bal = 0 /\\ flagged = FALSE\n\n",
        "Deposit ==\n",
        "    /\\ bal < MaxVal\n",
        "    /\\ bal' = bal + 1\n",
        "    /\\ flagged' = AtRisk(bal + 1)\n\n",
        "Withdraw ==\n",
        "    /\\ bal > 0\n",
        "    /\\ bal' = bal - 1\n",
        "    /\\ flagged' = AtRisk(bal - 1)\n\n",
        "Next == Deposit \\/ Withdraw\n\n",
        "SafeBal == LimitOk(bal, MaxVal) /\\ (flagged <=> AtRisk(bal))\n",
        "====\n");
    assert(write_file(mod_tla[..], fixed_ledger[..]));
    var diff_out: u8[>..] = [];
    var diff_err: u8[>..] = [];
    assert(proc::run_args(["git", "diff", "specs/Ledger.tla"], diff_out, diff_err, repo[..], "", 5000) == 0);
    assert(write_file(fix_diff[..], diff_out[..]));
    assert(write_file(mod_tla[..], orig_ledger[..]));
    var gf_out: u8[>..] = [];
    var gf_err: u8[>..] = [];
    let av_gf: (const u8[:])[] = [gft_bin[..], "review", "--tlc", tlc_bin[..], "--finalize", good_f[..],
                                  "--verify-patch", fix_diff[..], "--format=review-md"];
    let gfrc = proc::run_args(av_gf[..], gf_out, gf_err, repo[..], "", 60000);
    if gfrc != 0 {
        eprint("FAIL finalize --verify-patch rc=", gfrc, "\nout=", gf_out, "\nerr=", gf_err);
        assert(false);
    }
    assert(find(gf_out, str("specs/Ledger.tla:23 (", head_sha7, ")")[..]) >= 0);
    assert(find(gf_out, "Counts: BLOCKER=0 HIGH=1 MED=0 LOW=0 NIT=0 INFO=0 VERIFIED=1") >= 0);
    assert(find(gf_out, "```markdown") >= 0);
    print("[5/5] --finalize hard HEAD Pointer Check + --verify-patch Look-Ahead + review-md Counts: PASS\n");
    print("PHASE 47B-2 VERIFY: 5/5 PASS\n");
}
