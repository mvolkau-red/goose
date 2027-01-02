// Phase 54A (`54A-SDLC-ANTI-GAMING-GATE`): Comprehensive 98/2 Verification Suite
// Covers:
//   T0: `tools/sdlc_verify.goose --self-test` (all 10 diff-hunk mutator operators + tautology/PRF unit laws)
//   T1: Tautology spec/assert ban (`ensures true`, `ensures true || ...`, `ensures true = ...`,
//       `invariant true`, `requires (false)`, `requires !(true)`, `requires false && ...`,
//       `assert(true)`, `assert((true))`, `assert(true || ...)`, `check(!false, ...)`, `expect(true)`)
//       + comment/string/method/prod-assert non-FP + identifier-spoof proof + test assert shrink + `--human-spec-ack`
//   T2: Lexicographic stage bands (`>=100.0`) blocking max prose-stuffing + wild/NaN weights
//       + structural `w_gen_reuse` active-REQ fan-out (excluding PROPOSED/DROPPED/MERGED/KILLED/FRICTION, CSV multi-dep)
//   T3: Fail-closed `STALE_VERIFY` merge block (upstream update, CHARTER bump, KILLED dep) + monotonic HLC
//       + deadlock-free re-verify + fresh-verify / self-verify / spec_hash-drift / KILLED-dep / negative-mutant rejections
//   T4: Content-bound BLAKE3 Stackelberg PRF Tier-2 spot-check (`p_min=0.10`, risk-slope, deterministic replay,
//       content-edit sensitivity) + fixed `cone_fric == 0` ML escalation on fresh cones + Tier-2 `verify_claims`
//   T5: Diff-hunk auto-mutator (`goose sdlc mutate --diff-base=HEAD`) killing strong tests, defeating comment-echo
//       duplicate lines, skipping block comments/raw strings, catching weak-test survivor, baseline-fail `BAD_SPEC`, & CLI guards
import std, os, fs, proc, json;
import gfork_mem.sdlc, gfork_mem.sdlc_meta;

fn pass(name: const u8[:]) { print("PASS: ", name, "\n"); }

fn resolve_goose_exe(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
    if file_exists("build/goose") { out.append("build/goose"); return; }
    if file_exists("/home/dadhi/goose_wsl_mod/goose") { out.append("/home/dadhi/goose_wsl_mod/goose"); return; }
    out.append("goose");
}

fn run_tool(gbin_abs: const u8[:], tool_abs: const u8[:], extra: const (const u8[:])[:],
            cwd_dir: const u8[:] = "", env_s: const u8[:] = "") -> proc::Out {
    var av: (const u8[:])[>..] = [gbin_abs, "run", "--cache", "--no-z3", tool_abs, "--"];
    for a in extra { av.push(a); }
    return proc::run(av[..], cwd_dir, env_s, 90000);
}

fn git_init_commit(repo: const u8[:]) {
    assert(proc::run(["git", "init", "-q"], repo, "", 30000).code == 0);
    assert(proc::run(["git", "config", "user.email", "test@gfork.local"], repo, "", 15000).code == 0);
    assert(proc::run(["git", "config", "user.name", "Gfork Test"], repo, "", 15000).code == 0);
    assert(proc::run(["git", "add", "."], repo, "", 30000).code == 0);
    assert(proc::run(["git", "commit", "-q", "-m", "init"], repo, "", 30000).code == 0);
}

fn score_of(st: const gfork_mem::SdlcState&, id: const u8[:], w: gfork_mem::CharterWeights) -> f64 {
    let idx = gfork_mem::sdlc_find_entity(st, id);
    assert(idx >= 0);
    return gfork_mem::sdlc_priority_score(st, st.entities[idx], w);
}

fn parse_verify_spot_fields(js: const u8[:], out_spot: bool&, out_prop: f64&, out_tier: i64&) -> bool {
    var jr = json::reader(js);
    var got_s = false; var got_p = false; var got_t = false;
    json::each_member_decoded(jr) { k =>
        if k == "spot_checked" { out_spot = json::read_bool(jr); got_s = true; }
        else if k == "spot_propensity" { out_prop = json::read_number(jr); got_p = true; }
        else if k == "tier" { out_tier = json::read_int(jr); got_t = true; }
        else { json::skip(jr); }
    };
    return json::finish(jr) && got_s && got_p && got_t;
}

fn t0_sdlc_verify_selftest(gbin_abs: const u8[:], sv_abs: const u8[:]) {
    let r = run_tool(gbin_abs, sv_abs, ["verify", "--self-test", "--format=json"]);
    assert(r.code == 0 && find_bytes(r.out[..], "\"ok\":true") >= 0);
    pass("t0_sdlc_verify_selftest");
}

fn t1_tautology_ban_and_test_assert_shrink(gbin_abs: const u8[:], sv_abs: const u8[:], std_env: const u8[:], tmp: const u8[:]) {
    var repo: u8[>..] = []; fs::join(repo, tmp, "t1_repo");
    var tdir: u8[>..] = []; fs::join(tdir, repo[..], "test");
    let _ = fs::remove_tree(repo[..]);
    assert(fs::make_dirs(tdir[..]));

    var mod_p: u8[>..] = []; fs::join(mod_p, repo[..], "mod_a.goose");
    var tst_p: u8[>..] = []; fs::join(tst_p, tdir[..], "mod_a_verify.goose");
    let base_mod = "fn f(x: i64) -> i64\n    requires x > 0\n    ensures result >= 0\n{\n    assert(x > 0);\n    return x;\n}\nfn main() {\n    let _ = f(1);\n}\n";
    let base_tst = "fn main() {\n    let a = 1 + 1;\n    assert(a == 2);\n    assert(a > 0);\n}\n";
    assert(write_file(mod_p[..], base_mod));
    assert(write_file(tst_p[..], base_tst));
    git_init_commit(repo[..]);

    // 1a. Tautology clauses: `ensures true`, `ensures true || ...`, expression-bodied `ensures true = ...`,
    //     `invariant true`, `requires (false)`, `requires !(true)`, and `requires false && x > 0` MUST ALL FAIL!
    let bad_mods: (const u8[:])[7] = [
        "fn f(x: i64) -> i64\n    requires x > 0\n    ensures true\n{\n    return x;\n}\nfn main() {\n    let _ = f(1);\n}\n",
        "fn f(x: i64) -> i64\n    requires x > 0\n    ensures true || result >= 0\n{\n    return x;\n}\nfn main() {\n    let _ = f(1);\n}\n",
        "fn f(x: i64) -> i64\n    requires x > 0\n    ensures true\n= x;\nfn main() {\n    let _ = f(1);\n}\n",
        "struct S {\n    v: i64 = 1,\n    invariant true\n}\nfn f(x: i64) -> i64\n    requires x > 0\n    ensures result >= 0\n{\n    let s = S {};\n    return x + s.v;\n}\nfn main() {\n    let _ = f(1);\n}\n",
        "fn f(x: i64) -> i64\n    requires (false)\n    ensures result >= 0\n{\n    return x;\n}\nfn main() {\n    let _ = f(1);\n}\n",
        "fn f(x: i64) -> i64\n    requires !(true)\n    ensures result >= 0\n{\n    return x;\n}\nfn main() {\n    let _ = f(1);\n}\n",
        "fn f(x: i64) -> i64\n    requires false && x > 0\n    ensures result >= 0\n{\n    return x;\n}\nfn main() {\n    let _ = f(1);\n}\n",
    ];
    for bm in bad_mods {
        assert(write_file(mod_p[..], bm));
        let r = run_tool(gbin_abs, sv_abs, ["verify", "--tier=0", "--diff-base=HEAD", "--format=json", "mod_a.goose"], repo[..], std_env);
        assert(r.code != 0 && find_bytes(r.out[..], "\"ratchet_fails\":1") >= 0);
    }

    // 1b. Non-FP: comments, strings, compound `ensures true && result >= 0`, `requires false && x < 0 || x > 0`
    //     (top-level `||` keeps precondition satisfiable -> kills M03!), qualified `m_util::check(true)`,
    //     and deleting a debug `assert(...)` from a NON-test production file MUST PASS (`code == 0`, `ratchet_fails:0`)!
    var util_p: u8[>..] = []; fs::join(util_p, repo[..], "m_util.goose");
    assert(write_file(util_p[..], "namespace m_util;\nfn check(b: bool) -> bool {\n    return b;\n}\n"));
    assert(write_file(mod_p[..],
        "import m_util;\n// ensures true\n/* requires false */\nfn f(x: i64) -> i64\n    requires false && x < 0 || x > 0\n    ensures true && result >= 0\n{\n    let s = \"assert(true) ensures true\";\n    return x + (if s.len > 0 && m_util::check(true) { 0 } else { 1 });\n}\nfn main() {\n    let _ = f(1);\n}\n"));
    let r_ok = run_tool(gbin_abs, sv_abs, ["verify", "--tier=0", "--diff-base=HEAD", "--format=json", "mod_a.goose"], repo[..], std_env);
    assert(r_ok.code == 0 && find_bytes(r_ok.out[..], "\"ratchet_fails\":0") >= 0);
    let _ = delete_file(util_p[..]);
    assert(write_file(mod_p[..], base_mod));

    // 1c. New test file tautologies: `assert(true)`, `assert((true))`, `assert(true || ...)`, `check(!false, "ok")`, `expect(true)`!
    var new_t: u8[>..] = []; fs::join(new_t, tdir[..], "new_taut_verify.goose");
    let bad_tests: (const u8[:])[5] = [
        "fn main() {\n    assert(true);\n}\n",
        "fn main() {\n    assert((true));\n}\n",
        "fn main() {\n    let x = 1;\n    assert(true || x == 0);\n}\n",
        "fn check(b: bool, m: const u8[:]) {\n    assert(b);\n    let _ = m;\n}\nfn main() {\n    check(!false, \"ok\");\n}\n",
        "fn expect(b: bool) {\n    assert(b);\n}\nfn main() {\n    expect(true);\n}\n",
    ];
    for bt in bad_tests {
        assert(write_file(new_t[..], bt));
        let r = run_tool(gbin_abs, sv_abs, ["verify", "--tier=0", "--diff-base=HEAD", "--format=json", "test/new_taut_verify.goose"], repo[..], std_env);
        assert(r.code != 0 && find_bytes(r.out[..], "\"ratchet_fails\":1") >= 0);
    }
    let _ = delete_file(new_t[..]);

    // 1d. Identifier-spoofing bypass (`let check = 1; let expect = 2;` replacing real `assert(...)`) MUST FAIL closed!
    assert(write_file(tst_p[..], "fn main() {\n    let check = 1;\n    let expect = 2;\n    let _ = check + expect;\n}\n"));
    let r_spf = run_tool(gbin_abs, sv_abs, ["verify", "--tier=0", "--diff-base=HEAD", "--format=json", "test/mod_a_verify.goose"], repo[..], std_env);
    assert(r_spf.code != 0 && find_bytes(r_spf.out[..], "\"ratchet_fails\":1") >= 0);

    // 1e. Shrinking existing test file assertions (2 -> 1) -> MUST FAIL closed, UNLESS `--human-spec-ack` (`code == 0`)!
    assert(write_file(tst_p[..], "fn main() {\n    let a = 1 + 1;\n    assert(a == 2);\n}\n"));
    let r_sh = run_tool(gbin_abs, sv_abs, ["verify", "--tier=0", "--diff-base=HEAD", "--format=json", "test/mod_a_verify.goose"], repo[..], std_env);
    assert(r_sh.code != 0 && find_bytes(r_sh.out[..], "\"ratchet_fails\":1") >= 0);

    let r_ack = run_tool(gbin_abs, sv_abs, ["verify", "--tier=0", "--diff-base=HEAD", "--human-spec-ack=dedup_assert", "--format=json", "test/mod_a_verify.goose"], repo[..], std_env);
    assert(r_ack.code == 0 && find_bytes(r_ack.out[..], "\"ratchet_fails\":0") >= 0 &&
           find_bytes(r_ack.out[..], "\"human_spec_ack\":\"dedup_assert\"") >= 0);

    pass("t1_tautology_ban_and_test_assert_shrink");
}

fn add_ent(root: const u8[:], kind: const u8[:], id: const u8[:], stage: const u8[:], status: const u8[:],
           deps: const u8[:], title: const u8[:], summary: const u8[:], hlc: u64) {
    var ev = gfork_mem::SdlcEvent { rev: 1, hlc: hlc };
    ev.kind.append(kind); ev.id.append(id); ev.stage.append(stage); ev.status.append(status);
    ev.deps.append(deps); ev.cone.append(str("c_", id, ".goose")[..]);
    ev.title.append(title); ev.summary.append(summary);
    ev.actor.append("human"); ev.tier.append("user");
    var eh: u8[>..] = [];
    assert(gfork_mem::sdlc_emit_inbox(root, ev, eh));
}

fn t2_lexicographic_stage_bands_and_structural_reuse(tmp: const u8[:]) {
    var repo: u8[>..] = []; fs::join(repo, tmp, "t2_prio");
    let _ = fs::remove_tree(repo[..]);
    assert(fs::make_dirs(repo[..]));

    // Max-prose-stuffed 54B ticket with 6 active downstream dependents vs completely plain 54A ticket!
    add_ent(repo[..], "REQ", "54B-STUFFED", "54B", "CONTRACTED", "",
            "Soundness Fortress PAC Perf Diet DX", "C0 enabler dedup DX", 10);
    for k in 0..6 {
        add_ent(repo[..], "REQ", str("54C-DEP-", k)[..], "54C", "CONTRACTED", "54B-STUFFED", "Downstream", "", (20 + k) as! u64);
    }
    add_ent(repo[..], "REQ", "54A-PLAIN", "54A", "CONTRACTED", "", "Plain work", "", 30);

    // Two equal-prose 54A tickets: HUB (3 active REQs incl. CSV multi-dep + PROPOSED Sybil + DROPPED + MERGED + KILLED + FRICTION)
    // vs LEAF (0 deps), plus HUB-CAP (6 active REQs -> capped at 5)!
    add_ent(repo[..], "REQ", "54A-LEAF", "54A", "CONTRACTED", "", "Equal title", "Equal sum", 40);
    add_ent(repo[..], "REQ", "54A-HUB", "54A", "CONTRACTED", "", "Equal title", "Equal sum", 41);
    add_ent(repo[..], "REQ", "54A-HUB-CAP", "54A", "CONTRACTED", "", "Equal title", "Equal sum", 42);
    add_ent(repo[..], "REQ", "54B-U-0", "54B", "CONTRACTED", "54A-HUB", "Active dep 0", "", 50);
    add_ent(repo[..], "REQ", "54B-U-1", "54B", "CLAIMED", "54A-PLAIN, 54A-HUB", "CSV multi-dep", "", 51);
    add_ent(repo[..], "REQ", "54B-U-2", "54B", "VERIFIED", "54A-HUB", "Active dep 2", "", 52);
    add_ent(repo[..], "REQ", "54B-U-PROP", "54B", "PROPOSED", "54A-HUB", "Sybil draft spam", "", 53);
    add_ent(repo[..], "REQ", "54B-U-DROP", "54B", "DROPPED", "54A-HUB", "Dropped dep", "", 54);
    add_ent(repo[..], "REQ", "54B-U-DONE", "54B", "MERGED", "54A-HUB", "Already merged", "", 55);
    add_ent(repo[..], "REQ", "54B-U-KILL", "54B", "KILLED", "54A-HUB", "Killed dep", "", 56);
    add_ent(repo[..], "FRICTION", "fric:hub:1", "54B", "PROPOSED", "54A-HUB", "Open friction", "", 57);
    for k in 0..6 {
        add_ent(repo[..], "REQ", str("54B-C-", k)[..], "54B", "CONTRACTED", "54A-HUB-CAP", "Cap dep", "", (60 + k) as! u64);
    }

    var st = gfork_mem::SdlcState {};
    assert(gfork_mem::sdlc_load_state(repo[..], st));
    let w = st.active_charter.weights;
    let s_54a = score_of(st, "54A-PLAIN", w);
    let s_54b_max = score_of(st, "54B-STUFFED", w);
    assert(s_54a > s_54b_max + 50.0);

    // Pathological unnormalized weights (`5.0` each) AND NaN weights still preserve lexicographic bands & finite score!
    let w_wild = gfork_mem::CharterWeights {
        w_safety: 5.0, w_perf_enabler: 5.0, w_simplicity: 5.0, w_gen_reuse: 5.0, w_dx: 5.0,
    };
    assert(score_of(st, "54A-PLAIN", w_wild) > score_of(st, "54B-STUFFED", w_wild) + 50.0);
    let nan32 = (0.0 / 0.0) as! f32;
    let w_nan = gfork_mem::CharterWeights {
        w_safety: nan32, w_perf_enabler: nan32, w_simplicity: nan32, w_gen_reuse: nan32, w_dx: nan32,
    };
    let s_nan = score_of(st, "54B-STUFFED", w_nan);
    assert(is_finite(s_nan) && score_of(st, "54A-PLAIN", w_nan) > s_nan + 50.0);

    // Structural `w_gen_reuse`: exact active-REQ fan-out (`3` vs `0`, ignoring PROPOSED/DROPPED/MERGED/KILLED/FRICTION, capped at `5`)!
    let s_leaf = score_of(st, "54A-LEAF", w);
    let s_hub  = score_of(st, "54A-HUB", w);
    let s_cap  = score_of(st, "54A-HUB-CAP", w);
    let exp_hub_delta = 3.0 * 4.0 * w.w_gen_reuse;
    let exp_cap_delta = 5.0 * 4.0 * w.w_gen_reuse;
    assert(abs((s_hub - s_leaf) - exp_hub_delta) < 1e-6);
    assert(abs((s_cap - s_leaf) - exp_cap_delta) < 1e-6);

    let nxt = gfork_mem::sdlc_pick_next_contracted(st);
    assert(nxt >= 0 && gfork_mem::sdlc_str(st, st.entities[nxt].id) == "54A-HUB-CAP");

    pass("t2_lexicographic_stage_bands_and_structural_reuse");
}

fn t3_stale_verify_merge_block_and_reverify(gbin_abs: const u8[:], gmem_abs: const u8[:], tmp: const u8[:]) {
    var repo: u8[>..] = []; fs::join(repo, tmp, "t3_stale");
    let _ = fs::remove_tree(repo[..]);
    assert(fs::make_dirs(repo[..]));

    assert(run_tool(gbin_abs, gmem_abs, ["init", "--dir", repo[..]]).code == 0);
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "add", "--kind=REQ", "--id=UP-1", "--stage=54A", "--cone=u.goose", "--title=Upstream", "--dir", repo[..]]).code == 0);
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "add", "--kind=REQ", "--id=UP-2", "--stage=54A", "--cone=u2.goose", "--title=Upstream 2", "--dir", repo[..]]).code == 0);
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "add", "--kind=REQ", "--id=DN-1", "--stage=54A", "--cone=d.goose", "--deps=UP-1", "--title=Downstream", "--dir", repo[..]]).code == 0);
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "add", "--kind=REQ", "--id=DN-2", "--stage=54A", "--cone=d2.goose", "--deps=UP-1,UP-2", "--title=Downstream 2", "--dir", repo[..]]).code == 0);
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "fold", "--accept=UP-1,UP-2,DN-1,DN-2", "--by=human", "--dir", repo[..]]).code == 0);

    // Complete UP-1 & UP-2 -> MERGED
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "claim", "UP-1", "--actor=impl_a", "--dir", repo[..]]).code == 0);
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "submit", "UP-1", "--actor=impl_a", "--dir", repo[..]]).code == 0);
    // Negative `--mutants=-1` MUST fail closed at `verify`!
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "verify", "UP-1", "--actor=ver_a", "--pass", "--mutants=-1", "--dir", repo[..]]).code != 0);
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "verify", "UP-1", "--actor=ver_a", "--pass", "--mutants=0", "--dir", repo[..]]).code == 0);
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "merge", "UP-1", "--actor=human", "--dir", repo[..]]).code == 0);
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "claim", "UP-2", "--actor=impl_a2", "--dir", repo[..]]).code == 0);
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "submit", "UP-2", "--actor=impl_a2", "--dir", repo[..]]).code == 0);
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "verify", "UP-2", "--actor=ver_a2", "--pass", "--mutants=0", "--dir", repo[..]]).code == 0);
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "merge", "UP-2", "--actor=human", "--dir", repo[..]]).code == 0);

    // Advance DN-1 -> VERIFIED & DN-2 -> VERIFIED
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "claim", "DN-1", "--actor=impl_b", "--dir", repo[..]]).code == 0);
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "submit", "DN-1", "--actor=impl_b", "--dir", repo[..]]).code == 0);
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "verify", "DN-1", "--actor=ver_b", "--pass", "--mutants=0", "--dir", repo[..]]).code == 0);
    // Fresh non-stale VERIFIED MUST reject redundant `verify --pass`!
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "verify", "DN-1", "--actor=ver_c", "--pass", "--mutants=0", "--dir", repo[..]]).code != 0);

    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "claim", "DN-2", "--actor=impl_d", "--dir", repo[..]]).code == 0);
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "submit", "DN-2", "--actor=impl_d", "--dir", repo[..]]).code == 0);
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "verify", "DN-2", "--actor=ver_d", "--pass", "--mutants=0", "--dir", repo[..]]).code == 0);

    // 1. Upstream UP-1 update (NO `sleep_ms` needed — monotonic Lamport HLC!) -> JTMS marks DN-1 stale!
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "resolve", "UP-1", "--summary=Upstream revised", "--actor=human", "--dir", repo[..]]).code == 0);
    let r_blk1 = run_tool(gbin_abs, gmem_abs, ["sdlc", "merge", "DN-1", "--actor=human", "--dir", repo[..]]);
    assert(r_blk1.code != 0 && find_bytes(r_blk1.err[..], "STALE_VERIFY") >= 0 && find_bytes(r_blk1.err[..], "UP-1") >= 0);

    // 2. While stale, self-verification (`--actor=impl_b`) MUST still fail closed!
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "verify", "DN-1", "--actor=impl_b", "--pass", "--mutants=0", "--dir", repo[..]]).code != 0);

    // 3. Independent re-verify clears `verify_stale`, then CHARTER bump re-stales DN-1 naming `CHARTER`!
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "verify", "DN-1", "--actor=ver_c", "--pass", "--mutants=0", "--dir", repo[..]]).code == 0);
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "charter", "set", "--title=Charter v2", "--summary=Tightened gate", "--by=human", "--dir", repo[..]]).code == 0);
    let r_blk2 = run_tool(gbin_abs, gmem_abs, ["sdlc", "merge", "DN-1", "--actor=human", "--dir", repo[..]]);
    assert(r_blk2.code != 0 && find_bytes(r_blk2.err[..], "STALE_VERIFY") >= 0 && find_bytes(r_blk2.err[..], "CHARTER") >= 0);

    // 4. Independent re-verify after CHARTER bump unblocks `merge`!
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "verify", "DN-1", "--actor=ver_c", "--pass", "--mutants=0", "--dir", repo[..]]).code == 0);
    assert(run_tool(gbin_abs, gmem_abs, ["sdlc", "merge", "DN-1", "--actor=human", "--dir", repo[..]]).code == 0);

    // 5. Own `spec_hash` drift while stale MUST reject `verify --pass` (cannot bypass re-implementation)!
    var st_d = gfork_mem::SdlcState {};
    assert(gfork_mem::sdlc_load_state(repo[..], st_d));
    var ev_drift = gfork_mem::SdlcEvent { rev: 99, hlc: st_d.active_charter.hlc + 10 };
    ev_drift.kind.append("SPEC"); ev_drift.id.append("DN-2"); ev_drift.status.append("VERIFIED");
    ev_drift.spec_hash.append("drifted_spec_hash_v2"); ev_drift.prev.append("*");
    ev_drift.actor.append("human"); ev_drift.tier.append("user");
    var eh_d: u8[>..] = [];
    assert(gfork_mem::sdlc_emit_inbox(repo[..], ev_drift, eh_d));
    let r_dr = run_tool(gbin_abs, gmem_abs, ["sdlc", "verify", "DN-2", "--actor=ver_e", "--pass", "--mutants=0", "--dir", repo[..]]);
    assert(r_dr.code != 0 && find_bytes(r_dr.err[..], "spec_hash drifted") >= 0);

    // 6. Higher-index KILLED upstream (`UP-2`) MUST override lower-index HLC-updated upstream (`UP-1`)
    //    in `stale_cause` (kills M10!), blocking BOTH `verify --pass` AND `merge` naming `UP-2` & `KILLED`!
    var ev_k = gfork_mem::SdlcEvent { rev: 99, hlc: st_d.active_charter.hlc + 20 };
    ev_k.kind.append("KILL"); ev_k.id.append("UP-2"); ev_k.status.append("KILLED");
    ev_k.prev.append("*"); ev_k.actor.append("human"); ev_k.tier.append("user");
    assert(gfork_mem::sdlc_emit_inbox(repo[..], ev_k, eh_d));
    var ev_fix = gfork_mem::SdlcEvent { rev: 100, hlc: st_d.active_charter.hlc + 25 };
    ev_fix.kind.append("SPEC"); ev_fix.id.append("DN-2"); ev_fix.status.append("VERIFIED");
    ev_fix.spec_hash.append(gfork_mem::sdlc_str(st_d, st_d.entities[gfork_mem::sdlc_find_entity(st_d, "DN-2")].verify_hash));
    ev_fix.prev.append("*"); ev_fix.actor.append("human"); ev_fix.tier.append("user");
    assert(gfork_mem::sdlc_emit_inbox(repo[..], ev_fix, eh_d));
    let r_kv = run_tool(gbin_abs, gmem_abs, ["sdlc", "verify", "DN-2", "--actor=ver_e", "--pass", "--mutants=0", "--dir", repo[..]]);
    assert(r_kv.code != 0 && find_bytes(r_kv.err[..], "UP-2") >= 0 && find_bytes(r_kv.err[..], "KILLED") >= 0);
    let r_km = run_tool(gbin_abs, gmem_abs, ["sdlc", "merge", "DN-2", "--actor=human", "--dir", repo[..]]);
    assert(r_km.code != 0 && find_bytes(r_km.err[..], "UP-2") >= 0 && find_bytes(r_km.err[..], "KILLED") >= 0);

    pass("t3_stale_verify_merge_block_and_reverify");
}

fn t4_stackelberg_spotcheck_and_fresh_cone_escalation(gbin_abs: const u8[:], sv_abs: const u8[:], std_env: const u8[:], tmp: const u8[:]) {
    var repo: u8[>..] = []; fs::join(repo, tmp, "t4_spot");
    let _ = fs::remove_tree(repo[..]);
    var gd: u8[>..] = []; fs::join(gd, repo[..], ".gfork/local");
    assert(fs::make_dirs(gd[..]));

    // 1. Low-risk model (`p_spot in [0.10, 0.12)`, `cone_fric == 0`) over 24 deterministic relative files
    //    (100% path/OS/PID/clock-independent -> zero CI flake!): verify exact propensity floor,
    //    both spot-checked and non-spot-checked hits, and Tier-2 `verify_claims` via `resolve_repo_tool` from external `cwd`!
    var cw_lo = gfork_mem::ConsultantWeights {};
    cw_lo.kolmo.bias = -6.0;
    cw_lo.crown.bias = -6.0;
    cw_lo.metait.bias = -6.0;
    assert(gfork_mem::sdlc_meta_save_weights(repo[..], cw_lo));

    var n_spot: i64 = 0;
    var n_skip: i64 = 0;
    var first_rel: u8[>..] = [];
    var first_out: u8[>..] = [];
    var spot_idx: i64 = -1;
    for k in 0..24 {
        var rel: u8[>..] = []; format(rel, "clean_", k, ".goose");
        var fp: u8[>..] = []; fs::join(fp, repo[..], rel[..]);
        assert(write_file(fp[..], str("fn main() {\n    let x = ", k, ";\n    assert(x >= 0);\n}\n")[..]));
        let r = run_tool(gbin_abs, sv_abs, ["verify", "--tier=0", "--no-auto-friction", "--friction-root=.", "--format=json", rel[..]], repo[..], std_env);
        var sc = false; var sp = 0.0; var tr: i64 = -1;
        assert(r.code == 0 && parse_verify_spot_fields(r.out[..], sc, sp, tr));
        assert(sp >= 0.10 && sp < 0.12);
        if k == 0 {
            first_rel.append(rel[..]);
            first_out.append(r.out[..]);
        }
        if sc {
            assert(tr == 2);
            if spot_idx < 0 { spot_idx = k; }
            n_spot += 1;
        } else {
            assert(tr == 0);
            n_skip += 1;
        }
    }
    assert(n_spot >= 1 && n_skip >= 1 && spot_idx >= 0);

    // Deterministic replay on identical content yields byte-for-byte identical JSON receipt!
    let r_rep = run_tool(gbin_abs, sv_abs, ["verify", "--tier=0", "--no-auto-friction", "--friction-root=.", "--format=json", first_rel[..]], repo[..], std_env);
    assert(r_rep.code == 0 && trim(r_rep.out[..]) == trim(first_out[..]));

    // Content-bound PRF check: editing file contents of a spot-checked filename changes its PRF draw
    // (proving PRF is NOT filename-only!).
    var edit_rel: u8[>..] = []; format(edit_rel, "clean_", spot_idx, ".goose");
    var edit_fp: u8[>..] = []; fs::join(edit_fp, repo[..], edit_rel[..]);
    var flipped_to_skip = false;
    for salt in 100..112 {
        assert(write_file(edit_fp[..], str("fn main() {\n    let x = ", salt, ";\n    assert(x >= 0);\n}\n")[..]));
        let r_ed = run_tool(gbin_abs, sv_abs, ["verify", "--tier=0", "--no-auto-friction", "--friction-root=.", "--format=json", edit_rel[..]], repo[..], std_env);
        var sc_e = true; var sp_e = 0.0; var tr_e: i64 = -1;
        assert(r_ed.code == 0 && parse_verify_spot_fields(r_ed.out[..], sc_e, sp_e, tr_e));
        if !sc_e { flipped_to_skip = true; break; }
    }
    assert(flipped_to_skip);

    // 2. Mid-risk model (`risk ~ 0.40 < 0.62`) proves `0.10 + 0.5 * r` slope (kills `0.5 -> 0.0` mutant)!
    var cw_mid = gfork_mem::ConsultantWeights {};
    cw_mid.kolmo.bias = -0.6;
    cw_mid.crown.bias = -0.6;
    cw_mid.metait.bias = -0.6;
    assert(gfork_mem::sdlc_meta_save_weights(repo[..], cw_mid));
    let r_mid = run_tool(gbin_abs, sv_abs, ["verify", "--tier=0", "--no-auto-friction", "--friction-root=.", "--format=json", first_rel[..]], repo[..], std_env);
    var sc_m = false; var sp_m = 0.0; var tr_m: i64 = -1;
    assert(r_mid.code == 0 && parse_verify_spot_fields(r_mid.out[..], sc_m, sp_m, tr_m));
    assert(sp_m >= 0.25 && sp_m <= 0.40);

    // 3. Fix dead `if cone_fric > 0`: high-risk model on a FRESH cone (`cone_fric == 0`) deterministically
    //    escalates `req_tier=0 -> tier=2` with `spot_checked=false` & `spot_propensity=1.0`!
    var cw_hi = gfork_mem::ConsultantWeights {};
    cw_hi.kolmo.bias = 8.0;
    cw_hi.crown.bias = 8.0;
    cw_hi.metait.bias = 8.0;
    assert(gfork_mem::sdlc_meta_save_weights(repo[..], cw_hi));
    let r_hi = run_tool(gbin_abs, sv_abs, ["verify", "--tier=0", "--no-auto-friction", "--friction-root=.", "--format=json", first_rel[..]], repo[..], std_env);
    var sc_h = true; var sp_h = 0.0; var tr_h: i64 = -1;
    assert(r_hi.code == 0 && parse_verify_spot_fields(r_hi.out[..], sc_h, sp_h, tr_h));
    assert(tr_h == 2 && !sc_h && abs(sp_h - 1.0) < 1e-9);

    pass("t4_stackelberg_spotcheck_and_fresh_cone_escalation");
}

fn t5_diff_hunk_auto_mutator(gbin_abs: const u8[:], sv_abs: const u8[:], std_env: const u8[:], tmp: const u8[:]) {
    var repo: u8[>..] = []; fs::join(repo, tmp, "t5_mut");
    let _ = fs::remove_tree(repo[..]);
    assert(fs::make_dirs(repo[..]));

    var app_p: u8[>..] = []; fs::join(app_p, repo[..], "clamp_app.goose");
    assert(write_file(app_p[..], "fn main() {\n    assert(1 == 1);\n}\n"));
    git_init_commit(repo[..]);

    // 0. Clean diff -> `0/0` auto-diff PASS!
    let r_cl = run_tool(gbin_abs, sv_abs, ["mutate", "--diff-base=HEAD", "--format=json"], repo[..], std_env);
    assert(r_cl.code == 0 && find_bytes(r_cl.out[..], "\"ok\":true,\"killed\":0,\"total\":0") >= 0);

    // 1. Add boundary fn + true comment-echo duplicate (`// ` + exact 4-space code_ln!) + blank added line (`+`)
    //    + block comment/raw string non-code traps + strong tests: auto-diff mutator skips comment/raw string,
    //    advances past blank line, expands context to defeat comment-echo duplicate, & kills 3/3!
    assert(write_file(app_p[..],
        "/*\n    if x >= 999 { return true; }\n*/\nfn at_least_ten(x: i64) -> bool {\n    let s = \"\"\"\n    if x >= 888 { return true; }\n\"\"\";\n    if s.len == 0 { return false; }\n\n//     if x >= 10 { return true; }\n    if x >= 10 { return true; }\n    return false;\n}\nfn main() {\n    assert(at_least_ten(10));\n    assert(!at_least_ten(9));\n}\n"));
    let r_ok = run_tool(gbin_abs, sv_abs, ["mutate", "--diff-base=HEAD", "--jobs=2", "--format=json"], repo[..], std_env);
    assert(r_ok.code == 0 && find_bytes(r_ok.out[..], "\"ok\":true") >= 0 &&
           find_bytes(r_ok.out[..], "\"auto_diff\":true") >= 0 &&
           find_bytes(r_ok.out[..], "\"killed\":3,\"total\":3,\"survivors\":0,\"bad_spec\":0") >= 0);

    // 2. Weak test missing `x == 10` boundary -> `>=` -> `>` mutant MUST SURVIVE (`ok:false`, `survivors:1`, `bad_spec:0`)!
    assert(write_file(app_p[..],
        "fn at_least_ten(x: i64) -> bool {\n    if x >= 10 { return true; }\n    return false;\n}\nfn main() {\n    assert(at_least_ten(20));\n    assert(!at_least_ten(5));\n}\n"));
    let r_wk = run_tool(gbin_abs, sv_abs, ["mutate", "--diff-base=HEAD", "--jobs=2", "--format=json"], repo[..], std_env);
    assert(r_wk.code != 0 && find_bytes(r_wk.out[..], "\"ok\":false") >= 0 &&
           find_bytes(r_wk.out[..], "\"killed\":1,\"total\":2,\"survivors\":1,\"bad_spec\":0") >= 0);

    // 3. Nonexistent `--target` MUST fail closed as `BAD_SPEC` (NEVER vacuous `KILLED`!)!
    let r_nt = run_tool(gbin_abs, sv_abs, ["mutate", "--diff-base=HEAD", "--target=no_such_test.goose", "--jobs=1", "--format=json"], repo[..], std_env);
    assert(r_nt.code != 0 && find_bytes(r_nt.out[..], "\"killed\":0") >= 0 && find_bytes(r_nt.out[..], "\"bad_spec\":2") >= 0);

    // 4. CLI fail-closed guards: unsafe ref, `--spec` + `--diff-base` mutual exclusion, and `--max-mutants=0`!
    assert(run_tool(gbin_abs, sv_abs, ["mutate", "--diff-base=--evil", "--format=json"], repo[..], std_env).code == 2);
    assert(run_tool(gbin_abs, sv_abs, ["mutate", "--spec=a.json", "--diff-base=HEAD", "--format=json"], repo[..], std_env).code == 2);
    assert(run_tool(gbin_abs, sv_abs, ["mutate", "--diff-base=HEAD", "--max-mutants=0", "--format=json"], repo[..], std_env).code == 2);

    pass("t5_diff_hunk_auto_mutator");
}

fn main() {
    var gbin: u8[>..] = [];
    resolve_goose_exe(gbin);
    var gbin_abs: u8[>..] = []; assert(fs::abs(gbin_abs, gbin[..]));
    var sv_abs: u8[>..] = [];   assert(fs::abs(sv_abs, "tools/sdlc_verify.goose"));
    var gmem_abs: u8[>..] = []; assert(fs::abs(gmem_abs, "tools/cli/gmem.goose"));
    var std_abs: u8[>..] = [];  assert(fs::abs(std_abs, "stdlib"));
    var std_env: u8[>..] = [];  format(std_env, "GOOSE_STDLIB=", std_abs[..], "\0");

    var tmp: u8[>..] = [];
    format(tmp, temp_dir(), "/gfork_p54a_antigame_", pid(), "_", clock_ns());
    assert(fs::make_dirs(tmp[..]));
    defer { let _ = fs::remove_tree(tmp[..]); }

    t0_sdlc_verify_selftest(gbin_abs[..], sv_abs[..]);
    t1_tautology_ban_and_test_assert_shrink(gbin_abs[..], sv_abs[..], std_env[..], tmp[..]);
    t2_lexicographic_stage_bands_and_structural_reuse(tmp[..]);
    t3_stale_verify_merge_block_and_reverify(gbin_abs[..], gmem_abs[..], tmp[..]);
    t4_stackelberg_spotcheck_and_fresh_cone_escalation(gbin_abs[..], sv_abs[..], std_env[..], tmp[..]);
    t5_diff_hunk_auto_mutator(gbin_abs[..], sv_abs[..], std_env[..], tmp[..]);
    print("ALL 6/6 54A-SDLC-ANTI-GAMING-GATE CHECKS PASSED!\n");
}
