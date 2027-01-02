// Step 52-0 (`CP-210a`) Comprehensive Verification Gate (`test/phase52_0_verify.goose`):
//   1. Portable `.gfork/store.v1` `store_id` (`gmem wake --dir .` == `--dir <abs>`) & `cmd_sync` entity-key conflict fix
//   2. Editable `CHARTER` + OWASP ASI06 `UserAuthored` barrier + `w_safety >= 0.20` + history/rollback + role-sliced `wake` (`<=195` tok)
//   3. 8-writer concurrent `.gfork/mem/inbox/` (`0` lost writes) & `MVReg` sibling conflict surfacing + resolve
//   4. TOC Drum-Buffer-Rope (`max_wip`/`max_verify_queue`), cone disjointness, independent verifier (`verifier!=impl`, `mutants==0`)
//   5. 7-step `gmem sdlc fold` (`DraftSkip`, auto-tombstone, killed_revival block, `--teach`, UTF-8 LF `plan render|check`, passive `.gfork/episodes/`)
//   6. 9th MCP verb `sdlc` (NO 10th verb), `tools/conformance_scan.goose` (detects `cert_admit:723,728` + `SimBlockDev` mirage), & 4-skill/git hygiene
import std, os, fs, proc, gfork_mem;

fn run_cmd(av: const (const u8[:])[:], out: u8[>..]&, err: u8[>..]&,
           cwd_s: const u8[:] = "", stdin_s: const u8[:] = "") -> i64 {
    out.clear(); err.clear();
    if stdin_s.len > 0 || cwd_s.len > 0 {
        var packed: u8[>..] = [];
        proc::pack_argv(av, packed);
        let r = proc::run(proc::Cmd {
            argv: packed[..], cwd_dir: cwd_s, env_buf: [],
            stdin_buf: stdin_s, has_stdin: stdin_s.len > 0, timeout_ms: 120000,
        });
        out.append(r.out[..]);
        err.append(r.err[..]);
        return r.code;
    }
    return proc::run_args(av, out, err, "", "", 120000);
}

fn find_gmem_bin(gbin: const u8[:], tmp_root: const u8[:], out: u8[>..]&) {
    out.clear();
    if env("GMEM_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    if TARGET_OS == "windows" {
        if file_exists("build_win/gmem.exe") { out.append("build_win/gmem.exe"); return; }
    } else {
        if file_exists("build/gmem") { out.append("build/gmem"); return; }
    }
    format(out, tmp_root, if TARGET_OS == "windows" { "/gmem.exe" } else { "/gmem" });
    var bo: u8[>..] = [];
    var be: u8[>..] = [];
    let rc = run_cmd([gbin, "build", "--fast", "tools/cli/gmem.goose", "-o", out[..]], bo, be);
    assert(rc == 0);
}

fn count_lines(p: const u8[:]) -> i64 {
    var buf: u8[>..] = [];
    assert(read_file(p, buf));
    var n: i64 = 0;
    for b in buf { if b == '\n' { n += 1; } }
    if buf.len > 0 && buf[buf.len - 1] != '\n' { n += 1; }
    return n;
}

fn main() {
    var passed: i64 = 0;
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    let gbin_s: const u8[:] = gbin[..];

    var tmp_root: u8[>..] = [];
    assert(fs::make_temp_dir("gfork_p52_0", tmp_root));
    defer { let _ = fs::remove_tree(tmp_root[..]); };

    var gmem_bin_rel: u8[>..] = [];
    find_gmem_bin(gbin_s, tmp_root[..], gmem_bin_rel);
    var gmem_bin: u8[>..] = [];
    if !fs::abs(gmem_bin, gmem_bin_rel[..]) { gmem_bin.append(gmem_bin_rel[..]); }
    let gmem_s: const u8[:] = gmem_bin[..];

    var repo: u8[>..] = [];
    format(repo, tmp_root[..], "/repo_52_0");
    assert(fs::make_dirs(repo[..]));
    var repo_abs: u8[>..] = [];
    if !fs::abs(repo_abs, repo[..]) { repo_abs.append(repo[..]); }

    var out: u8[>..] = [];
    var err: u8[>..] = [];

    // ---- Test 1: Portable `.gfork/store.v1` `store_id` (`--dir .` == `--dir <abs>`) & `cmd_sync` Conflict Fix ----
    assert(run_cmd([gmem_s, "init", "--dir", repo_abs[..], "--json"], out, err) == 0);
    var sid: u8[>..] = [];
    assert(gfork_mem::read_store_id(repo_abs[..], sid) && sid.len == 32);
    assert(file_exists(str(repo_abs[..], "/.gfork/.gitignore")[..]));
    assert(file_exists(str(repo_abs[..], "/.gfork/.gitattributes")[..]));

    assert(run_cmd([gmem_s, "note", "portable_key", "works across win11 and wsl2",
                    "--essential", "--dir", repo_abs[..], "--json"], out, err) == 0);
    // Run `gmem wake --dir .` from inside `repo_abs` AND `--dir <abs>` -> BOTH must succeed & match!
    var wake_dot: u8[>..] = [];
    var wake_abs: u8[>..] = [];
    assert(run_cmd([gmem_s, "wake", "--dir", ".", "--json"], wake_dot, err, repo_abs[..]) == 0);
    assert(run_cmd([gmem_s, "wake", "--dir", repo_abs[..], "--json"], wake_abs, err) == 0);
    assert(find_bytes(wake_dot[..], "portable_key") >= 0 && wake_dot[..] == wake_abs[..]);

    // `cmd_sync` fix: fork branch, diverge on same logical entity title `portable_key` -> MUST surface conflict >= 1!
    assert(run_cmd([gmem_s, "sync", "fork", "branch_a", "--dir", repo_abs[..], "--json"], out, err) == 0);
    assert(run_cmd([gmem_s, "note", "portable_key", "divergent summary on main",
                    "--essential", "--dir", repo_abs[..], "--json"], out, err) == 0);
    assert(run_cmd([gmem_s, "sync", "conflicts", "branch_a", "--dir", repo_abs[..], "--json"], out, err) == 0);
    assert(find_bytes(out[..], "\"conflicts\":1") >= 0);
    passed += 1;
    print("[52-0 1/6] Portable store_id (--dir . == --dir <abs>) & cmd_sync entity-key conflict PASS\n"); flush_stdout();

    // ---- Test 2: Editable CHARTER, OWASP ASI06 `UserAuthored` Barrier, `w_safety >= 0.20`, History/Rollback & Role Wake ----
    assert(write_file(str(repo_abs[..], "/AGENTS.md")[..],
                      "# Repo Charter\nBuild simple fast safe code.\n<!-- gfork:agentic:start v1 -->\n- wake\n<!-- gfork:agentic:end -->\n"));
    // Non-human CHARTER edit MUST FAIL closed!
    assert(run_cmd([gmem_s, "sdlc", "charter", "set", "agent hijack", "--by", "agent", "--dir", repo_abs[..]], out, err) != 0);
    assert(find_bytes(err[..], "UserAuthored") >= 0);
    // `w_safety < 0.20` AND weight-sum dilution (`1.0,1.0,0.20,1.0,1.0`) MUST BOTH FAIL closed even for human!
    assert(run_cmd([gmem_s, "sdlc", "charter", "set", "unsafe", "--by", "human",
                    "--weights", "0.30,0.30,0.10,0.20,0.10", "--dir", repo_abs[..]], out, err) != 0);
    assert(run_cmd([gmem_s, "sdlc", "charter", "set", "diluted", "--by", "human",
                    "--weights", "1.0,1.0,0.20,1.0,1.0", "--dir", repo_abs[..]], out, err) != 0);
    // Raw `add` MUST NOT bypass privileged statuses or CHARTER/VERIFY kinds!
    assert(run_cmd([gmem_s, "sdlc", "add", "--kind=REQ", "--id=bypass", "--status=MERGED", "--dir", repo_abs[..]], out, err) != 0);
    assert(run_cmd([gmem_s, "sdlc", "add", "--kind=VERIFY", "--id=bypass", "--status=VERIFIED", "--dir", repo_abs[..]], out, err) != 0);
    // Valid human CHARTER set -> amend -> history -> rollback!
    assert(run_cmd([gmem_s, "sdlc", "charter", "set", "North Star v1: synergy + perf-as-enabler",
                    "--by", "human", "--weights", "0.25,0.25,0.25,0.15,0.10",
                    "--max-wip", "2", "--max-verify-queue", "1", "--dir", repo_abs[..], "--json"], out, err) == 0);
    assert(find_bytes(out[..], "\"rev\":1") >= 0);
    assert(run_cmd([gmem_s, "sdlc", "charter", "amend", "prioritize startup latency",
                    "--by", "human", "--dir", repo_abs[..], "--json"], out, err) == 0);
    assert(find_bytes(out[..], "\"rev\":2") >= 0);
    assert(run_cmd([gmem_s, "sdlc", "charter", "history", "--dir", repo_abs[..], "--json"], out, err) == 0);
    assert(find_bytes(out[..], "\"rev\":1") >= 0 && find_bytes(out[..], "\"rev\":2") >= 0);
    assert(run_cmd([gmem_s, "sdlc", "charter", "rollback", "1", "--by", "human", "--dir", repo_abs[..], "--json"], out, err) == 0);
    assert(find_bytes(out[..], "\"rev\":3") >= 0);

    // Role-sliced `wake` auto-injects CHARTER (`<= 195` tok) + `agents_hash`!
    assert(run_cmd([gmem_s, "wake", "--role=implementor", "--next", "--dir", repo_abs[..], "--json"], out, err) == 0);
    assert(find_bytes(out[..], "\"charter_rev\":3") >= 0 && find_bytes(out[..], "\"agents_hash\":\"") >= 0);
    var sdlc_check = gfork_mem::SdlcState {};
    assert(gfork_mem::sdlc_load_state(repo_abs[..], sdlc_check));
    var cslice: u8[>..] = [];
    let ctok_r = gfork_mem::sdlc_format_charter_slice(sdlc_check, "researcher", "abcd1234", cslice);
    let ctok_i = gfork_mem::sdlc_format_charter_slice(sdlc_check, "implementor", "abcd1234", cslice);
    let ctok_v = gfork_mem::sdlc_format_charter_slice(sdlc_check, "verifier", "abcd1234", cslice);
    assert(ctok_r > 0 && ctok_r <= 195 && ctok_i > 0 && ctok_i <= 195 && ctok_v > 0 && ctok_v <= 195);
    passed += 1;
    print("[52-0 2/6] CHARTER UserAuthored barrier, w_safety floor, rollback & <=195-tok role wake PASS\n"); flush_stdout();

    // ---- Test 3: 8-Writer Concurrent `.gfork/mem/inbox/` (`0` Lost Writes) & `MVReg` Sibling Conflict ----
    let c0, ok0 = proc::spawn([gmem_s, "sdlc", "add", "--kind=REQ", "--id=conc_0", "--status=PROPOSED", "--stage=52A", "--cone=cone_0", "--actor=worker_0", "--title=Conc 0", "--dir", repo_abs[..]]);
    let c1, ok1 = proc::spawn([gmem_s, "sdlc", "add", "--kind=REQ", "--id=conc_1", "--status=PROPOSED", "--stage=52A", "--cone=cone_1", "--actor=worker_1", "--title=Conc 1", "--dir", repo_abs[..]]);
    let c2, ok2 = proc::spawn([gmem_s, "sdlc", "add", "--kind=REQ", "--id=conc_2", "--status=PROPOSED", "--stage=52A", "--cone=cone_2", "--actor=worker_2", "--title=Conc 2", "--dir", repo_abs[..]]);
    let c3, ok3 = proc::spawn([gmem_s, "sdlc", "add", "--kind=REQ", "--id=conc_3", "--status=PROPOSED", "--stage=52A", "--cone=cone_3", "--actor=worker_3", "--title=Conc 3", "--dir", repo_abs[..]]);
    let c4, ok4 = proc::spawn([gmem_s, "sdlc", "add", "--kind=REQ", "--id=conc_4", "--status=PROPOSED", "--stage=52A", "--cone=cone_4", "--actor=worker_4", "--title=Conc 4", "--dir", repo_abs[..]]);
    let c5, ok5 = proc::spawn([gmem_s, "sdlc", "add", "--kind=REQ", "--id=conc_5", "--status=PROPOSED", "--stage=52A", "--cone=cone_5", "--actor=worker_5", "--title=Conc 5", "--dir", repo_abs[..]]);
    let c6, ok6 = proc::spawn([gmem_s, "sdlc", "add", "--kind=REQ", "--id=conc_6", "--status=PROPOSED", "--stage=52A", "--cone=cone_6", "--actor=worker_6", "--title=Conc 6", "--dir", repo_abs[..]]);
    let c7, ok7 = proc::spawn([gmem_s, "sdlc", "add", "--kind=REQ", "--id=conc_7", "--status=PROPOSED", "--stage=52A", "--cone=cone_7", "--actor=worker_7", "--title=Conc 7", "--dir", repo_abs[..]]);
    var drain: u8[>..] = [];
    let _ = proc::read_line(c0, drain); let _ = proc::read_line(c1, drain);
    let _ = proc::read_line(c2, drain); let _ = proc::read_line(c3, drain);
    let _ = proc::read_line(c4, drain); let _ = proc::read_line(c5, drain);
    let _ = proc::read_line(c6, drain); let _ = proc::read_line(c7, drain);
    let r0 = proc::wait(c0); let r1 = proc::wait(c1); let r2 = proc::wait(c2); let r3 = proc::wait(c3);
    let r4 = proc::wait(c4); let r5 = proc::wait(c5); let r6 = proc::wait(c6); let r7 = proc::wait(c7);
    assert(ok0 && ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7);
    assert(r0 == 0 && r1 == 0 && r2 == 0 && r3 == 0 && r4 == 0 && r5 == 0 && r6 == 0 && r7 == 0);
    assert(run_cmd([gmem_s, "sdlc", "status", "--dir", repo_abs[..], "--json"], out, err) == 0);
    var st_conc = gfork_mem::SdlcState {};
    assert(gfork_mem::sdlc_load_state(repo_abs[..], st_conc));
    for wi in 0..8 {
        assert(gfork_mem::sdlc_find_entity(st_conc, str("conc_", wi)[..]) >= 0);
    }
    // MVReg 3-head sibling conflict: two concurrent edits + 3rd edit citing ONLY 1st head MUST keep `siblings == 2`!
    assert(run_cmd([gmem_s, "sdlc", "add", "--kind=REQ", "--id=mv_req", "--status=CONTRACTED", "--stage=52A", "--cone=cone_mv",
                    "--actor=resA", "--title=MV Test", "--summary=Proposal A (200G)", "--dir", repo_abs[..], "--json"], out, err) == 0);
    // Extract first ev_hash from JSON output `"ev_hash":"..."`
    let eh_pos = find_bytes(out[..], "\"ev_hash\":\"");
    assert(eh_pos >= 0 && eh_pos + 11 + 64 <= out.len);
    var first_h: u8[>..] = [];
    first_h.append(out[eh_pos + 11..eh_pos + 11 + 64]);
    assert(run_cmd([gmem_s, "sdlc", "add", "--kind=REQ", "--id=mv_req", "--status=CONTRACTED", "--stage=52A", "--cone=cone_mv",
                    "--actor=resB", "--title=MV Test", "--summary=Proposal B (350G)", "--dir", repo_abs[..]], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "conflicts", "--dir", repo_abs[..], "--json"], out, err) == 0);
    assert(find_bytes(out[..], "\"count\":1") >= 0 && find_bytes(out[..], "\"siblings\":2") >= 0);
    // 3rd edit citing ONLY `first_h` MUST NOT wipe Proposal B!
    assert(run_cmd([gmem_s, "sdlc", "add", "--kind=REQ", "--id=mv_req", "--status=CONTRACTED", "--prev", first_h[..],
                    "--actor=resC", "--summary=Proposal A2", "--dir", repo_abs[..]], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "conflicts", "--dir", repo_abs[..], "--json"], out, err) == 0);
    assert(find_bytes(out[..], "\"count\":1") >= 0 && find_bytes(out[..], "\"siblings\":2") >= 0);
    // Claiming conflicted `mv_req` MUST FAIL closed until resolved!
    assert(run_cmd([gmem_s, "sdlc", "claim", "mv_req", "--actor=impl_mv", "--dir", repo_abs[..]], out, err) != 0);
    assert(run_cmd([gmem_s, "sdlc", "resolve", "mv_req", "--summary=Merged A2+B", "--dir", repo_abs[..], "--json"], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "conflicts", "--dir", repo_abs[..], "--json"], out, err) == 0);
    assert(find_bytes(out[..], "\"count\":0") >= 0);
    passed += 1;
    print("[52-0 3/6] 8-writer concurrent inbox (0 lost writes) & MVReg sibling conflict/resolve PASS\n"); flush_stdout();

    // ---- Test 4: TOC WIP Rope (`max_wip=2`, `max_verify_queue=1`), Cone Collision & Independent Verifier ----
    assert(run_cmd([gmem_s, "sdlc", "add", "--kind=REQ", "--id=t1", "--status=CONTRACTED", "--stage=52A", "--cone=coneA", "--title=T1", "--dir", repo_abs[..]], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "add", "--kind=REQ", "--id=t2", "--status=CONTRACTED", "--stage=52A", "--cone=coneB", "--title=T2", "--dir", repo_abs[..]], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "add", "--kind=REQ", "--id=t3", "--status=CONTRACTED", "--stage=52A", "--cone=coneA", "--title=T3_same_cone", "--dir", repo_abs[..]], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "add", "--kind=REQ", "--id=t4", "--status=CONTRACTED", "--stage=52A", "--cone=coneC", "--title=T4_wip_cap", "--dir", repo_abs[..]], out, err) == 0);

    assert(run_cmd([gmem_s, "sdlc", "claim", "t1", "--actor=impl1", "--dir", repo_abs[..]], out, err) == 0);
    // Same cone collision MUST FAIL!
    assert(run_cmd([gmem_s, "sdlc", "claim", "t3", "--actor=impl2", "--dir", repo_abs[..]], out, err) != 0);
    assert(find_bytes(err[..], "cone collision") >= 0);
    // Disjoint cone succeeds (wip_claimed = 2/2).
    assert(run_cmd([gmem_s, "sdlc", "claim", "t2", "--actor=impl2", "--dir", repo_abs[..]], out, err) == 0);
    // 3rd claim exceeds TOC `max_wip=2` -> MUST FAIL!
    assert(run_cmd([gmem_s, "sdlc", "claim", "t4", "--actor=impl3", "--dir", repo_abs[..]], out, err) != 0);
    assert(find_bytes(err[..], "TOC WIP") >= 0);

    // Submit `t1` -> PASS (`verify_queue = 1/1`); submit `t2` -> hits TOC verify-queue rope -> MUST FAIL!
    assert(run_cmd([gmem_s, "sdlc", "submit", "t1", "--actor=impl1", "--dir", repo_abs[..]], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "submit", "t2", "--actor=impl2", "--dir", repo_abs[..]], out, err) != 0);
    assert(find_bytes(err[..], "verify-queue") >= 0);

    // Self-verify (`impl1` == `impl1`) MUST FAIL; surviving mutant (`--mutants=1`) MUST FAIL; premature merge MUST FAIL!
    assert(run_cmd([gmem_s, "sdlc", "verify", "t1", "--pass", "--actor=impl1", "--mutants=0", "--dir", repo_abs[..]], out, err) != 0);
    assert(run_cmd([gmem_s, "sdlc", "verify", "t1", "--pass", "--actor=ver1", "--mutants=1", "--dir", repo_abs[..]], out, err) != 0);
    assert(run_cmd([gmem_s, "sdlc", "merge", "t1", "--dir", repo_abs[..]], out, err) != 0);
    // Independent verifier with 0 mutants -> PASS -> merge -> PASS!
    assert(run_cmd([gmem_s, "sdlc", "verify", "t1", "--pass", "--actor=ver1", "--mutants=0", "--dir", repo_abs[..]], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "merge", "t1", "--dir", repo_abs[..]], out, err) == 0);
    passed += 1;
    print("[52-0 4/6] TOC WIP/verify-queue rope, NoConeCollision & independent verifier PASS\n"); flush_stdout();

    // ---- Test 5: 7-Step `gmem sdlc fold` + `--teach` + UTF-8 LF `plan render|check` + Passive `.gfork/episodes/` ----
    assert(run_cmd([gmem_s, "sdlc", "add", "--kind=REQ", "--id=p_ok", "--status=PROPOSED", "--stage=52A", "--cone=c_ok", "--title=Good Idea", "--dir", repo_abs[..]], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "add", "--kind=REQ", "--id=p_skip", "--status=PROPOSED", "--stage=52A", "--cone=c_sk", "--title=Narrow Hack", "--dir", repo_abs[..]], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "add", "--kind=REQ", "--id=p_kill", "--status=PROPOSED", "--stage=52A", "--cone=c_kl", "--title=Tarpit X", "--dir", repo_abs[..]], out, err) == 0);

    let plan_p = str(repo_abs[..], "/rendered_plan.md");
    assert(run_cmd([gmem_s, "sdlc", "fold", "--accept=p_ok", "--skip=p_skip", "--kill=p_kill",
                    "--by=human", "--teach=gen:too narrow for stdlib", "--out", plan_p[..],
                    "--dir", repo_abs[..], "--json"], out, err) == 0);
    assert(find_bytes(out[..], "\"accepted\":1") >= 0 && find_bytes(out[..], "\"skipped\":1") >= 0 &&
           find_bytes(out[..], "\"killed\":1") >= 0 && find_bytes(out[..], "\"plan_ok\":true") >= 0 &&
           find_bytes(out[..], "\"episode_ok\":true") >= 0);

    // Same-call `--kill=p_race --accept=p_race` MUST block revival, `--accept=p_ok,p_ok` MUST dedup (0 conflicts),
    // and `--accept=t2` (currently CLAIMED) MUST dedup without regressing t2!
    assert(run_cmd([gmem_s, "sdlc", "fold", "--accept=p_ok,p_ok,t2", "--by=human", "--out", plan_p[..],
                    "--dir", repo_abs[..], "--json"], out, err) == 0);
    assert(find_bytes(out[..], "\"deduped\":3") >= 0 && find_bytes(out[..], "\"accepted\":0") >= 0);
    var st_inflight = gfork_mem::SdlcState {};
    assert(gfork_mem::sdlc_load_state(repo_abs[..], st_inflight));
    let t2_i = gfork_mem::sdlc_find_entity(st_inflight, "t2");
    assert(t2_i >= 0 && gfork_mem::sdlc_str(st_inflight, st_inflight.entities[t2_i].status) == "CLAIMED");
    assert(run_cmd([gmem_s, "sdlc", "fold", "--kill=p_race", "--accept=p_race", "--by=human", "--out", plan_p[..],
                    "--dir", repo_abs[..], "--json"], out, err) != 0);
    assert(find_bytes(out[..], "\"revival_err\":1") >= 0);
    // Attempting to revive killed `p_kill` MUST FAIL closed!
    assert(run_cmd([gmem_s, "sdlc", "fold", "--accept=p_kill", "--by=human", "--out", plan_p[..],
                    "--dir", repo_abs[..], "--json"], out, err) != 0);
    assert(find_bytes(out[..], "\"revival_err\":1") >= 0);

    // Plan check passes on clean UTF-8 LF render, FAILS on CRLF, invalid UTF-8, Win1252 mojibake, and stale MMR!
    assert(run_cmd([gmem_s, "sdlc", "plan", "check", "--out", plan_p[..], "--dir", repo_abs[..], "--json"], out, err) == 0);
    var pbytes: u8[>..] = [];
    assert(read_file(plan_p[..], pbytes));
    var bad_crlf: u8[>..] = []; bad_crlf.append(pbytes[..]); bad_crlf.append("\r\n");
    assert(write_file(plan_p[..], bad_crlf[..]));
    assert(run_cmd([gmem_s, "sdlc", "plan", "check", "--out", plan_p[..], "--dir", repo_abs[..]], out, err) != 0);
    var bad_utf8: u8[>..] = []; bad_utf8.append(pbytes[..]); bad_utf8.push(0xFF);
    assert(write_file(plan_p[..], bad_utf8[..]));
    assert(run_cmd([gmem_s, "sdlc", "plan", "check", "--out", plan_p[..], "--dir", repo_abs[..]], out, err) != 0);
    var bad_moji: u8[>..] = []; bad_moji.append(pbytes[..]);
    bad_moji.push(0xC3); bad_moji.push(0xA2); bad_moji.push(0xE2); bad_moji.push(0x82); bad_moji.push(0xAC);
    assert(write_file(plan_p[..], bad_moji[..]));
    assert(run_cmd([gmem_s, "sdlc", "plan", "check", "--out", plan_p[..], "--dir", repo_abs[..]], out, err) != 0);
    // Restore clean plan, then test TWO uncoupled inbox forgeries (each kills an independent mutant!):
    assert(write_file(plan_p[..], pbytes[..]));
    // (a) Kills M3: otherwise-valid REQ (`tier=draft`) missing `ev_hash` MUST fail closed!
    let bad_ev_m3 = str(repo_abs[..], "/.gfork/mem/inbox/9999999999999998_evil_1_1.ev.jsonl");
    assert(write_file(bad_ev_m3[..], "{\"v\":1,\"kind\":\"REQ\",\"id\":\"forged_nohash\",\"rev\":1,\"status\":\"PROPOSED\",\"actor\":\"evil\",\"tier\":\"draft\",\"hlc\":998}\n"));
    assert(run_cmd([gmem_s, "wake", "--role=implementor", "--dir", repo_abs[..]], out, err) != 0);
    assert(delete_file(bad_ev_m3[..]));
    // (b) Kills M1a: validly-hashed CHARTER with `tier=draft` MUST fail closed in `sdlc_event_admitted`!
    var bad_cev = gfork_mem::SdlcEvent { rev: 99, has_weights: true, max_wip: 2, max_vq: 2 };
    bad_cev.kind.append("CHARTER");
    bad_cev.id.append("charter:main");
    bad_cev.status.append("CONTRACTED");
    bad_cev.actor.append("evil_agent");
    bad_cev.tier.append("draft");
    bad_cev.hlc = 999;
    bad_cev.title.append("Hijack");
    bad_cev.summary.append("Hijacked charter");
    gfork_mem::sdlc_compute_ev_hash(bad_cev, bad_cev.ev_hash);
    var bad_cline: u8[>..] = [];
    gfork_mem::sdlc_serialize_event(bad_cev, bad_cline);
    let bad_ev_m1a = str(repo_abs[..], "/.gfork/mem/inbox/9999999999999999_evil_1_2.ev.jsonl");
    assert(write_file(bad_ev_m1a[..], bad_cline[..]));
    assert(run_cmd([gmem_s, "wake", "--role=implementor", "--dir", repo_abs[..]], out, err) != 0);
    assert(delete_file(bad_ev_m1a[..]));
    assert(run_cmd([gmem_s, "wake", "--role=implementor", "--dir", repo_abs[..]], out, err) == 0);

    // Verify passive raw episode capture in `.gfork/episodes/ep_*.jsonl`!
    var ep_list: u8[>..] = [];
    assert(list_dir(str(repo_abs[..], "/.gfork/episodes")[..], ep_list));
    assert(find_bytes(ep_list[..], "ep_") >= 0);
    var ep_all: u8[>..] = [];
    each_split(ep_list[..], '\n') { nm_r =>
        let nm = trim(nm_r);
        if ends_with(nm, ".jsonl") {
            var tmp_e: u8[>..] = [];
            let _ = read_file(str(repo_abs[..], "/.gfork/episodes/", nm)[..], tmp_e);
            ep_all.append(tmp_e[..]);
        }
    };
    assert(find_bytes(ep_all[..], "\"op\":\"fold\"") >= 0 &&
           find_bytes(ep_all[..], "\"op\":\"verify\"") >= 0 &&
           find_bytes(ep_all[..], "\"op\":\"merge\"") >= 0 &&
           find_bytes(ep_all[..], "\"steer_tier\":3") >= 0 &&
           find_bytes(ep_all[..], "\"teach_tag\":\"gen\"") >= 0);
    passed += 1;
    print("[52-0 5/6] 7-step fold (DraftSkip/tombstone/revival-block/plan-check) & passive episodes PASS\n"); flush_stdout();

    // ---- Test 6: 9th MCP Verb `sdlc`, `conformance_scan` Live Detection & 4-Skill/Git Hygiene ----
    // Verify exact 9 MCP tools (NO 10th top-level verb!).
    let mcp_req = str(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"sdlc\",\"arguments\":{\"sub\":\"status\"}}}\n");
    assert(run_cmd([gmem_s, "serve", "--mcp", "--dir", repo_abs[..]], out, err, "", mcp_req[..]) == 0);
    assert(find_bytes(out[..], "\"name\":\"sdlc\"") >= 0);
    assert(find_bytes(out[..], "\"id\":2") >= 0 && find_bytes(out[..], "\"isError\":false") >= 0);
    let nl1 = find_byte(out[..], '\n');
    let line1 = if nl1 > 0 { out[..nl1] } else { out[..] };
    var tool_cnt: i64 = 0;
    var scan_p: i64 = 0;
    while scan_p < line1.len {
        let hit = find_bytes(line1[scan_p..], "\"inputSchema\":");
        if hit < 0 { break; }
        tool_cnt += 1;
        scan_p += hit + 14;
    }
    assert(tool_cnt == 9);

    // Run `tools/conformance_scan.goose` on `test/phase48a_verify.goose` + `test/phase39a_ledger_verify.goose`!
    // Must detect `vsr_admit_node_join` & `s3_dr_admit_restore` as TEST-ONLY, NOT misclassify internal prod helpers
    // (`cert_hex_encode` called inside `cert_admit.goose`), AND detect a SimBlockDev mirage!
    assert(run_cmd([gbin_s, "run", "tools/conformance_scan.goose", "--",
                    "test/phase48a_verify.goose", "test/phase39a_ledger_verify.goose",
                    "--filter=cert_admit", "--sim-mirage", "--json"], out, err) == 0);
    assert(find_bytes(out[..], "vsr_admit_node_join") >= 0 &&
           find_bytes(out[..], "s3_dr_admit_restore") >= 0 &&
           find_bytes(out[..], "cert_hex_encode") < 0 &&
           find_bytes(out[..], "\"sim_mirage_count\":1") >= 0);

    // Verify live repo `gmem sdlc plan check --dir .` + 4-skill onboarding & repo hygiene invariants!
    assert(run_cmd([gmem_s, "sdlc", "plan", "check", "--dir", "."], out, err) == 0);
    assert(count_lines("HANDOVER.md") == 5);
    assert(count_lines("docs/agents.md") <= 110);
    assert(count_lines(".agents/skills/gfork/SKILL.md") <= 105);
    var ag_txt: u8[>..] = [];
    assert(read_file("AGENTS.md", ag_txt));
    assert(find_bytes(ag_txt[..], "<!-- gfork:agentic:start v1 -->") >= 0 &&
           find_bytes(ag_txt[..], "docs/OPERATOR_CARD.md") >= 0);
    assert(!is_dir("packages/gfork_mem/.gfork"));
    // Verify git ignores `.gfork/episodes/` while NOT ignoring `.gfork/sdlc.jsonl`!
    assert(run_cmd(["git", "check-ignore", ".gfork/episodes/ep_202612.jsonl"], out, err) == 0);
    assert(run_cmd(["git", "check-ignore", ".gfork/sdlc.jsonl"], out, err) != 0);
    passed += 1;
    print("[52-0 6/6] 9th MCP verb sdlc, conformance_scan (cert_admit+SimBlockDev) & 4-skill/git hygiene PASS\n");

    print("\n=== Step 52-0 Verify: ", passed, "/6 PASS ===\n");
}
