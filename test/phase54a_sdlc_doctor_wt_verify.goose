// Stage 54A (`54A-SDLC-DOCTOR-AND-WT-SLOTS`): Zero-LLM Swarm Self-Healing Verification Suite
//   T1: O(1) bounded PR #1 fences (`pr-live`, `pr-recent`, `pr-queue`) + auto-shrink <=25KB + 22KB warn + unpaired fail-closed + `pr-sync`
//   T2: Clock-skew safe TTL (`sdlc_is_stale_mtime_ns`), protected `.work/` classifiers, `wt_w{1..3}` slot validation & amortized `cas_gc.stamp`
//   T3: `<0.1 ms` `STALE_BIN` detector (clock-skew safe & warn-only; never overwrites running binary!)
//   T4: 1-command warm worktree slots (`wt open|reset|prune|status`) + seeded `goose_home` + Hazard #1 dirty-wt wipe fail-closed
//   T5: Post-lock `land` amortized CAS GC stamp + clean `land.lock.d` release
//   T6: `gmem sdlc doctor [--fix] [--json]` (0 false PID-reap on active claims, protected `.work/` preserved, deadlocked_deps caught)
//   T7: MCP 9-verb invariant (`tools/list` has exact 9 verbs, 0 10th verb)
import std, os, fs, proc, json, test;
import gfork_mem;

fn run_cmd(av: const (const u8[:])[:], out: u8[>..]&, err: u8[>..]&, stdin_s: const u8[:] = "",
           cwd_s: const u8[:] = "") -> i64 {
    out.clear(); err.clear();
    var packed: u8[>..] = [];
    proc::pack_argv(av, packed);
    let r = proc::run(proc::Cmd {
        argv:      packed[..], cwd_dir: cwd_s, env_buf: [], stdin_buf: stdin_s,
        has_stdin: stdin_s.len > 0, timeout_ms: 120000,
    });
    out.append(r.out[..]);
    err.append(r.err[..]);
    return r.code;
}

fn build_test_gmem(gbin: const u8[:], tmp_root: const u8[:], out: u8[>..]&) {
    out.clear();
    if env("GMEM_TEST_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    format(out, tmp_root, if TARGET_OS == "windows" { "/gmem_54a_doc.exe" } else { "/gmem_54a_doc" });
    var bo: u8[>..] = []; var be: u8[>..] = [];
    let rc = run_cmd([gbin, "build", "-O2", "--no-z3", "--no-bce", "tools/cli/gmem.goose", "-o", out[..]], bo, be);
    if rc != 0 { eprint("build gmem_54a_doc failed: ", be[..]); }
    assert(rc == 0);
}

fn init_git_repo(repo: const u8[:]) {
    var o: u8[>..] = []; var e: u8[>..] = [];
    assert(fs::make_dirs(repo));
    assert(run_cmd(["git", "-C", repo, "init", "-b", "fork"], o, e) == 0);
    assert(run_cmd(["git", "-C", repo, "config", "core.autocrlf", "false"], o, e) == 0);
    assert(run_cmd(["git", "-C", repo, "config", "user.email", "test@gfork.local"], o, e) == 0);
    assert(run_cmd(["git", "-C", repo, "config", "user.name", "GforkTest"], o, e) == 0);
    var p_gi: u8[>..] = []; fs::join(p_gi, repo, ".gitignore");
    assert(write_file(p_gi[..], ".work/\n.gfork/\n"));
    var p_rm: u8[>..] = []; fs::join(p_rm, repo, "README.md");
    assert(write_file(p_rm[..], "# Test Repo\n<!-- gfork:live-snapshot:start -->\nold\n<!-- gfork:live-snapshot:end -->\n"));
    var p_a: u8[>..] = []; fs::join(p_a, repo, "a.goose");
    assert(write_file(p_a[..], "fn a() -> i64 { return 1; }\n"));
    assert(run_cmd(["git", "-C", repo, "add", ".gitignore", "README.md", "a.goose"], o, e) == 0);
    assert(run_cmd(["git", "-C", repo, "commit", "-m", "init"], o, e) == 0);
}

fn main() {
    var t = test::begin();
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    let gbin_s: const u8[:] = gbin[..];

    var tmp: u8[>..] = [];
    assert(fs::make_temp_dir("gfork_54a_doc_wt", tmp));
    defer { let _ = fs::remove_tree(tmp[..]); };

    var gmem_bin: u8[>..] = [];
    build_test_gmem(gbin_s, tmp[..], gmem_bin);
    let gmem_s: const u8[:] = gmem_bin[..];

    var out: u8[>..] = []; var err: u8[>..] = [];

    // =========================================================================
    // T1: O(1) Bounded PR #1 Fences, Auto-Shrink (<=25KB), 22KB Warn & `pr-sync`
    // =========================================================================
    {
        var st = gfork_mem::SdlcState {};
        for i in 0..12 {
            var ev = gfork_mem::SdlcEvent { rev: 1, hlc: (1000 + i) as! u64 };
            ev.kind.append("REQ");
            format(ev.id, "54A-MERGED-", i);
            ev.status.append("MERGED");
            ev.stage.append("54A");
            ev.actor.append("agent");
            ev.tier.append("user");
            format(ev.title, "Merged item ", i, " with descriptive payload for rolling recent PR fence sizing check");
            gfork_mem::sdlc_compute_ev_hash(ev, ev.ev_hash);
            gfork_mem::sdlc_apply_event(st, ev);
        }
        for i in 0..10 {
            var ev = gfork_mem::SdlcEvent { rev: 1, hlc: (2000 + i) as! u64 };
            ev.kind.append("REQ");
            format(ev.id, "54B-QUEUED-", i);
            ev.status.append("CONTRACTED");
            ev.stage.append("54B");
            format(ev.cone, "packages/mod_", i, "/f.goose");
            ev.actor.append("agent");
            ev.tier.append("user");
            format(ev.title, "Contracted queue item ", i, " with descriptive payload for queue fence sizing");
            gfork_mem::sdlc_compute_ev_hash(ev, ev.ev_hash);
            gfork_mem::sdlc_apply_event(st, ev);
        }

        let base_pr = str(
            "# Gfork PR\n",
            "<!-- gfork:pr-live:start -->\nold\n<!-- gfork:pr-live:end -->\n\n",
            "## Recent\n<!-- gfork:pr-recent:start -->\nold\n<!-- gfork:pr-recent:end -->\n\n",
            "## Queue\n<!-- gfork:pr-queue:start -->\nold\n<!-- gfork:pr-queue:end -->\n",
        );
        var out_pr: u8[>..] = []; var perr: u8[>..] = []; var w22 = false;
        let ok1 = gfork_mem::sdlc_apply_pr_fences(base_pr[..], st, "deadbeef", "54A-MERGED-11", out_pr, w22, perr);
        let has_m11 = find(out_pr[..], "54A-MERGED-11") >= 0;
        let has_m4 = find(out_pr[..], "54A-MERGED-4") >= 0;
        let no_m0 = find(out_pr[..], "54A-MERGED-0") < 0; // rolling last 8 excludes oldest!
        let has_q = find(out_pr[..], "54B-QUEUED-") >= 0;
        test::check(t, "O(1) PR #1 fences update pr-live, rolling-8 pr-recent & pr-queue cleanly",
                    ok1 && !w22 && has_m11 && has_m4 && no_m0 && has_q,
                    str("ok=", ok1, " w22=", w22, " m11=", has_m11, " no_m0=", no_m0, " q=", has_q));

        // Auto-shrink test: pad body to ~23,600 B so (8,8) exceeds 25,000 B -> auto-shrinks to (5,6)/(3,4) <= 25,000 B & sets warn_22kb!
        var big_pr: u8[>..] = [];
        big_pr.append(base_pr[..]);
        for _ in 0..235 {
            big_pr.append("012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678\n");
        }
        var shr_pr: u8[>..] = []; var serr: u8[>..] = []; var sw22 = false;
        let ok_shr = gfork_mem::sdlc_apply_pr_fences(big_pr[..], st, "deadbeef", "54A-MERGED-11", shr_pr, sw22, serr);
        let dropped_m4 = find(shr_pr[..], "54A-MERGED-4") < 0; // shrunk from 8 to <=5!

        // Fail-closed: unpaired pr-recent sentinel, missing pr-live, & unshrinkable >25KB overflow rejected!
        let bad_unpaired = "<!-- gfork:pr-live:start -->\nx\n<!-- gfork:pr-live:end -->\n<!-- gfork:pr-recent:start -->\n";
        let bad_nolive = "# PR with no live fence at all, padded past 64 bytes for length check...........\n";
        var bad_huge: u8[>..] = [];
        bad_huge.append(base_pr[..]);
        for _ in 0..260 {
            bad_huge.append("012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678\n");
        }
        var b1: u8[>..] = []; var e1: u8[>..] = []; var bw1 = false;
        var b2: u8[>..] = []; var e2: u8[>..] = []; var bw2 = false;
        var b3: u8[>..] = []; var e3: u8[>..] = []; var bw3 = false;
        let ok_b1 = gfork_mem::sdlc_apply_pr_fences(bad_unpaired, st, "deadbeef", "", b1, bw1, e1);
        let ok_b2 = gfork_mem::sdlc_apply_pr_fences(bad_nolive, st, "deadbeef", "", b2, bw2, e2);
        let ok_b3 = gfork_mem::sdlc_apply_pr_fences(bad_huge[..], st, "deadbeef", "", b3, bw3, e3);
        // UTF-8 boundary truncation: 3-byte char (`\xE2\x9C\x93` = ✓) cut at max_len=4 MUST NOT split continuation bytes!
        var u8_out: u8[>..] = [];
        let u8_in = "ab\xE2\x9C\x93z";
        gfork_mem::sdlc_append_trunc_utf8(u8_out, u8_in, 4);
        let utf8_ok = u8_out[..] == "ab...";
        test::check(t, "PR #1 fences auto-shrink <=25KB with 22KB warn, UTF-8 safe trunc & reject bad/huge PRs fail-closed",
                    ok_shr && sw22 && shr_pr.len <= 25000 && shr_pr.len > 22000 && dropped_m4 &&
                    !ok_b1 && !ok_b2 && !ok_b3 && utf8_ok,
                    str("ok_shr=", ok_shr, " len=", shr_pr.len, " w22=", sw22, " b1=", ok_b1, " b2=", ok_b2, " b3=", ok_b3, " utf8=", utf8_ok));
    }

    // =========================================================================
    // T2: Clock-Skew Safe TTL, Protected `.work/` Classifiers, Slot Norm & `cas_gc.stamp`
    // =========================================================================
    {
        let now: i64 = 2000000000000;
        let ttl: i64 = 600000000000;
        let ttl_ok = !gfork_mem::sdlc_is_stale_mtime_ns(now + 100000, now, ttl) && // future clock skew -> NOT stale!
                     !gfork_mem::sdlc_is_stale_mtime_ns(now - ttl + 1, now, ttl) &&
                     gfork_mem::sdlc_is_stale_mtime_ns(now - ttl, now, ttl) &&
                     !gfork_mem::sdlc_is_stale_mtime_ns(0, now, ttl);

        let prot_ok = gfork_mem::sdlc_is_protected_work_entry("wt_w1") &&
                      gfork_mem::sdlc_is_protected_work_entry("wt_g1") &&
                      gfork_mem::sdlc_is_protected_work_entry("goose_home") &&
                      gfork_mem::sdlc_is_protected_work_entry("goose_home_w2") &&
                      gfork_mem::sdlc_is_protected_work_entry("..") &&
                      !gfork_mem::sdlc_is_protected_work_entry("orphan.tmp") &&
                      !gfork_mem::sdlc_is_protected_work_entry("test_34b_ckpt");

        var sl: u8[>..] = [];
        let slot_ok = gfork_mem::sdlc_normalize_wt_slot("w1", sl) && sl[..] == "w1" &&
                      gfork_mem::sdlc_normalize_wt_slot("2", sl) && sl[..] == "w2" &&
                      gfork_mem::sdlc_normalize_wt_slot("w3", sl) && sl[..] == "w3" &&
                      !gfork_mem::sdlc_normalize_wt_slot("../evil", sl) &&
                      !gfork_mem::sdlc_normalize_wt_slot("w4", sl) &&
                      !gfork_mem::sdlc_normalize_wt_slot("", sl);

        test::check(t, "clock-skew safe TTL, protected .work/ classifiers & strict wt_w{1..3} slot validation",
                    ttl_ok && prot_ok && slot_ok,
                    str("ttl=", ttl_ok, " prot=", prot_ok, " slot=", slot_ok));
    }

    // =========================================================================
    // T3-T6: Live Isolated Git Repo + Real Compiled `gmem` CLI End-to-End Tests
    // =========================================================================
    var repo: u8[>..] = [];
    fs::join(repo, tmp[..], "repo");
    init_git_repo(repo[..]);
    let repo_s: const u8[:] = repo[..];

    // Seed `.gfork/sdlc.jsonl` with 2 disjoint CONTRACTED tickets + real `build/runtime/<hash>/<tc>/goose_runtime.o` (+ `.lock` skip check)!
    assert(run_cmd([gmem_s, "sdlc", "add", "--dir", repo_s, "--kind=REQ", "--id=T1-A", "--stage=54A",
                    "--cone=a.goose", "--title=Ticket A", "--summary=Seam: a"], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "add", "--dir", repo_s, "--kind=REQ", "--id=T1-B", "--stage=54A",
                    "--cone=b.goose", "--title=Ticket B", "--summary=Seam: b"], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "fold", "--dir", repo_s, "--accept=T1-A,T1-B", "--by=human"], out, err) == 0);
    var gh_seed_dir: u8[>..] = []; fs::join(gh_seed_dir, repo_s, ".work/goose_home/build/runtime/h1234/msvc-O2");
    assert(fs::make_dirs(gh_seed_dir[..]));
    var gh_seed_f: u8[>..] = []; fs::join(gh_seed_f, gh_seed_dir[..], "goose_runtime.o");
    var gh_lock_f: u8[>..] = []; fs::join(gh_lock_f, gh_seed_dir[..], "goose_runtime.o.lock");
    assert(write_file(gh_seed_f[..], "SEEDED_RUNTIME_OBJ") && write_file(gh_lock_f[..], "LOCK"));

    // T2c: Serialized stale-lock eviction (`sdlc_dir_lock_evict_if_stale`) keeps fresh locks & evicts genuinely stale ones!
    {
        var ltok_e: u8[>..] = []; var lw_e: i64 = 0;
        assert(gfork_mem::sdlc_dir_lock_acquire(repo_s, "evtest", 1000, 60000, ltok_e, lw_e));
        let ev_fresh = gfork_mem::sdlc_dir_lock_evict_if_stale(repo_s, "evtest", 60000);
        sleep_ms(30);
        let ev_stale = gfork_mem::sdlc_dir_lock_evict_if_stale(repo_s, "evtest", 5);
        var ev_d: u8[>..] = []; fs::join(ev_d, repo_s, ".gfork/local/evtest.lock.d");
        test::check(t, "serialized sdlc_dir_lock_evict_if_stale preserves fresh locks & evicts stale locks cleanly",
                    !ev_fresh && ev_stale && !is_dir(ev_d[..]),
                    str("fresh=", ev_fresh, " stale=", ev_stale, " gone=", !is_dir(ev_d[..])));
    }

    // T2b: Amortized `cas_gc.stamp` cadence (1st due, then lands 1..3 skip, 4th due; future ts never false-triggers!)
    {
        var nl: i64 = 0; var pts: i64 = 0;
        let due0 = gfork_mem::sdlc_cas_gc_should_run(repo_s, 4, 3600, nl, pts);
        let cur_ts = time_ns();
        assert(gfork_mem::sdlc_cas_gc_mark(repo_s, 0, cur_ts));
        let due1 = gfork_mem::sdlc_cas_gc_should_run(repo_s, 4, 3600, nl, pts);
        assert(gfork_mem::sdlc_cas_gc_mark(repo_s, nl, pts));
        let due2 = gfork_mem::sdlc_cas_gc_should_run(repo_s, 4, 3600, nl, pts);
        assert(gfork_mem::sdlc_cas_gc_mark(repo_s, nl, pts));
        let due3 = gfork_mem::sdlc_cas_gc_should_run(repo_s, 4, 3600, nl, pts);
        assert(gfork_mem::sdlc_cas_gc_mark(repo_s, nl, pts));
        let due4 = gfork_mem::sdlc_cas_gc_should_run(repo_s, 4, 3600, nl, pts);
        // Clock skew: stamp in the future does NOT false-trigger time-based GC!
        assert(gfork_mem::sdlc_cas_gc_mark(repo_s, 0, cur_ts + 9000000000000));
        let due_skew = gfork_mem::sdlc_cas_gc_should_run(repo_s, 4, 3600, nl, pts);
        test::check(t, "amortized cas_gc.stamp runs on 1st & 4th land and is clock-skew safe",
                    due0 && !due1 && !due2 && !due3 && due4 && !due_skew,
                    str("d0=", due0, " d1=", due1, " d3=", due3, " d4=", due4, " skew=", due_skew));
    }

    // T3: `STALE_BIN` detector (`sdlc_check_stale_bin`): fresh bin = false (<=2s floor), newer gmem.goose (>2s) = true, never overwrites bin!
    {
        var fake_src_dir: u8[>..] = []; fs::join(fake_src_dir, repo_s, "tools/cli");
        assert(fs::make_dirs(fake_src_dir[..]));
        var fake_src:  u8[>..] = []; fs::join(fake_src, fake_src_dir[..], "gmem.goose");
        var fresh_bin: u8[>..] = []; fs::join(fresh_bin, tmp[..], "fresh_gmem_bin");
        var sb_msg:    u8[>..] = [];
        // Without source file -> false
        let sb0 = gfork_mem::sdlc_check_stale_bin(repo_s, gmem_s, sb_msg);
        // Fresh binary written right alongside source (<= 2s jitter floor) MUST return false!
        assert(write_file(fresh_bin[..], "bin") && write_file(fake_src[..], "// same-second src\n"));
        let sb_jitter = gfork_mem::sdlc_check_stale_bin(repo_s, fresh_bin[..], sb_msg);
        // Wait 2.3s and rewrite `tools/cli/gmem.goose` so `2s < src_mt - fresh_bin_mt < 60s` (anti-vacuity!)
        sleep_ms(2300);
        assert(write_file(fake_src[..], "// newer gmem source\n"));
        let sb1 = gfork_mem::sdlc_check_stale_bin(repo_s, fresh_bin[..], sb_msg);
        var bsz0: i64 = 0; var bmt0: i64 = 0; var bkd0: u8 = 0;
        assert(stat_raw(gmem_s, bsz0, bmt0, bkd0));
        let _ = run_cmd([gmem_s, "sdlc", "doctor", "--fix", "--dir", repo_s, "--json"], out, err);
        var bsz1: i64 = 0; var bmt1: i64 = 0; var bkd1: u8 = 0;
        assert(stat_raw(gmem_s, bsz1, bmt1, bkd1));
        let bin_untouched = bsz0 == bsz1 && bmt0 == bmt1 && find(out[..], "\"gmem_fresh\"") >= 0 &&
                            find(out[..], "\"WARN\"") >= 0;
        // Clean fake source & dirs so repo_s stays 100% git-clean for subsequent checks.
        let _ = delete_file(fake_src[..]);
        let _ = delete_dir(fake_src_dir[..]);
        var tools_d: u8[>..] = []; fs::join(tools_d, repo_s, "tools");
        let _ = delete_dir(tools_d[..]);
        test::check(t, "STALE_BIN enforces 2s threshold (rejects <=2s jitter, flags >2s) & doctor --fix stays strictly warn-only",
                    !sb0 && !sb_jitter && sb1 && find(sb_msg[..], "[gmem STALE_BIN]") >= 0 && bin_untouched,
                    str("sb0=", sb0, " jit=", sb_jitter, " sb1=", sb1, " untouched=", bin_untouched));
    }

    // T4 & T5: 1-cmd `wt open --slot=w1` (warm slot + seeded goose_home + claim --auto + branch) + Hazard #1 dirty-wt fail-closed + post-lock `land`!
    {
        // Reject path-traversal slot fail-closed!
        let rc_bad_slot = run_cmd([gmem_s, "sdlc", "wt", "open", "--slot=../evil", "--dir", repo_s], out, err);
        // Open slot w1 cleanly!
        let rc_open = run_cmd([gmem_s, "sdlc", "wt", "open", "--slot=w1", "--dir", repo_s, "--json"], out, err);
        var wt1:      u8[>..] = []; fs::join(wt1, repo_s, ".work/wt_w1");
        var gh1_seed: u8[>..] = []; fs::join(gh1_seed, repo_s, ".work/goose_home_w1/build/runtime/h1234/msvc-O2/goose_runtime.o");
        var gh1_lock: u8[>..] = []; fs::join(gh1_lock, repo_s, ".work/goose_home_w1/build/runtime/h1234/msvc-O2/goose_runtime.o.lock");
        let open_ok = rc_bad_slot == 2 && rc_open == 0 && is_dir(wt1[..]) && file_exists(gh1_seed[..]) && !file_exists(gh1_lock[..]) &&
                      find(out[..], "\"ticket\":\"T1-A\"") >= 0 && find(out[..], "\"branch\":\"feat/T1-A\"") >= 0;
        test::check(t, "wt open creates .work/wt_w1, seeds real build/runtime goose_runtime.o (skipping .lock), claims T1-A & rejects ../evil",
                    open_ok,
                    str("bad_rc=", rc_bad_slot, " open_rc=", rc_open, " out=", trim(out[..])));

        // Hazard #1: Dirty worktree (untracked + modified tracked), active claim, & broken non-git `.work/wt_w3` MUST NEVER be wiped or detach main repo!
        var dirty_f: u8[>..] = []; fs::join(dirty_f, wt1[..], "dirty_work.txt");
        assert(write_file(dirty_f[..], "PRECIOUS_UNCOMMITTED_WORK"));
        let rc_rst_dirty = run_cmd([gmem_s, "sdlc", "wt", "reset", "--slot=w1", "--dir", repo_s], out, err);
        let rc_opn_dirty = run_cmd([gmem_s, "sdlc", "wt", "open", "--slot=w1", "--dir", repo_s], out, err);
        var rd_back: u8[>..] = [];
        let dirty_survived = read_file(dirty_f[..], rd_back) && rd_back[..] == "PRECIOUS_UNCOMMITTED_WORK";
        assert(delete_file(dirty_f[..]));
        // Modified tracked file refusal
        var p_a1: u8[>..] = []; fs::join(p_a1, wt1[..], "a.goose");
        assert(write_file(p_a1[..], "fn a() -> i64 { return 99; }\n"));
        let rc_rst_mod = run_cmd([gmem_s, "sdlc", "wt", "reset", "w1", "--dir", repo_s], out, err);
        // Broken empty non-git `.work/wt_w3` MUST be rejected fail-closed EVEN when main repo is 100% git-clean!
        var main_st: u8[>..] = [];
        assert(run_cmd(["git", "-C", repo_s, "status", "--porcelain"], main_st, err) == 0 && trim(main_st[..]).len == 0);
        var wt3_broken: u8[>..] = []; fs::join(wt3_broken, repo_s, ".work/wt_w3");
        assert(fs::make_dirs(wt3_broken[..]));
        let rc_rst_broken = run_cmd([gmem_s, "sdlc", "wt", "reset", "w3", "--dir", repo_s], out, err);
        var main_br: u8[>..] = [];
        assert(run_cmd(["git", "-C", repo_s, "branch", "--show-current"], main_br, err) == 0);
        let _ = delete_dir(wt3_broken[..]);
        test::check(t, "Hazard #1: wt reset/open refuse untracked, modified & broken non-git wt without wiping files or detaching main repo",
                    rc_rst_dirty != 0 && rc_opn_dirty != 0 && dirty_survived && rc_rst_mod != 0 &&
                    rc_rst_broken != 0 && trim(main_br[..]) == "fork",
                    str("rst=", rc_rst_dirty, " opn=", rc_opn_dirty, " mod=", rc_rst_mod, " brk=", rc_rst_broken, " br=", trim(main_br[..])));

        // Clean active commit on feat/T1-A: active-claim clean wt MUST ALSO refuse `wt reset`, then submit/verify/land --onto=fork --no-push!
        var gc_stamp: u8[>..] = []; fs::join(gc_stamp, repo_s, ".gfork/local/cas_gc.stamp");
        let _ = delete_file(gc_stamp[..]);
        assert(write_file(p_a1[..], "fn a() -> i64 { return 2; }\n"));
        assert(run_cmd(["git", "-C", wt1[..], "add", "a.goose"], out, err) == 0);
        assert(run_cmd(["git", "-C", wt1[..], "commit", "-m", "feat: T1-A"], out, err) == 0);
        let rc_rst_active = run_cmd([gmem_s, "sdlc", "wt", "reset", "w1", "--dir", repo_s], out, err);
        assert(run_cmd([gmem_s, "sdlc", "submit", "T1-A", "--dir", wt1[..]], out, err) == 0);
        assert(run_cmd([gmem_s, "sdlc", "verify", "T1-A", "--pass", "--actor=verifier", "--mutants=0", "--dir", wt1[..]], out, err) == 0);
        let rc_land = run_cmd([gmem_s, "sdlc", "land", "T1-A", "--onto=fork", "--no-push", "--dir", wt1[..], "--json"], out, err);
        var land_err:    u8[>..] = []; land_err.append(trim(err[..]));
        var land_lock_d: u8[>..] = []; fs::join(land_lock_d, repo_s, ".gfork/local/land.lock.d");
        // Test positional `wt reset w1` (P1 #2!) and `wt prune`!
        let rc_rst_clean = run_cmd([gmem_s, "sdlc", "wt", "reset", "w1", "--dir", repo_s, "--json"], out, err);
        let rc_prune = run_cmd([gmem_s, "sdlc", "wt", "prune", "--dir", repo_s, "--json"], out, err);
        test::check(t, "active-claim reset refused; post-lock land releases lock & stamps cas_gc; positional wt reset & prune keep goose_home warm",
                    rc_rst_active != 0 && rc_land == 0 && !is_dir(land_lock_d[..]) && file_exists(gc_stamp[..]) &&
                    rc_rst_clean == 0 && rc_prune == 0 && file_exists(gh1_seed[..]),
                    str("act=", rc_rst_active, " land=", rc_land, " stamp=", file_exists(gc_stamp[..]), " rst=", rc_rst_clean, " prn=", rc_prune, " err=", land_err[..]));

        // Standalone retryable `gmem sdlc pr-sync --pr-file` updates local PR file cleanly post-land!
        var pr_f: u8[>..] = []; fs::join(pr_f, tmp[..], "pr1_local.md");
        assert(write_file(pr_f[..], "# PR1\n<!-- gfork:pr-live:start -->\nold\n<!-- gfork:pr-live:end -->\n<!-- gfork:pr-recent:start -->\nold\n<!-- gfork:pr-recent:end -->\n<!-- gfork:pr-queue:start -->\nold\n<!-- gfork:pr-queue:end -->\n"));
        let rc_ps = run_cmd([gmem_s, "sdlc", "pr-sync", "--dir", repo_s, "--pr-file", pr_f[..], "--json"], out, err);
        var pr_after: u8[>..] = [];
        let ok_pr_rd = read_file(pr_f[..], pr_after);
        test::check(t, "standalone gmem sdlc pr-sync refreshes pr-live, pr-recent (T1-A) & pr-queue (T1-B) offline",
                    rc_ps == 0 && ok_pr_rd && find(pr_after[..], "T1-A") >= 0 && find(pr_after[..], "T1-B") >= 0,
                    str("rc=", rc_ps, " out=", trim(out[..])));
    }

    // T6: `gmem sdlc doctor --fix --json` — NEVER PID-reaps active claim, preserves protected `.work/`, catches deadlocked deps!
    {
        // Claim T1-B in slot w2 (`gfork_worker.json` has dead CLI pid!), and plant a stale terminal `gfork_worker.json` (`T1-A` MERGED) on `wt_w1`!
        assert(run_cmd([gmem_s, "sdlc", "wt", "open", "--slot=w2", "--dir", repo_s, "--json"], out, err) == 0);
        var wt1_d: u8[>..] = []; fs::join(wt1_d, repo_s, ".work/wt_w1");
        assert(gfork_mem::sdlc_write_worker_identity(wt1_d[..], "wt:w1", "T1-A", "goose"));
        // Create protected `.work/wt_keep` + `.work/goose_home_keep` + fresh `.work/fresh.tmp`
        var w_keep:  u8[>..] = []; fs::join(w_keep, repo_s, ".work/wt_keep");
        var g_keep:  u8[>..] = []; fs::join(g_keep, repo_s, ".work/goose_home_keep");
        var f_fresh: u8[>..] = []; fs::join(f_fresh, repo_s, ".work/fresh.tmp");
        assert(fs::make_dirs(w_keep[..]) && fs::make_dirs(g_keep[..]) && write_file(f_fresh[..], "fresh"));
        let rc_doc_ok = run_cmd([gmem_s, "sdlc", "doctor", "--fix", "--dir", repo_s, "--json"], out, err);
        var doc_ok_out: u8[>..] = []; doc_ok_out.append(out[..]);
        let healed_term_wj = find(doc_ok_out[..], "\"worktrees_and_workers\",\"status\":\"FIXED\"") >= 0;
        // Verify T1-B is STILL CLAIMED (never PID-reaped!)
        assert(run_cmd([gmem_s, "sdlc", "status", "--dir", repo_s], out, err) == 0);
        let still_claimed = find(out[..], "IN_PROG=1") >= 0 && find(out[..], "claimed=1/") >= 0;
        let kept_all = is_dir(w_keep[..]) && is_dir(g_keep[..]) && file_exists(f_fresh[..]);
        // Add a deadlocked dep ticket (first add T-KILL + T-DEAD as CONTRACTED, then kill T-KILL!)
        let r_ak = run_cmd([gmem_s, "sdlc", "add", "--dir", repo_s, "--kind=REQ", "--id=T-KILL", "--stage=54A",
                            "--cone=kill.goose", "--title=Killed Dep", "--summary=Killed"], out, err);
        if r_ak != 0 { eprint("add T-KILL err: ", err[..]); }
        assert(r_ak == 0);
        let r_ad = run_cmd([gmem_s, "sdlc", "add", "--dir", repo_s, "--kind=REQ", "--id=T-DEAD", "--stage=54A",
                            "--cone=dead.goose", "--deps=T-KILL", "--title=Dead", "--summary=Dead"], out, err);
        if r_ad != 0 { eprint("add T-DEAD err: ", err[..]); }
        assert(r_ad == 0);
        let r_fa = run_cmd([gmem_s, "sdlc", "fold", "--dir", repo_s, "--accept=T-KILL,T-DEAD", "--by=human"], out, err);
        if r_fa != 0 { eprint("fold accept err: ", err[..], " out: ", out[..]); }
        assert(r_fa == 0);
        let r_fk = run_cmd([gmem_s, "sdlc", "fold", "--dir", repo_s, "--kill=T-KILL", "--by=human"], out, err);
        assert(r_fk != 0 && find(out[..], "DEADLOCK_DEP") >= 0);
        let rc_doc_dead = run_cmd([gmem_s, "sdlc", "doctor", "--dir", repo_s, "--json"], out, err);
        test::check(t, "doctor --fix heals terminal worker.json, never PID-reaps T1-B or wipes .work/, and catches deadlocked_deps",
                    rc_doc_ok == 0 && find(doc_ok_out[..], "\"anomalies\":0") >= 0 && healed_term_wj &&
                    still_claimed && kept_all && rc_doc_dead == 1 && find(out[..], "\"deadlocked_deps\",\"status\":\"FAIL\"") >= 0,
                    str("ok_rc=", rc_doc_ok, " heal=", healed_term_wj, " claimed=", still_claimed, " kept=", kept_all, " dead_rc=", rc_doc_dead));
    }

    // T7: MCP 9-verb invariant (`tools/list` has exact 9 tools, 0 10th verb!)
    {
        let mcp_req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n";
        let rc_mcp = run_cmd([gmem_s, "serve", "--mcp", "--dir", repo_s], out, err, mcp_req);
        var n_tools: i64 = 0;
        var pos:     i64 = 0;
        while pos < out.len {
            let hit = find(out[pos..], "\"inputSchema\":");
            if hit < 0 { break; }
            n_tools += 1;
            pos += hit + 14;
        }
        test::check(t, "MCP tools/list preserves exact 9-verb Charter cap (includes doctor/wt/pr-sync under sdlc)",
                    rc_mcp == 0 && n_tools == 9 && find(out[..], "pr-sync|wt|doctor") >= 0,
                    str("rc=", rc_mcp, " n_tools=", n_tools));
    }

    let rc = test::finish(t, "phase54a_sdlc_doctor_wt_verify");
    if rc != 0 { exit(rc); }
}
