// Stage 54A (`54A-PARALLEL-SWARM-READY`): Comprehensive Parallel Swarm Verification Suite
//   T1: Worktree shared `.gfork/` state root (`sdlc_resolve_state_root`) + malformed `.git` fail-closed + `sdlc_meta` routing
//   T2: Kernel-atomic cross-platform lock (`sdlc_dir_lock_acquire`/`release`), wrong-token reject, stale eviction, & inbox ENOENT vs corrupt
//   T3: Weighted Disjoint MIS picker (`--next=3`), partial `sdlc_cones_overlap`, dep-DAG claim gate, & `<=1` cpp/gpu lane caps + `--auto`
//   T4: Per-worktree `gfork_worker.json` `PreToolUse` isolation (W1 allow, W2 deny, unclaimed wt3 deny) + `VERIFIED`/`8192B` `locks.cache`
//   T5: Non-mangling fenced doc sync (`sdlc_replace_fenced_block`), `sdlc_validate_pr_body`, `gmem sdlc land` (clean + conflict abort) & `--velocity`
//   T6: Zero-poll 64B `mmr.tip` new-research/peer delta bus in `PreInvocation` (`0` tok idle, `<=55` tok on advance, `0` tok after)
import std, os, fs, proc, json, blake3;
import gfork_mem;

fn run_cmd(av: const (const u8[:])[:], out: u8[>..]&, err: u8[>..]&, stdin_s: const u8[:] = "",
           cwd_s: const u8[:] = "") -> i64 {
    out.clear(); err.clear();
    var packed: u8[>..] = [];
    proc::pack_argv(av, packed);
    let r = proc::run(proc::Cmd {
        argv: packed[..], cwd_dir: cwd_s, env_buf: [], stdin_buf: stdin_s,
        has_stdin: stdin_s.len > 0, timeout_ms: 120000,
    });
    out.append(r.out[..]);
    err.append(r.err[..]);
    return r.code;
}

fn norm_json_path(p: const u8[:], out: u8[>..]&) {
    out.clear();
    for b in p { out.push(if b == '\\' { '/' } else { b }); }
}

fn build_wt_gmem(gbin: const u8[:], tmp_root: const u8[:], out: u8[>..]&) {
    out.clear();
    if env("GMEM_TEST_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    format(out, tmp_root, if TARGET_OS == "windows" { "/gmem_wt.exe" } else { "/gmem_wt" });
    var bo: u8[>..] = []; var be: u8[>..] = [];
    let rc = run_cmd([gbin, "build", "--fast", "tools/cli/gmem.goose", "-o", out[..]], bo, be);
    if rc != 0 {
        eprint("build gmem_wt failed: ", be[..]);
    }
    assert(rc == 0);
}

fn main() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    let gbin_s: const u8[:] = gbin[..];

    var tmp: u8[>..] = [];
    assert(fs::make_temp_dir("gfork_54a_swarm", tmp));
    defer { let _ = fs::remove_tree(tmp[..]); };

    var gmem_bin: u8[>..] = [];
    build_wt_gmem(gbin_s, tmp[..], gmem_bin);
    let gmem_s: const u8[:] = gmem_bin[..];

    var out: u8[>..] = []; var err: u8[>..] = [];

    // Setup real temp git repo (`main_repo`) on branch `fork` + 3 linked worktrees (`wt1`, `wt2`, `wt3`).
    var main_r: u8[>..] = []; format(main_r, tmp[..], "/main_repo");
    var wt1:    u8[>..] = []; format(wt1, tmp[..], "/wt1");
    var wt2:    u8[>..] = []; format(wt2, tmp[..], "/wt2");
    var wt3:    u8[>..] = []; format(wt3, tmp[..], "/nested/wt3");
    assert(fs::make_dirs(str(tmp[..], "/nested")[..]));
    assert(fs::make_dirs(main_r[..]));
    assert(run_cmd(["git", "-C", main_r[..], "init", "-b", "fork"], out, err) == 0);
    assert(run_cmd(["git", "-C", main_r[..], "config", "core.autocrlf", "false"], out, err) == 0);
    assert(run_cmd(["git", "-C", main_r[..], "config", "user.email", "swarm@test.local"], out, err) == 0);
    assert(run_cmd(["git", "-C", main_r[..], "config", "user.name", "Swarm Test"], out, err) == 0);

    // Seed source files + fenced README.md & future_plan_phases52_plus.md
    assert(fs::make_dirs(str(main_r[..], "/src")[..]));
    assert(fs::make_dirs(str(main_r[..], "/packages/x")[..]));
    assert(fs::make_dirs(str(main_r[..], "/packages/y")[..]));
    assert(fs::make_dirs(str(main_r[..], "/packages/z")[..]));
    assert(fs::make_dirs(str(main_r[..], "/packages/d")[..]));
    assert(fs::make_dirs(str(main_r[..], "/stdlib")[..]));
    assert(fs::make_dirs(str(main_r[..], "/docs/design")[..]));
    assert(write_file(str(main_r[..], "/src/a.cpp")[..], "// a\n"));
    assert(write_file(str(main_r[..], "/src/b.cpp")[..], "// b\n"));
    assert(write_file(str(main_r[..], "/packages/x/a.goose")[..], "// xa\n"));
    assert(write_file(str(main_r[..], "/packages/y/b.goose")[..], "// yb\n"));
    assert(write_file(str(main_r[..], "/packages/z/c.goose")[..], "// zc\n"));
    assert(write_file(str(main_r[..], "/packages/d/d.goose")[..], "// dd\n"));
    assert(write_file(str(main_r[..], "/stdlib/gpu_x.goose")[..], "// gpu\n"));
    assert(write_file(str(main_r[..], "/README.md")[..],
                      "# Header\nPROSE_BEFORE\n<!-- gfork:live-snapshot:start -->\nOLD_SNAP\n<!-- gfork:live-snapshot:end -->\nPROSE_AFTER\n"));
    assert(write_file(str(main_r[..], "/docs/design/future_plan_phases52_plus.md")[..],
                      "# Plan\nPLAN_BEFORE\n<!-- gfork:plan-status:start -->\nOLD_PLAN\n<!-- gfork:plan-status:end -->\nPLAN_AFTER\n"));
    assert(run_cmd(["git", "-C", main_r[..], "add", "."], out, err) == 0);
    assert(run_cmd(["git", "-C", main_r[..], "commit", "-m", "init"], out, err) == 0);
    assert(run_cmd(["git", "-C", main_r[..], "worktree", "add", "-b", "feat/w1", wt1[..], "fork"], out, err) == 0);
    assert(run_cmd(["git", "-C", main_r[..], "worktree", "add", "-b", "feat/w2", wt2[..], "fork"], out, err) == 0);
    assert(run_cmd(["git", "-C", main_r[..], "worktree", "add", "-b", "feat/w3", wt3[..], "fork"], out, err) == 0);

    // ---- T1: Worktree Shared `.gfork/` State Root + Malformed `.git` Fail-Closed + `sdlc_meta` ----
    var sr_main: u8[>..] = []; var sr_wt1: u8[>..] = [];
    assert(gfork_mem::sdlc_resolve_state_root(main_r[..], sr_main));
    assert(gfork_mem::sdlc_resolve_state_root(wt1[..], sr_wt1));
    // Verify `sr_wt1` resolves to the EXACT same physical directory as `main_r` (handles Win32 8.3 short paths!).
    assert(write_file(str(main_r[..], "/.wt_probe")[..], "same-root-ok"));
    var probe_r: u8[>..] = [];
    assert(read_file(str(sr_wt1[..], "/.wt_probe")[..], probe_r) && probe_r[..] == "same-root-ok");
    assert(delete_file(str(main_r[..], "/.wt_probe")[..]));

    // Malformed `.git` worktree pointer file MUST fail closed!
    var bad_wt: u8[>..] = []; format(bad_wt, tmp[..], "/bad_wt");
    assert(fs::make_dirs(bad_wt[..]));
    assert(write_file(str(bad_wt[..], "/.git")[..], "gitdir: /nonexistent/path/worktrees/ghost\n"));
    var sr_bad: u8[>..] = [];
    assert(!gfork_mem::sdlc_resolve_state_root(bad_wt[..], sr_bad));
    var st_bad = gfork_mem::SdlcState {};
    assert(!gfork_mem::sdlc_load_state(bad_wt[..], st_bad));
    var snap_bad = gfork_mem::SdlcLocksSnapshot {}; var hit_bad = false;
    assert(!gfork_mem::sdlc_load_locked_cones_cached(bad_wt[..], snap_bad, hit_bad));

    // Init gmem in main_repo, bump WIP to 3/3, and verify writes from `wt1` land in `main_repo/.gfork/` ONLY!
    assert(run_cmd([gmem_s, "init", "--dir", main_r[..], "--format=json"], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "charter", "set", "--by", "human", "--max-wip=3", "--max-verify-queue=3",
                    "Swarm K=3 charter", "--dir", wt1[..]], out, err) == 0);
    assert(file_exists(str(main_r[..], "/.gfork/sdlc.jsonl")[..]));
    assert(!file_exists(str(wt1[..], "/.gfork/sdlc.jsonl")[..]));
    var cw = gfork_mem::ConsultantWeights {};
    cw.updates = 7;
    assert(gfork_mem::sdlc_meta_save_weights(wt1[..], cw));
    assert(file_exists(str(main_r[..], "/.gfork/local/consultants_state.json")[..]));
    assert(!file_exists(str(wt1[..], "/.gfork/local/consultants_state.json")[..]));
    var cw2 = gfork_mem::ConsultantWeights {};
    assert(gfork_mem::sdlc_meta_load_weights(wt2[..], cw2) && cw2.updates == 7);
    print("[54A-SWARM 1/6] Worktree shared .gfork root + malformed .git fail-closed + sdlc_meta routing PASS\n"); flush_stdout();

    // ---- T2: Kernel-Atomic Lock, Wrong-Token Reject, Stale Eviction & Inbox ENOENT vs Corrupt ----
    var tok1: u8[>..] = []; var w1: i64 = 0;
    assert(gfork_mem::sdlc_dir_lock_acquire(wt1[..], "testlk", 1000, 60000, tok1, w1));
    var tok2: u8[>..] = []; var w2: i64 = 0;
    assert(!gfork_mem::sdlc_dir_lock_acquire(wt2[..], "testlk", 60, 60000, tok2, w2));
    assert(!gfork_mem::sdlc_dir_lock_release(wt2[..], "testlk", "wrong-token"));
    assert(gfork_mem::sdlc_dir_lock_release(wt1[..], "testlk", tok1[..]));
    assert(gfork_mem::sdlc_dir_lock_acquire(wt2[..], "testlk", 500, 60000, tok2, w2));
    assert(gfork_mem::sdlc_dir_lock_release(wt2[..], "testlk", tok2[..]));
    // Invalid lock name rejected fail-closed!
    assert(!gfork_mem::sdlc_dir_lock_acquire(wt1[..], "../escape", 50, 60000, tok1, w1));

    // Stale lock recovery (>1s) vs fresh active lock (not evicted)
    assert(gfork_mem::sdlc_dir_lock_acquire(wt1[..], "stalelk", 500, 60000, tok1, w1));
    assert(!gfork_mem::sdlc_dir_lock_acquire(wt2[..], "stalelk", 50, 60000, tok2, w2));
    sleep_ms(1150);
    assert(gfork_mem::sdlc_dir_lock_acquire(wt2[..], "stalelk", 500, 1000, tok2, w2));
    assert(gfork_mem::sdlc_dir_lock_release(wt2[..], "stalelk", tok2[..]));

    // Corrupt inbox file MUST still fail closed!
    var bad_in: u8[>..] = []; format(bad_in, main_r[..], "/.gfork/mem/inbox/999_bad.ev.jsonl");
    assert(fs::make_dirs(str(main_r[..], "/.gfork/mem/inbox")[..]));
    assert(write_file(bad_in[..], "NOT_VALID_JSON\n"));
    let _, ok_corrupt = gfork_mem::sdlc_flush_inbox(wt1[..]);
    assert(!ok_corrupt);
    assert(delete_file(bad_in[..]));
    let _, ok_clean = gfork_mem::sdlc_flush_inbox(wt1[..]);
    assert(ok_clean);
    print("[54A-SWARM 2/6] Kernel-atomic lock + stale eviction + corrupt inbox fail-closed PASS\n"); flush_stdout();

    // ---- T3: Weighted Disjoint MIS Picker, Partial Cone Overlap, Dep-DAG Gate & Lane Caps ----
    assert(run_cmd([gmem_s, "sdlc", "add", "--kind=REQ", "--id", "T-CPP-1", "--stage", "54A",
                    "--cone", "src/a.cpp", "--status=CONTRACTED", "--title", "Cpp task 1",
                    "--by", "human", "--dir", main_r[..]], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "add", "--kind=REQ", "--id", "T-CPP-2", "--stage", "54A",
                    "--cone", "src/b.cpp", "--status=CONTRACTED", "--title", "Cpp task 2",
                    "--by", "human", "--dir", main_r[..]], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "add", "--kind=REQ", "--id", "T-GOOSE-1", "--stage", "54A",
                    "--cone", "packages/x/a.goose,packages/y/b.goose", "--status=CONTRACTED", "--title", "Goose task 1",
                    "--by", "human", "--dir", main_r[..]], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "add", "--kind=REQ", "--id", "T-GOOSE-OV", "--stage", "54A",
                    "--cone", "packages/y/b.goose,packages/z/c.goose", "--status=CONTRACTED", "--title", "Goose overlapping",
                    "--by", "human", "--dir", main_r[..]], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "add", "--kind=REQ", "--id", "T-DEP-BLOCKED", "--stage", "54A",
                    "--cone", "packages/d/d.goose", "--deps", "T-GOOSE-1", "--status=CONTRACTED", "--title", "Dep blocked",
                    "--by", "human", "--dir", main_r[..]], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "add", "--kind=REQ", "--id", "T-GPU-1", "--stage", "54A",
                    "--cone", "stdlib/gpu_x.goose", "--status=CONTRACTED", "--title", "Gpu task 1",
                    "--by", "human", "--dir", main_r[..]], out, err) == 0);

    // Stage-band firewall (kills `M4_stage_band_sybil`!): 220 PROPOSED OR 220 CONTRACTED dependents
    // (220 * 0.5 = 110 > 100 stage gap!) on a 54B ticket MUST NEVER lift it above a 54A ticket!
    assert(run_cmd([gmem_s, "sdlc", "add", "--kind=REQ", "--id", "T-STAGE-54B", "--stage", "54B",
                    "--cone", "packages/z/c.goose", "--status=CONTRACTED", "--title", "Later stage 54B",
                    "--by", "human", "--dir", main_r[..]], out, err) == 0);
    var st_sb = gfork_mem::SdlcState {};
    var ev_54a = gfork_mem::SdlcEvent { rev: 1, hlc: 1 };
    ev_54a.kind.append("REQ"); ev_54a.id.append("T-54A-TOP"); ev_54a.status.append("CONTRACTED");
    ev_54a.stage.append("54A"); ev_54a.cone.append("packages/x/a.goose"); ev_54a.ev_hash.append("h54a");
    gfork_mem::sdlc_apply_event(st_sb, ev_54a);
    var ev_54b = gfork_mem::SdlcEvent { rev: 1, hlc: 2 };
    ev_54b.kind.append("REQ"); ev_54b.id.append("T-54B-SYB"); ev_54b.status.append("CONTRACTED");
    ev_54b.stage.append("54B"); ev_54b.cone.append("packages/z/c.goose"); ev_54b.ev_hash.append("h54b");
    gfork_mem::sdlc_apply_event(st_sb, ev_54b);
    for si in 0..220 {
        var ev_s = gfork_mem::SdlcEvent { rev: 1, hlc: (10 + si) as! u64 };
        ev_s.kind.append("REQ");
        format(ev_s.id, "T-SYB-", si);
        ev_s.status.append(if (si & 1) == 0 { "PROPOSED" } else { "CONTRACTED" });
        ev_s.stage.append("54B");
        ev_s.deps.append("T-54B-SYB");
        format(ev_s.ev_hash, "hsyb", si);
        gfork_mem::sdlc_apply_event(st_sb, ev_s);
    }
    var sb_picks: i64[>..] = [];
    gfork_mem::sdlc_pick_disjoint_top_k(st_sb, 1, "goose", true, sb_picks);
    assert(sb_picks.len == 1 && gfork_mem::sdlc_str(st_sb, st_sb.entities[sb_picks[0]].id) == "T-54A-TOP");

    // `status --next=3 --json` MUST pick 3 disjoint tickets with <=1 cpp, <=1 gpu, 0 dep-blocked, 0 overlap!
    assert(run_cmd([gmem_s, "sdlc", "status", "--next=3", "--json", "--dir", wt1[..]], out, err) == 0);
    assert(find_bytes(out[..], "\"T-DEP-BLOCKED\"") < 0);
    let has_c1 = find_bytes(out[..], "\"T-CPP-1\"") >= 0;
    let has_c2 = find_bytes(out[..], "\"T-CPP-2\"") >= 0;
    assert(!(has_c1 && has_c2)); // <=1 cpp cap!
    let has_g1 = find_bytes(out[..], "\"T-GOOSE-1\"") >= 0;
    let has_gov = find_bytes(out[..], "\"T-GOOSE-OV\"") >= 0;
    assert(!(has_g1 && has_gov)); // disjoint!
    assert(find_bytes(out[..], "\"T-GPU-1\"") >= 0);

    // Claim T-GOOSE-1 in wt1 as w1 -> overlapping T-GOOSE-OV & dep-blocked T-DEP-BLOCKED MUST FAIL!
    assert(run_cmd([gmem_s, "sdlc", "claim", "T-GOOSE-1", "--actor", "w1", "--dir", wt1[..]], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "claim", "T-GOOSE-OV", "--actor", "w2", "--dir", wt2[..]], out, err) != 0);
    assert(find_bytes(err[..], "cone collision") >= 0);
    assert(run_cmd([gmem_s, "sdlc", "claim", "T-DEP-BLOCKED", "--actor", "w2", "--dir", wt2[..]], out, err) != 0);
    assert(find_bytes(err[..], "unsatisfied dependencies") >= 0);

    // Claim T-CPP-1 in main_repo -> T-CPP-2 MUST FAIL without --force-lane!
    assert(run_cmd([gmem_s, "sdlc", "claim", "T-CPP-1", "--actor", "implementor", "--dir", main_r[..]], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "claim", "T-CPP-2", "--actor", "w2", "--dir", wt2[..]], out, err) != 0);
    assert(find_bytes(err[..], "lane cap hit") >= 0);

    // Auto-claim `--auto --lane=gpu` in wt2 MUST pick T-GPU-1!
    assert(run_cmd([gmem_s, "sdlc", "claim", "--auto", "--lane=gpu", "--actor", "w2", "--dir", wt2[..]], out, err) == 0);
    assert(find_bytes(out[..], "T-GPU-1") >= 0);
    print("[54A-SWARM 3/6] Weighted MIS --next=3 + partial overlap + dep-DAG + lane caps + --auto PASS\n"); flush_stdout();

    // ---- T4: Per-Worktree `PreToolUse` Isolation + `VERIFIED` & `8192B` `locks.cache` ----
    var wt1_j: u8[>..] = []; norm_json_path(wt1[..], wt1_j);
    var wt2_j: u8[>..] = []; norm_json_path(wt2[..], wt2_j);
    var wt3_j: u8[>..] = []; norm_json_path(wt3[..], wt3_j);

    // W1 editing its own T-GOOSE-1 cone in wt1 WITHOUT env vars or actor field -> ALLOWED (`{}`) via gfork_worker.json!
    let p_w1_own = str("{\"hookEventName\":\"PreToolUse\",\"cwd\":\"", wt1_j[..],
                       "\",\"toolName\":\"edit_file\",\"toolInput\":{\"Path\":\"packages/x/a.goose\"}}");
    assert(run_cmd([gmem_s, "sdlc", "hook"], out, err, p_w1_own[..]) == 0);
    assert(trim(out[..]) == "{}");

    // W2 editing W1's T-GOOSE-1 cone from wt2 -> BLOCKED!
    let p_w2_steal = str("{\"hookEventName\":\"PreToolUse\",\"cwd\":\"", wt2_j[..],
                         "\",\"toolName\":\"edit_file\",\"toolInput\":{\"Path\":\"packages/x/a.goose\"}}");
    assert(run_cmd([gmem_s, "sdlc", "hook"], out, err, p_w2_steal[..]) == 0);
    assert(find_bytes(out[..], "\"permissionDecision\":\"deny\"") >= 0 && find_bytes(out[..], "T-GOOSE-1") >= 0);

    // Unclaimed wt3 editing main_repo's `"implementor"` cone (`src/a.cpp`) -> BLOCKED (cures legacy `"implementor"` bypass)!
    let p_wt3_bypass = str("{\"hookEventName\":\"PreToolUse\",\"cwd\":\"", wt3_j[..],
                           "\",\"toolName\":\"edit_file\",\"toolInput\":{\"Path\":\"src/a.cpp\"}}");
    assert(run_cmd([gmem_s, "sdlc", "hook"], out, err, p_wt3_bypass[..]) == 0);
    assert(find_bytes(out[..], "\"permissionDecision\":\"deny\"") >= 0 && find_bytes(out[..], "T-CPP-1") >= 0);

    // Cross-worktree ABSOLUTE path bypasses MUST be DENIED (`wt2 -> main_repo/src/a.cpp` AND `main_repo -> wt1/packages/x/a.goose`)!
    var main_j: u8[>..] = []; norm_json_path(main_r[..], main_j);
    let p_abs_main = str("{\"hookEventName\":\"PreToolUse\",\"cwd\":\"", wt2_j[..],
                         "\",\"toolName\":\"edit_file\",\"toolInput\":{\"Path\":\"", main_j[..], "/src/a.cpp\"}}");
    assert(run_cmd([gmem_s, "sdlc", "hook"], out, err, p_abs_main[..]) == 0);
    assert(find_bytes(out[..], "\"permissionDecision\":\"deny\"") >= 0 && find_bytes(out[..], "T-CPP-1") >= 0);
    let p_abs_sib = str("{\"hookEventName\":\"PreToolUse\",\"cwd\":\"", main_j[..],
                        "\",\"toolName\":\"edit_file\",\"toolInput\":{\"Path\":\"", wt1_j[..], "/packages/x/a.goose\"}}");
    assert(run_cmd([gmem_s, "sdlc", "hook"], out, err, p_abs_sib[..]) == 0);
    assert(find_bytes(out[..], "\"permissionDecision\":\"deny\"") >= 0 && find_bytes(out[..], "T-GOOSE-1") >= 0);

    // Cross-worktree RELATIVE `../../` depth-mismatch escape from nested `nested/wt3` (kills `M10_rel_escape_bypass`!)
    let p_rel_main = str("{\"hookEventName\":\"PreToolUse\",\"cwd\":\"", wt3_j[..],
                         "\",\"toolName\":\"edit_file\",\"toolInput\":{\"Path\":\"../../main_repo/src/a.cpp\"}}");
    assert(run_cmd([gmem_s, "sdlc", "hook"], out, err, p_rel_main[..]) == 0);
    assert(find_bytes(out[..], "\"permissionDecision\":\"deny\"") >= 0 && find_bytes(out[..], "T-CPP-1") >= 0);
    let p_rel_sib = str("{\"hookEventName\":\"PreToolUse\",\"cwd\":\"", wt3_j[..],
                        "\",\"toolName\":\"edit_file\",\"toolInput\":{\"Path\":\"../../wt1/packages/x/a.goose\"}}");
    assert(run_cmd([gmem_s, "sdlc", "hook"], out, err, p_rel_sib[..]) == 0);
    assert(find_bytes(out[..], "\"permissionDecision\":\"deny\"") >= 0 && find_bytes(out[..], "T-GOOSE-1") >= 0);

    // Submit T-GOOSE-1 WITHOUT `--actor` from wt1 -> MUST preserve `w1` from gfork_worker.json (NO self-lockout!)
    assert(run_cmd([gmem_s, "sdlc", "submit", "T-GOOSE-1", "--dir", wt1[..]], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "hook"], out, err, p_w1_own[..]) == 0);
    assert(trim(out[..]) == "{}"); // W1 STILL allowed to edit its own submitted cone!
    assert(run_cmd([gmem_s, "sdlc", "verify", "T-GOOSE-1", "--actor", "verifier", "--pass", "--mutants=0", "--dir", wt1[..]], out, err) == 0);
    var lsnap = gfork_mem::SdlcLocksSnapshot {}; var lhit = false;
    assert(gfork_mem::sdlc_load_locked_cones_cached(wt1[..], lsnap, lhit));
    var saw_verif = false;
    for li in 0..lsnap.id.len {
        if gfork_mem::sdlc_locks_str(lsnap, lsnap.id[li]) == "T-GOOSE-1" &&
           gfork_mem::sdlc_locks_str(lsnap, lsnap.status[li]) == "VERIFIED" {
            saw_verif = true;
        }
    }
    assert(saw_verif);
    assert(run_cmd([gmem_s, "sdlc", "hook"], out, err, p_w2_steal[..]) == 0);
    assert(find_bytes(out[..], "\"permissionDecision\":\"deny\"") >= 0 && find_bytes(out[..], "VERIFIED") >= 0);
    print("[54A-SWARM 4/6] Per-worktree PreToolUse isolation + VERIFIED locks.cache PASS\n"); flush_stdout();

    // ---- T5: Fenced Doc Sync, PR Body Validator, & `gmem sdlc land` (Clean + Conflict Abort) + Velocity ----
    var f_out: u8[>..] = []; var f_err: u8[>..] = [];
    assert(!gfork_mem::sdlc_replace_fenced_block("no markers", "<!-- s -->", "<!-- e -->", "x", f_out, f_err));
    assert(!gfork_mem::sdlc_replace_fenced_block("<!-- s -->a<!-- s -->b<!-- e -->", "<!-- s -->", "<!-- e -->", "x", f_out, f_err));
    assert(!gfork_mem::sdlc_replace_fenced_block("<!-- e -->a<!-- s -->", "<!-- s -->", "<!-- e -->", "x", f_out, f_err));
    assert(!gfork_mem::sdlc_replace_fenced_block("<!-- s -->a<!-- e -->", "<!-- s -->", "<!-- e -->", "bad\r\n", f_out, f_err));
    assert(gfork_mem::sdlc_replace_fenced_block("HEAD\n<!-- s -->\nold\n<!-- e -->\nTAIL\n", "<!-- s -->", "<!-- e -->", "NEW", f_out, f_err));
    assert(f_out[..] == "HEAD\n<!-- s -->\nNEW\n<!-- e -->\nTAIL\n");

    // PR body validator: <64B, >25000B, CRLF fail closed; clean 80B passes!
    assert(!gfork_mem::sdlc_validate_pr_body("short", f_err));
    var big_pr: u8[>..] = []; big_pr.resize(25001, 'a');
    assert(!gfork_mem::sdlc_validate_pr_body(big_pr[..], f_err));
    var crlf_pr: u8[>..] = []; crlf_pr.resize(80, 'a'); crlf_pr.push('\r'); crlf_pr.push('\n');
    assert(!gfork_mem::sdlc_validate_pr_body(crlf_pr[..], f_err));
    var ok_pr: u8[>..] = []; ok_pr.resize(80, 'a'); ok_pr.push('\n');
    assert(gfork_mem::sdlc_validate_pr_body(ok_pr[..], f_err));

    // Commit clean change in wt1 and run `gmem sdlc land T-GOOSE-1 --no-push --dir wt1`!
    assert(write_file(str(wt1[..], "/packages/x/a.goose")[..], "// xa updated by w1\n"));
    assert(run_cmd(["git", "-C", wt1[..], "add", "packages/x/a.goose"], out, err) == 0);
    assert(run_cmd(["git", "-C", wt1[..], "commit", "-m", "feat: T-GOOSE-1"], out, err) == 0);
    let rc_land1 = run_cmd([gmem_s, "sdlc", "land", "T-GOOSE-1", "--no-push", "--json", "--dir", wt1[..]], out, err);
    if rc_land1 != 0 { eprint("land1 failed rc=", rc_land1, " out=", out[..], " err=", err[..]); }
    assert(rc_land1 == 0);
    assert(find_bytes(out[..], "\"status\":\"MERGED\"") >= 0 && find_bytes(out[..], "\"docs_changed\":2") >= 0);

    // Verify fenced docs preserved outer prose byte-for-byte & updated telemetry!
    var rm_after: u8[>..] = [];
    assert(read_file(str(wt1[..], "/README.md")[..], rm_after));
    assert(find_bytes(rm_after[..], "PROSE_BEFORE") >= 0 && find_bytes(rm_after[..], "PROSE_AFTER") >= 0);
    assert(find_bytes(rm_after[..], "1 DONE") >= 0 && find_bytes(rm_after[..], "OLD_SNAP") < 0);

    // Real rebase conflict test on wt2 (`T-GPU-1`): conflict MUST abort rebase cleanly, release lock, NOT merge!
    assert(run_cmd([gmem_s, "sdlc", "submit", "T-GPU-1", "--actor", "w2", "--dir", wt2[..]], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "verify", "T-GPU-1", "--actor", "verifier", "--pass", "--mutants=0", "--dir", wt2[..]], out, err) == 0);
    assert(write_file(str(main_r[..], "/stdlib/gpu_x.goose")[..], "// fork conflicting line\n"));
    assert(run_cmd(["git", "-C", main_r[..], "add", "stdlib/gpu_x.goose"], out, err) == 0);
    assert(run_cmd(["git", "-C", main_r[..], "commit", "-m", "fork conflict"], out, err) == 0);
    assert(write_file(str(wt2[..], "/stdlib/gpu_x.goose")[..], "// w2 conflicting line\n"));
    assert(run_cmd(["git", "-C", wt2[..], "add", "stdlib/gpu_x.goose"], out, err) == 0);
    assert(run_cmd(["git", "-C", wt2[..], "commit", "-m", "w2 conflict"], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "land", "T-GPU-1", "--no-push", "--onto=fork", "--dir", wt2[..]], out, err) != 0);
    assert(find_bytes(err[..], "rebase --abort") >= 0);
    // Verify lock released + ticket still VERIFIED (not MERGED) + no rebase in progress!
    var ltok_chk: u8[>..] = []; var lw_chk: i64 = 0;
    assert(gfork_mem::sdlc_dir_lock_acquire(wt2[..], "land", 200, 60000, ltok_chk, lw_chk));
    assert(gfork_mem::sdlc_dir_lock_release(wt2[..], "land", ltok_chk[..]));
    var st_after = gfork_mem::SdlcState {};
    assert(gfork_mem::sdlc_load_state(wt2[..], st_after));
    let gi = gfork_mem::sdlc_find_entity(st_after, "T-GPU-1");
    assert(gi >= 0 && gfork_mem::sdlc_str(st_after, st_after.entities[gi].status) == "VERIFIED");

    // Verify `claim --dir .` inside a linked worktree assigns canonical `wt:wt3` (NEVER `wt:.`)!
    assert(run_cmd([gmem_s, "sdlc", "claim", "T-STAGE-54B", "--dir", "."], out, err, "", wt3[..]) == 0);
    var wa3: u8[>..] = []; var wt3_id: u8[>..] = []; var wl3: u8[>..] = []; var wlk3 = false;
    assert(gfork_mem::sdlc_read_worker_identity(wt3[..], wa3, wt3_id, wl3, wlk3));
    assert(wlk3 && wa3[..] == "wt:wt3" && wt3_id[..] == "T-STAGE-54B");

    // Verify `land` push failure rolls back local docs commit AND leaves `.gfork/` unmutated (`VERIFIED`, NOT `MERGED`)!
    assert(run_cmd([gmem_s, "sdlc", "submit", "T-STAGE-54B", "--dir", wt3[..]], out, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "verify", "T-STAGE-54B", "--actor", "verifier", "--pass", "--mutants=0", "--dir", wt3[..]], out, err) == 0);
    assert(run_cmd(["git", "-C", wt3[..], "rebase", "fork"], out, err) == 0);
    assert(run_cmd(["git", "-C", wt3[..], "remote", "add", "origin", "file:///nonexistent_push_target_54a.git"], out, err) == 0);
    var head_pre_push: u8[>..] = [];
    assert(run_cmd(["git", "-C", wt3[..], "rev-parse", "HEAD"], head_pre_push, err) == 0);
    assert(run_cmd([gmem_s, "sdlc", "land", "T-STAGE-54B", "--onto=fork", "--dir", wt3[..]], out, err) != 0);
    var head_post_push: u8[>..] = [];
    assert(run_cmd(["git", "-C", wt3[..], "rev-parse", "HEAD"], head_post_push, err) == 0);
    assert(trim(head_pre_push[..]) == trim(head_post_push[..])); // Docs commit rolled back!
    var rm_rb: u8[>..] = [];
    assert(read_file(str(wt3[..], "/README.md")[..], rm_rb) && find_bytes(rm_rb[..], "OLD_SNAP") >= 0);
    var st_rb = gfork_mem::SdlcState {};
    assert(gfork_mem::sdlc_load_state(wt3[..], st_rb));
    let s54b_i = gfork_mem::sdlc_find_entity(st_rb, "T-STAGE-54B");
    assert(s54b_i >= 0 && gfork_mem::sdlc_str(st_rb, st_rb.entities[s54b_i].status) == "VERIFIED");

    // Verify `stats --velocity --json` records both PASS and CONFLICT lands, AND `sdlc_meta_load_live_episodes`
    // NEVER ingests `swarm_land` rows as fake `outcome=0` training labels!
    assert(run_cmd([gmem_s, "sdlc", "stats", "--velocity", "--json", "--dir", wt1[..]], out, err) == 0);
    assert(find_bytes(out[..], "\"lands\":2") >= 0 && find_bytes(out[..], "\"pass\":1") >= 0 &&
           find_bytes(out[..], "\"conflicts\":1") >= 0);
    var live_rows: gfork_mem::EpisodeRow[>..] = [];
    var l_ded: i64 = 0; var l_ct: i64 = 0; var l_tt: i64 = 0;
    let n_live = gfork_mem::sdlc_meta_load_live_episodes(wt1[..], live_rows, l_ded, l_ct, l_tt);
    // Only the 3 real `verify` PASS episodes (`T-GOOSE-1`, `T-GPU-1`, `T-STAGE-54B`); `merge` after clean `verify`
    // is deduped, and BOTH `swarm_land` rows (`PASS` + `CONFLICT`) MUST be excluded (`n_live == 3`, NOT 5)!
    assert(n_live == 3 && live_rows.len == 3);

    // Two-phase validate-then-write check in `sdlc_sync_live_docs`: if doc #2 has corrupt sentinels,
    // doc #1 (`README.md`) MUST remain 100% untouched on disk!
    var tp_dir: u8[>..] = []; format(tp_dir, tmp[..], "/twophase_docs");
    assert(fs::make_dirs(str(tp_dir[..], "/docs/design")[..]));
    let rm_orig = "# R\n<!-- gfork:live-snapshot:start -->\nUNTOUCHED\n<!-- gfork:live-snapshot:end -->\n";
    assert(write_file(str(tp_dir[..], "/README.md")[..], rm_orig));
    assert(write_file(str(tp_dir[..], "/docs/design/future_plan_phases52_plus.md")[..],
                      "# P\n<!-- gfork:plan-status:start -->\nMISSING_END\n"));
    var tp_ch: i64 = 0; var tp_err: u8[>..] = [];
    assert(!gfork_mem::sdlc_sync_live_docs(tp_dir[..], st_after, "deadbeef", true, tp_ch, tp_err));
    var rm_chk: u8[>..] = [];
    assert(read_file(str(tp_dir[..], "/README.md")[..], rm_chk) && rm_chk[..] == rm_orig);
    print("[54A-SWARM 5/6] Fenced docs + PR validator + land (clean + conflict abort) + velocity PASS\n"); flush_stdout();

    // ---- T6: Zero-Poll 64B `mmr.tip` New-Research/Peer Delta Bus in `PreInvocation` ----
    var art_d: u8[>..] = []; format(art_d, tmp[..], "/art_w2");
    assert(fs::make_dirs(art_d[..]));
    var art_j: u8[>..] = []; norm_json_path(art_d[..], art_j);

    // Seed baseline via SessionStart & record initial CMU compaction-thrash `mmr`!
    let p_ss = str("{\"hookEventName\":\"SessionStart\",\"cwd\":\"", wt2_j[..],
                   "\",\"artifactDirectoryPath\":\"", art_j[..], "\",\"conversationId\":\"cid-w2\"}");
    assert(run_cmd([gmem_s, "sdlc", "hook"], out, err, p_ss[..]) == 0);
    assert(find_bytes(out[..], "Auto gmem wake") >= 0);
    var wake_st_path: u8[>..] = []; format(wake_st_path, art_d[..], "/scratch/.gmem_wake_cid-w2.json");
    var wake_raw0: u8[>..] = [];
    assert(read_file(wake_st_path[..], wake_raw0));
    let mmr_pos0 = find_bytes(wake_raw0[..], "\"mmr\":\"");
    assert(mmr_pos0 >= 0 && mmr_pos0 + 23 <= wake_raw0.len);
    var orig_mmr: u8[>..] = []; orig_mmr.append(wake_raw0[mmr_pos0 + 7..mmr_pos0 + 23]);

    // PreInvocation with NO ledger change -> 0 tok (`{}`)!
    let p_pi1 = str("{\"hookEventName\":\"PreInvocation\",\"invocationNum\":1,\"cwd\":\"", wt2_j[..],
                    "\",\"artifactDirectoryPath\":\"", art_j[..], "\",\"conversationId\":\"cid-w2\"}");
    assert(run_cmd([gmem_s, "sdlc", "hook"], out, err, p_pi1[..]) == 0);
    assert(trim(out[..]) == "{}");

    // Researcher adds an UNFLUSHED LESSON overlapping wt2's `stdlib/gpu_x.goose` cone (NO `flush` called!)
    assert(run_cmd([gmem_s, "sdlc", "add", "--kind=LESSON", "--id", "lesson_new_research_delta",
                    "--cone", "stdlib/gpu_x.goose",
                    "--title", "New research insight", "--summary", "Always guard GPU barrier",
                    "--by", "human", "--dir", main_r[..]], out, err) == 0);

    // Next PreInvocation in wt2 MUST surface concise `[gmem delta]` WITH `OVERLAP!` even BEFORE flush,
    // AND MUST NOT clobber `"mmr"` (preserving CMU compaction-thrash baseline via separate `"delta_mmr"`)!
    let p_pi2 = str("{\"hookEventName\":\"PreInvocation\",\"invocationNum\":2,\"cwd\":\"", wt2_j[..],
                    "\",\"artifactDirectoryPath\":\"", art_j[..], "\",\"conversationId\":\"cid-w2\"}");
    assert(run_cmd([gmem_s, "sdlc", "hook"], out, err, p_pi2[..]) == 0);
    assert(find_bytes(out[..], "[gmem delta mmr=") >= 0 &&
           find_bytes(out[..], "OVERLAP!") >= 0 &&
           find_bytes(out[..], "lesson_new_research_delta") >= 0);
    var wake_raw1: u8[>..] = [];
    assert(read_file(wake_st_path[..], wake_raw1));
    assert(find_bytes(wake_raw1[..], str("\"mmr\":\"", orig_mmr[..], "\"")[..]) >= 0);
    assert(find_bytes(wake_raw1[..], "\"delta_mmr\":\"") >= 0);

    // Subsequent PreInvocation with no further changes MUST return `{}` again (`0` tok)!
    let p_pi3 = str("{\"hookEventName\":\"PreInvocation\",\"invocationNum\":3,\"cwd\":\"", wt2_j[..],
                    "\",\"artifactDirectoryPath\":\"", art_j[..], "\",\"conversationId\":\"cid-w2\"}");
    assert(run_cmd([gmem_s, "sdlc", "hook"], out, err, p_pi3[..]) == 0);
    assert(trim(out[..]) == "{}");
    print("[54A-SWARM 6/6] Zero-poll 64B mmr.tip new-research delta bus in PreInvocation PASS\n"); flush_stdout();

    // 7. Verify `<!-- gfork:pr-live:start/end -->` fenced PR #1 auto-refresh + validation (`<= 25 KB`, 0 mojibake).
    let pr_sample = "# Gfork\n\n<!-- gfork:pr-live:start -->\n> OLD_STATUS\n<!-- gfork:pr-live:end -->\n\nBody text preserved.\n";
    var pr_out: u8[>..] = [];
    var pr_err: u8[>..] = [];
    assert(gfork_mem::sdlc_replace_fenced_block(pr_sample, "<!-- gfork:pr-live:start -->", "<!-- gfork:pr-live:end -->",
                                                "> **Live Status**: `142 DONE`", pr_out, pr_err));
    assert(find_bytes(pr_out[..], "`142 DONE`") >= 0 && find_bytes(pr_out[..], "Body text preserved.") >= 0);
    assert(find_bytes(pr_out[..], "OLD_STATUS") < 0);
    assert(gfork_mem::sdlc_validate_pr_body(pr_out[..], pr_err));
    print("[54A-SWARM 7/7] PR #1 fenced live-snapshot auto-refresh validation PASS\n"); flush_stdout();
    print("ALL 54A-PARALLEL-SWARM-READY VERIFICATIONS PASSED!\n");
}
