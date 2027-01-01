// `54A-SPEC-HYGIENE-PULSE` Verification:
//   T1: `sdlc_check_cone_paths_exist` (0%-FP blocking on real source trees, accepts brand-new `test/*.goose`
//       when parent `test/` exists, rejects missing parent dirs & path traversal, preserves synthetic empty-dir tests)
//   T2: Strictly 0%-blocking `SPEC_HYGIENE` & `CONE_SPLIT_HINT` (`>8` files, `>600` ch, `>=3` whole-word `PLUS`,
//       missing 4-Tag cues; clean 4-Tag ticket emits 0 warnings)
//   T3: Auto `BLAST_TESTS:` reusing `sdlc_cone_imports_target` across `add`, `fold`, & `claim` (plus live repo blast)
//   T4: Closed `FRICTION->Researcher` wake loop (swaps 2 `[DROPPED]` slots for Top-2 recent `FRICTION`s,
//       truncates `>80`-ch UTF-8 `FRICTION` summaries, echoes 4-Tag Contract in `role[researcher]:`, `wake <= 512` tok)
import std, os, fs, proc, json, gfork_mem;

fn check(cond: bool, msg: const u8[:]) {
    if !cond {
        write_stderr(str("FAIL: ", msg, "\n")[..]);
        exit(1);
    }
}

fn find_gmem_bin(out: u8[>..]&) {
    out.clear();
    if env("GMEM_BIN", out) && out.len > 0 { return; }
    #if TARGET_OS == "windows" {
        if file_exists("build_win/gmem.exe") { out.append("build_win/gmem.exe"); return; }
        out.append("build/gmem.exe");
    } else {
        if file_exists("/home/dadhi/goose_wsl_mod/gmem") { out.append("/home/dadhi/goose_wsl_mod/gmem"); return; }
        out.append("build/gmem");
    }
}

fn run_gmem(gmem: const u8[:], argv_tail: (const u8[:])[:]) -> proc::Out {
    var av: (const u8[:])[>..] = [];
    av.push(gmem);
    for a in argv_tail { av.push(a); }
    return proc::run(av[..], ".", "", 30000);
}

fn init_ledger(root: const u8[:], gmem: const u8[:]) {
    check(fs::make_dirs(root), "mkdir temp root");
    let r = run_gmem(gmem, ["init", "--dir", root, "--format=json"]);
    check(r.code == 0, str("gmem init failed: ", r.out[..], r.err[..])[..]);
}

fn t1_cone_path_existence(tmp: const u8[:], gmem: const u8[:]) {
    let repo = fs::join(tmp, "t1_repo");
    init_ledger(repo[..], gmem);
    check(fs::make_dirs(fs::join(repo[..], "src")[..]), "mkdir src");
    check(fs::make_dirs(fs::join(repo[..], "test")[..]), "mkdir test");
    check(write_file(fs::join(repo[..], "src/mod.goose")[..], "import std;\n"), "write src/mod.goose");

    // Existing file + brand-new test file (existing parent `test/`) + glob under existing dir + root-level new file -> PASS!
    var err: u8[>..] = [];
    check(gfork_mem::sdlc_check_cone_paths_exist(repo[..], "src/mod.goose,src/*.goose,test/phase54a_new_verify.goose,new_root.goose", err),
          str("expected existing + glob + new-under-existing-parent to pass: ", err[..])[..]);

    // Missing parent directory (including glob under missing dir) -> FAIL-CLOSED!
    err.clear();
    check(!gfork_mem::sdlc_check_cone_paths_exist(repo[..], "packages/no_such_pkg/foo.goose", err),
          "missing parent dir must fail closed");
    check(find_bytes(err[..], "invalid cone path") >= 0, "missing parent error message");
    err.clear();
    check(!gfork_mem::sdlc_check_cone_paths_exist(repo[..], "packages/no_such_pkg/*.goose", err),
          "glob under missing parent dir must fail closed");

    // Path traversal, POSIX absolute, Windows absolute, & Windows drive-relative paths -> FAIL-CLOSED!
    err.clear();
    check(!gfork_mem::sdlc_check_cone_paths_exist(repo[..], "../escape.goose", err), "traversal must fail closed");
    err.clear();
    check(!gfork_mem::sdlc_check_cone_paths_exist(repo[..], "src/../escape.goose", err), "mid traversal must fail closed");
    err.clear();
    check(!gfork_mem::sdlc_check_cone_paths_exist(repo[..], "/etc/passwd", err), "posix abs must fail closed");
    err.clear();
    check(!gfork_mem::sdlc_check_cone_paths_exist(repo[..], "C:/foo.goose", err), "win abs must fail closed");
    err.clear();
    check(!gfork_mem::sdlc_check_cone_paths_exist(repo[..], "C:foo.goose", err), "win drive-relative must fail closed");

    // Empty synthetic dir (no source tree) keeps backward compatibility for synthetic cones, while still blocking `..`!
    let syn = fs::join(tmp, "t1_syn");
    init_ledger(syn[..], gmem);
    err.clear();
    check(gfork_mem::sdlc_check_cone_paths_exist(syn[..], "src/fake_mod.goose", err),
          "synthetic empty dir should allow synthetic cones");
    err.clear();
    check(!gfork_mem::sdlc_check_cone_paths_exist(syn[..], "../bad.goose", err),
          "synthetic empty dir must still reject traversal");

    // CLI `gmem sdlc add` blocks missing parent dir, accepts brand-new `test/*.goose`!
    let r_bad = run_gmem(gmem, ["sdlc", "add", "--kind=REQ", "--id=T_BAD_CONE", "--stage=54A",
                                "--cone=packages/missing_dir/x.goose", "--title=Bad", "--dir", repo[..]]);
    check(r_bad.code != 0 && find_bytes(r_bad.err[..], "invalid cone path") >= 0,
          str("gmem sdlc add should block missing parent cone: ", r_bad.out[..], r_bad.err[..])[..]);

    let r_ok = run_gmem(gmem, ["sdlc", "add", "--kind=REQ", "--id=T_NEW_TEST", "--stage=54A",
                               "--cone=src/mod.goose,test/brand_new_verify.goose",
                               "--title=New Test", "--summary=Seam: f@src/mod.goose; Fail-closed: bounded; Hazard: mutant",
                               "--dir", repo[..]]);
    check(r_ok.code == 0, str("gmem sdlc add should accept new file in existing test/ dir: ", r_ok.out[..], r_ok.err[..])[..]);

    // `sdlc_fold` also fail-closes atomically pre-flight if ANY ticket in a multi-ticket batch has a missing parent dir!
    var ev = gfork_mem::SdlcEvent { rev: 1 };
    ev.kind.append("REQ"); ev.id.append("T_FOLD_BAD"); ev.status.append("PROPOSED");
    ev.stage.append("54A"); ev.cone.append("packages/ghost_pkg/a.goose"); ev.actor.append("agent");
    ev.tier.append("draft"); ev.title.append("Ghost");
    var eh: u8[>..] = [];
    check(gfork_mem::sdlc_emit_inbox(repo[..], ev, eh), "emit ghost proposed");
    var fres = gfork_mem::FoldResult {};
    check(!gfork_mem::sdlc_fold(repo[..], "T_NEW_TEST,T_FOLD_BAD", "", "", "", "human", true, "", fres, "", true),
          "sdlc_fold must fail-closed atomically on missing parent dir");
    check(fres.accepted == 0 && find_bytes(fres.msg[..], "invalid cone path") >= 0,
          str("sdlc_fold bad cone diag: ", fres.msg[..])[..]);
    var st_after = gfork_mem::SdlcState {};
    check(gfork_mem::sdlc_load_state(repo[..], st_after), "reload after failed fold");
    let gi = gfork_mem::sdlc_find_entity(st_after, "T_NEW_TEST");
    check(gi >= 0 && gfork_mem::sdlc_str(st_after, st_after.entities[gi].status) == "PROPOSED",
          "atomic fold preflight must leave T_NEW_TEST PROPOSED");

    print("  [1/4] cone path existence (0%-FP + new test/*.goose + traversal guard) OK\n");
}

fn t2_nonblocking_spec_hygiene(tmp: const u8[:], gmem: const u8[:]) {
    // Clean 4-Tag summary -> 0 warnings; bare author handle `@gognaa` does NOT satisfy Seam!
    var buf: u8[>..] = [];
    gfork_mem::sdlc_append_spec_hygiene("T_CLEAN", "src/a.goose,test/a_verify.goose",
        "Seam: f@src/a.goose; Reuse/Del: reuse helper; Fail-closed: cap<=8; Hazard: overflow (SURPLUS is fine)", buf);
    check(buf.len == 0, str("clean 4-tag ticket should emit 0 hygiene warnings, got: ", buf[..])[..]);
    buf.clear();
    gfork_mem::sdlc_append_spec_hygiene("T_HANDLE", "src/a.goose",
        "Credit @gognaa; Fail-closed: ok; Hazard: edge", buf);
    check(find_bytes(buf[..], "SPEC_HYGIENE(T_HANDLE: missing Seam)") >= 0,
          str("bare @handle must NOT satisfy Seam: ", buf[..])[..]);

    // Bloated (>8 files, >600 ch, >=3 whole-word PLUS, missing 4-Tag cues) -> emits BOTH hints!
    buf.clear();
    var long_s: u8[>..] = [];
    long_s.append("Part1 PLUS Part2 PLUS Part3 PLUS ");
    for _ in 0..60 { long_s.append("0123456789"); }
    gfork_mem::sdlc_append_spec_hygiene("T_BLOAT",
        "a.goose,b.goose,c.goose,d.goose,e.goose,f.goose,g.goose,h.goose,i.goose", long_s[..], buf);
    check(find_bytes(buf[..], "CONE_SPLIT_HINT(T_BLOAT: files=9>8 len=") >= 0, str("expected CONE_SPLIT_HINT: ", buf[..])[..]);
    check(find_bytes(buf[..], "PLUS=3>=3") >= 0, str("expected PLUS=3>=3: ", buf[..])[..]);
    check(find_bytes(buf[..], "SPEC_HYGIENE(T_BLOAT: missing Seam/Fail-closed/Hazard)") >= 0,
          str("expected SPEC_HYGIENE missing tags: ", buf[..])[..]);

    // Verify strictly 0%-blocking on BOTH `gmem sdlc add` AND `gmem sdlc fold`!
    let repo = fs::join(tmp, "t2_repo");
    init_ledger(repo[..], gmem);
    let r_add = run_gmem(gmem, ["sdlc", "add", "--kind=REQ", "--id=T_NOBLOCK", "--stage=54A",
                                "--cone=a.goose,b.goose,c.goose,d.goose,e.goose,f.goose,g.goose,h.goose,i.goose",
                                "--title=Mega", "--summary", long_s[..], "--dir", repo[..]]);
    check(r_add.code == 0, str("SPEC_HYGIENE must NEVER block add: ", r_add.out[..], r_add.err[..])[..]);
    check(find_bytes(r_add.out[..], "CONE_SPLIT_HINT(T_NOBLOCK:") >= 0 &&
          find_bytes(r_add.out[..], "SPEC_HYGIENE(T_NOBLOCK:") >= 0,
          str("add should print non-blocking hygiene cues: ", r_add.out[..])[..]);

    let r_fold = run_gmem(gmem, ["sdlc", "fold", "--accept=T_NOBLOCK", "--by=human", "--dir", repo[..]]);
    check(r_fold.code == 0, str("SPEC_HYGIENE must NEVER block fold: ", r_fold.out[..], r_fold.err[..])[..]);
    check(find_bytes(r_fold.out[..], "CONE_SPLIT_HINT(T_NOBLOCK:") >= 0 &&
          find_bytes(r_fold.out[..], "SPEC_HYGIENE(T_NOBLOCK:") >= 0,
          str("fold should print non-blocking hygiene cues: ", r_fold.out[..])[..]);

    print("  [2/4] 0%-blocking SPEC_HYGIENE & CONE_SPLIT_HINT OK\n");
}

fn t3_auto_blast_tests(tmp: const u8[:], gmem: const u8[:]) {
    let repo = fs::join(tmp, "t3_repo");
    init_ledger(repo[..], gmem);
    check(fs::make_dirs(fs::join(repo[..], "packages/gfork_mem")[..]), "mkdir pkg");
    check(fs::make_dirs(fs::join(repo[..], "test")[..]), "mkdir test");
    check(write_file(fs::join(repo[..], "packages/gfork_mem/sdlc.goose")[..], "namespace gfork_mem;\n"), "write sdlc");
    check(write_file(fs::join(repo[..], "test/t_imp.goose")[..], "import std, gfork_mem;\n"), "write t_imp");
    check(write_file(fs::join(repo[..], "test/t_self.goose")[..], "import gfork_mem;\n"), "write t_self");
    check(write_file(fs::join(repo[..], "test/t_unrel.goose")[..], "import std, os;\n"), "write t_unrel");

    // 1. `gmem sdlc add` emits BLAST_TESTS excluding self-cone & unrelated tests!
    let r_add = run_gmem(gmem, ["sdlc", "add", "--kind=REQ", "--id=T_BLAST", "--stage=54A",
                                "--cone=packages/gfork_mem/sdlc.goose,test/t_self.goose",
                                "--title=Blast", "--summary=Seam: f@packages/gfork_mem/sdlc.goose; Fail-closed: ok; Hazard: h",
                                "--dir", repo[..]]);
    check(r_add.code == 0, str("add blast failed: ", r_add.out[..], r_add.err[..])[..]);
    check(find_bytes(r_add.out[..], "BLAST_TESTS: test/t_imp.goose") >= 0, str("add missing BLAST_TESTS: ", r_add.out[..])[..]);
    check(find_bytes(r_add.out[..], "t_unrel") < 0 && find_bytes(r_add.out[..], "t_self") < 0,
          str("add BLAST_TESTS leaked unrel/self: ", r_add.out[..])[..]);

    // 2. `gmem sdlc fold` emits BLAST_TESTS!
    let r_fold = run_gmem(gmem, ["sdlc", "fold", "--accept=T_BLAST", "--by=human", "--dir", repo[..]]);
    check(r_fold.code == 0 && find_bytes(r_fold.out[..], "BLAST_TESTS: test/t_imp.goose") >= 0,
          str("fold missing BLAST_TESTS: ", r_fold.out[..], r_fold.err[..])[..]);

    // 3. `gmem sdlc claim` emits BLAST_TESTS!
    let r_cl = run_gmem(gmem, ["sdlc", "claim", "T_BLAST", "--actor=impl_t3", "--dir", repo[..]]);
    check(r_cl.code == 0 && find_bytes(r_cl.out[..], "BLAST_TESTS: test/t_imp.goose") >= 0,
          str("claim missing BLAST_TESTS: ", r_cl.out[..], r_cl.err[..])[..]);

    // 4. Live repo sanity: `packages/gfork_mem/sdlc.goose` discovers >6 tests, reverse-lex first, capped w/ `(+N more)`!
    //    AND pure C++ cone (`src/z3prove.h`) returns 0 cleanly with 0 test reads!
    var live_b: u8[>..] = [];
    let live_n = gfork_mem::sdlc_append_blast_tests(".", "packages/gfork_mem/sdlc.goose", live_b);
    check(live_n > 6 && find_bytes(live_b[..], "phase54a_auto_synergy_verify.goose") >= 0 &&
          find_bytes(live_b[..], " more)") >= 0,
          str("live repo BLAST_TESTS expected >6 hits + phase54a_auto_synergy_verify + (+N more): ", live_b[..])[..]);
    var cpp_b: u8[>..] = [];
    check(gfork_mem::sdlc_append_blast_tests(".", "src/z3prove.h,docs/README.md", cpp_b) == 0 && cpp_b.len == 0,
          "pure C++/docs cone must return 0 blast tests");

    print("  [3/4] auto BLAST_TESTS across add/fold/claim + live repo (", live_n, " hits) OK\n");
}

fn count_substr(hay: const u8[:], needle: const u8[:]) -> i64 {
    if needle.len == 0 || hay.len < needle.len { return 0; }
    var cnt: i64 = 0;
    var pos: i64 = 0;
    while pos + needle.len <= hay.len {
        let p = find_bytes(hay[pos..], needle);
        if p < 0 { break; }
        cnt += 1;
        pos += p + needle.len;
    }
    return cnt;
}

struct WakeTok {
    used_tok:    i64 = 9999,
    charter_tok: i64 = 9999,
}

fn t4_friction_researcher_wake(tmp: const u8[:], gmem: const u8[:]) {
    let repo = fs::join(tmp, "t4_repo");
    init_ledger(repo[..], gmem);
    check(run_gmem(gmem, ["sdlc", "charter", "amend", "--by=human", "Compact test charter", "--dir", repo[..]]).code == 0,
          "charter amend");

    // Seed 6 DROPPED items + 3 FRICTIONs (the newest one has a 240-byte summary to test <=80ch truncation!)
    for i in 0..6 {
        let id = str("D_PARK_", i);
        let r = run_gmem(gmem, ["sdlc", "drop", id[..], "--reason", "Parked pending metal trigger", "--by=human", "--dir", repo[..]]);
        check(r.code == 0, str("drop failed: ", r.out[..], r.err[..])[..]);
    }
    var ev = gfork_mem::SdlcEvent { rev: 1 };
    var eh: u8[>..] = [];
    // Friction 1 (oldest, hlc=1000) -> MUST NOT appear in Top-2!
    ev.kind.append("FRICTION"); ev.id.append("friction:OLD_1"); ev.status.append("PROPOSED");
    ev.hlc = 1000; ev.actor.append("agent"); ev.tier.append("draft");
    ev.title.append("Old friction"); ev.summary.append("OLD_FRIC_SHOULD_NOT_SHOW");
    check(gfork_mem::sdlc_emit_inbox(repo[..], ev, eh), "emit f1");

    // Friction 2 (2nd newest, hlc=2000, empty summary -> falls back to title!)
    gfork_mem::sdlc_reset_event(ev);
    ev.kind.append("FRICTION"); ev.id.append("friction:MID_2"); ev.status.append("PROPOSED");
    ev.hlc = 2000; ev.actor.append("agent"); ev.tier.append("draft");
    ev.title.append("MID_FRIC_TITLE_FALLBACK");
    check(gfork_mem::sdlc_emit_inbox(repo[..], ev, eh), "emit f2");

    // Friction 3 (newest OPEN, hlc=3000, >200 bytes with 3-byte UTF-8 char straddling byte 80!)
    var huge_f: u8[>..] = [];
    huge_f.append("NEWEST_FRIC_HEAD_");
    for _ in 0..62 { huge_f.push('a'); }
    // Byte offset 79: 3-byte UTF-8 '→' (0xE2 0x86 0x92) straddling byte 80 -> MUST floor-cut cleanly at 79!
    huge_f.push(0xE2); huge_f.push(0x86); huge_f.push(0x92);
    for _ in 0..16 { huge_f.append("0123456789"); }
    huge_f.append("TAIL_SENTINEL_MUST_NOT_APPEAR");
    gfork_mem::sdlc_reset_event(ev);
    ev.kind.append("FRICTION"); ev.id.append("friction:NEW_3"); ev.status.append("PROPOSED");
    ev.hlc = 3000; ev.actor.append("agent"); ev.tier.append("draft");
    ev.title.append("Newest friction"); ev.summary.append(huge_f[..]);
    check(gfork_mem::sdlc_emit_inbox(repo[..], ev, eh), "emit f3");

    // Friction 4 (CLOSED/KILLED with NEWER hlc=4000 -> MUST NOT crowd out open frictions or double-emit!)
    gfork_mem::sdlc_reset_event(ev);
    ev.kind.append("FRICTION"); ev.id.append("friction:CLOSED_4"); ev.status.append("KILLED");
    ev.hlc = 4000; ev.actor.append("agent"); ev.tier.append("draft");
    ev.title.append("Closed friction"); ev.summary.append("CLOSED_FRIC_MUST_NOT_SHOW");
    check(gfork_mem::sdlc_emit_inbox(repo[..], ev, eh), "emit f4");

    // 1. Text wake --role=researcher: echoes 4-Tag Contract, shows Top-2 OPEN FRICTIONs + ONLY 4 [DROPPED]s (swapped 2!), truncates huge_f cleanly!
    let wr = run_gmem(gmem, ["wake", "--role=researcher", "--dir", repo[..]]);
    check(wr.code == 0, str("wake researcher failed: ", wr.out[..], wr.err[..])[..]);
    check(find_bytes(wr.out[..], "4-Tag(Seam:") >= 0 && find_bytes(wr.out[..], "Fail-closed") >= 0,
          str("role[researcher] missing 4-Tag echo: ", wr.out[..])[..]);
    check(count_substr(wr.out[..], "[FRICTION] ") == 2, str("expected 2 [FRICTION] lines: ", wr.out[..])[..]);
    check(count_substr(wr.out[..], "[DROPPED] ") == 4, str("expected 4 [DROPPED] lines (swapped 2): ", wr.out[..])[..]);
    check(find_bytes(wr.out[..], "friction:NEW_3") >= 0 && find_bytes(wr.out[..], "MID_FRIC_TITLE_FALLBACK") >= 0,
          str("missing Top-2 recent open frictions: ", wr.out[..])[..]);
    check(find_bytes(wr.out[..], "OLD_FRIC_SHOULD_NOT_SHOW") < 0, "oldest 3rd friction must not appear");
    check(find_bytes(wr.out[..], "CLOSED_FRIC_MUST_NOT_SHOW") < 0, "closed friction must not crowd out open frictions");
    check(find_bytes(wr.out[..], "TAIL_SENTINEL_MUST_NOT_APPEAR") < 0 &&
          find_bytes(wr.out[..], "NEWEST_FRIC_HEAD_") >= 0 &&
          find_bytes(wr.out[..], "\xE2") < 0,
          str("long UTF-8 friction summary was not floor-cut cleanly <=80B: ", wr.out[..])[..]);

    // 2. JSON wake --role=researcher: valid JSON, used_tok <= 512, charter_tok <= 195, frictions array present!
    let wrj = run_gmem(gmem, ["wake", "--role=researcher", "--format=json", "--dir", repo[..]]);
    check(wrj.code == 0 && find_bytes(wrj.out[..], "\"frictions\":[") >= 0 &&
          find_bytes(wrj.out[..], "TAIL_SENTINEL_MUST_NOT_APPEAR") < 0,
          str("wake researcher JSON check failed: ", wrj.out[..])[..]);
    var wt = WakeTok {};
    let ok_j, jerr = json::decode<WakeTok>(wrj.out[..], wt, false, true, true);
    check(ok_j, str("wake JSON decode failed: ", jerr[..])[..]);
    let used_tok = wt.used_tok;
    let charter_tok = wt.charter_tok;
    check(used_tok <= 512 && charter_tok <= 195,
          str("wake budget breached: used_tok=", used_tok, " charter_tok=", charter_tok)[..]);

    // 3. Implementor wake does NOT swap its 6 [DROPPED]/[KILL] slots for [FRICTION]!
    let wi = run_gmem(gmem, ["wake", "--role=implementor", "--dir", repo[..]]);
    check(wi.code == 0 && count_substr(wi.out[..], "[FRICTION] ") == 0 &&
          (count_substr(wi.out[..], "[DROPPED] ") + count_substr(wi.out[..], "[KILL] ")) == 6,
          str("implementor wake should keep 6 [DROPPED]/[KILL] and 0 [FRICTION]: ", wi.out[..])[..]);

    print("  [4/4] FRICTION->Researcher wake swap + 4-Tag echo + <=80ch/<=512tok (used=", used_tok, ", charter=", charter_tok, ") OK\n");
}

fn main() {
    var gmem: u8[>..] = [];
    find_gmem_bin(gmem);
    let tmp, ok_t = fs::make_temp_dir("p54a_spec_hyg_");
    check(ok_t, "make_temp_dir");

    print("=== 54A-SPEC-HYGIENE-PULSE Verification ===\n");
    t1_cone_path_existence(tmp[..], gmem[..]);
    t2_nonblocking_spec_hygiene(tmp[..], gmem[..]);
    t3_auto_blast_tests(tmp[..], gmem[..]);
    t4_friction_researcher_wake(tmp[..], gmem[..]);

    let _ = fs::remove_tree(tmp[..]);
    print("PASS: 54A-SPEC-HYGIENE-PULSE (4/4)\n");
}
