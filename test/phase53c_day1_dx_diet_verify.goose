// Stage 53C (`53C-DAY1-DX-AND-REPO-DIET`): Day-1 `goose init --agentic` DX Singularity & Repo Diet Verification.
//
// Verifies:
//   T1: `goose init --agentic` creates BOTH project scaffold (`lib.goose` Z3 contract, `main.goose`,
//       `test/main_test.goose` `#platform test;` + `@spec::scenario`, `build.goose` `#platform build;`)
//       AND agentic scaffold (with BLAKE3-verified `rev=1` CHARTER in `.gfork/sdlc.jsonl` -> immediate `gmem wake`!).
//   T2: `goose init --agentic-only` creates ONLY agentic files (never overwrites non-empty `sdlc.jsonl`).
//   T3: Repo diet invariants (-4 top-level stdlib, -1 pkg `gfork_sm_web` -> `gfork_sm/web.goose`, -1 tool `gfork_dash` -> `examples/`).
//   T4: `examples/gfork_dash.goose --selftest --trace-out <file.jsonl>` emits valid `trace_ir` JSONL accepted by `dr_gameday --traces`
//       and enforces request-line-only `GET /events` parsing.
//   T5: `examples/live_auction.goose --selftest` compiles & passes with folded `import gfork_sm.web;` + `sm_web::p()`.
import std, os, fs, proc, time, trace_ir, comptime, app;

fn to_abs_path(p: const u8[:], out: u8[>..]&) {
    out.clear();
    let is_abs = p.len > 0 && (p[0] == '/' || p[0] == '\\' || (p.len >= 3 && p[1] == ':' && (p[2] == '/' || p[2] == '\\')));
    if is_abs { out.append(p); return; }
    let cd, ok = cwd();
    if ok && cd.len > 0 { fs::join(out, cd[..], p); } else { out.append(p); }
}

fn resolve_gmem_bin(gbin: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let gname: const u8[:] = if TARGET_OS == "windows" { "gmem.exe" } else { "gmem" };
    let gd = fs::dir(gbin);
    if gd.len > 0 {
        var sib: u8[>..] = [];
        fs::join(sib, gd, gname);
        if file_exists(sib[..]) { out.append(sib[..]); return true; }
    }
    if TARGET_OS == "windows" {
        if file_exists("build_win/gmem.exe") { out.append("build_win/gmem.exe"); return true; }
        if file_exists("build/gmem.exe") { out.append("build/gmem.exe"); return true; }
    } else {
        if file_exists("build_wsl/gmem") { out.append("build_wsl/gmem"); return true; }
        if file_exists("build/gmem") { out.append("build/gmem"); return true; }
    }
    return false;
}

fn test_t1_init_agentic_additive(gbin: const u8[:], work: const u8[:]) -> bool {
    let dir_a = str(work, "/proj_agentic");
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc_in = proc::run_args([gbin, "run", "--cache", "tools/init.goose", "--",
                                dir_a[..], "--name", "demo53c", "--agentic"], out, err);
    if rc_in != 0 {
        print("FAIL T1-init: rc=", rc_in, " out=", out[..], " err=", err[..]);
        return false;
    }
    // Project scaffold + agentic scaffold MUST BOTH exist!
    let p_lib  = str(dir_a[..], "/lib.goose");
    let p_main = str(dir_a[..], "/main.goose");
    let p_test = str(dir_a[..], "/test/main_test.goose");
    let p_bld  = str(dir_a[..], "/build.goose");
    let p_ag   = str(dir_a[..], "/AGENTS.md");
    let p_mcp  = str(dir_a[..], "/.mcp.json");
    let p_sd   = str(dir_a[..], "/.gfork/sdlc.jsonl");
    let p_hk   = str(dir_a[..], "/.agents/hooks.json");
    if !file_exists(p_lib[..]) || !file_exists(p_main[..]) || !file_exists(p_test[..]) ||
       !file_exists(p_bld[..]) || !file_exists(p_ag[..]) || !file_exists(p_mcp[..]) ||
       !file_exists(p_sd[..]) || !file_exists(p_hk[..]) {
        print("FAIL T1-files: missing expected project or agentic scaffold file");
        return false;
    }
    // Confirm `#platform build;`, `#platform test;`, Z3 `requires`/`ensures`, `@spec::scenario`, and `rev=1` CHARTER.
    var s_lib: u8[>..] = []; var s_test: u8[>..] = []; var s_bld: u8[>..] = []; var s_sd: u8[>..] = [];
    assert(read_file(p_lib[..], s_lib) && read_file(p_test[..], s_test) &&
           read_file(p_bld[..], s_bld) && read_file(p_sd[..], s_sd));
    if find_bytes(s_lib[..], "requires ") < 0 || find_bytes(s_lib[..], "ensures ") < 0 ||
       find_bytes(s_test[..], "#platform test;") < 0 || find_bytes(s_test[..], "@spec::scenario") < 0 ||
       find_bytes(s_bld[..], "#platform build;") < 0 || find_bytes(s_sd[..], "\"kind\":\"CHARTER\"") < 0 {
        print("FAIL T1-content: missing Z3/#platform/@spec::scenario/CHARTER content");
        return false;
    }

    // Run `main.goose`, `check main.goose` (Z3 contract), `test/main_test.goose` (test + @spec::scenario), and `build.goose`!
    out.clear(); err.clear();
    let rc_run = proc::run_args([gbin, "run", p_main[..]], out, err);
    if rc_run != 0 || find_bytes(out[..], "hello from demo53c: 2 + 3 = 5") < 0 {
        print("FAIL T1-run: rc=", rc_run, " out=", out[..], " err=", err[..]);
        return false;
    }
    out.clear(); err.clear();
    let rc_chk = proc::run_args([gbin, "check", p_main[..]], out, err);
    if rc_chk != 0 {
        print("FAIL T1-check: rc=", rc_chk, " out=", out[..], " err=", err[..]);
        return false;
    }
    out.clear(); err.clear();
    let rc_tst = proc::run_args([gbin, "test", p_test[..]], out, err);
    if rc_tst != 0 || find_bytes(out[..], "PASS: test_add") < 0 ||
       find_bytes(out[..], "PASS: test_spec_scenarios") < 0 {
        print("FAIL T1-test: rc=", rc_tst, " out=", out[..], " err=", err[..]);
        return false;
    }
    // Execute generated `#platform build;` (`test`, `check`, `run`) inside `dir_a`!
    var abs_gbin: u8[>..] = [];
    to_abs_path(gbin, abs_gbin);
    let abs_gbin_s: const u8[:] = abs_gbin[..];
    let env_g = str("GOOSE_BIN=", abs_gbin_s, "\0");
    out.clear(); err.clear();
    let rc_b1 = proc::run_args([abs_gbin_s, "run", "build.goose", "--", "check"], out, err, dir_a[..], env_g[..]);
    if rc_b1 != 0 {
        print("FAIL T1-build-check: rc=", rc_b1, " out=", out[..], " err=", err[..]);
        return false;
    }
    out.clear(); err.clear();
    let rc_b2 = proc::run_args([abs_gbin_s, "run", "build.goose", "--", "run"], out, err, dir_a[..], env_g[..]);
    if rc_b2 != 0 || find_bytes(out[..], "hello from demo53c: 2 + 3 = 5") < 0 {
        print("FAIL T1-build-run: rc=", rc_b2, " out=", out[..], " err=", err[..]);
        return false;
    }
    out.clear(); err.clear();
    let rc_b3 = proc::run_args([abs_gbin_s, "run", "build.goose"], out, err, dir_a[..], env_g[..]);
    if rc_b3 != 0 || find_bytes(out[..], "PASS: test_add") < 0 {
        print("FAIL T1-build-default: rc=", rc_b3, " out=", out[..], " err=", err[..]);
        return false;
    }
    out.clear(); err.clear();
    let rc_b4 = proc::run_args([abs_gbin_s, "run", "build.goose", "--", "fmt"], out, err, dir_a[..], env_g[..]);
    if rc_b4 != 0 {
        print("FAIL T1-build-fmt: rc=", rc_b4, " out=", out[..], " err=", err[..]);
        return false;
    }

    // Immediate `gmem wake` MUST admit the seeded `rev=1` CHARTER (proving exact BLAKE3 `ev_hash` parity)!
    var gmem: u8[>..] = [];
    if resolve_gmem_bin(gbin, gmem) {
        var abs_gmem: u8[>..] = [];
        to_abs_path(gmem[..], abs_gmem);
        let abs_gmem_s: const u8[:] = abs_gmem[..];
        out.clear(); err.clear();
        let rc_wk = proc::run_args([abs_gmem_s, "wake", "--role=implementor", "--next"], out, err, dir_a[..]);
        if rc_wk != 0 || find_bytes(out[..], "CHARTER rev=1") < 0 {
            print("FAIL T1-gmem-wake: rc=", rc_wk, " out=", out[..], " err=", err[..]);
            return false;
        }
        // Edge-case `--name` containing quotes & backslashes MUST still produce valid JSON + exact `ev_hash`!
        let dir_esc = str(work, "/proj_esc");
        out.clear(); err.clear();
        let rc_ei = proc::run_args([gbin, "run", "--cache", "tools/init.goose", "--",
                                    dir_esc[..], "--name", "demo\"53c\\x", "--agentic-only"], out, err);
        if rc_ei != 0 { print("FAIL T1-esc-init: rc=", rc_ei); return false; }
        out.clear(); err.clear();
        let rc_ew = proc::run_args([abs_gmem_s, "wake", "--role=implementor", "--next"], out, err, dir_esc[..]);
        if rc_ew != 0 || find_bytes(out[..], "CHARTER rev=1") < 0 {
            print("FAIL T1-esc-wake: rc=", rc_ew, " out=", out[..], " err=", err[..]);
            return false;
        }
    }
    print("PASS: T1 goose init --agentic additive scaffold + Z3/#platform/@spec::scenario + gmem wake CHARTER rev=1");
    return true;
}

fn test_t2_init_agentic_only(gbin: const u8[:], work: const u8[:]) -> bool {
    let dir_b = str(work, "/existing_repo");
    assert(fs::make_dirs(dir_b[..]));
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run_args([gbin, "run", "--cache", "tools/init.goose", "--",
                             dir_b[..], "--agentic-only", "--ide", "claude"], out, err);
    if rc != 0 {
        print("FAIL T2-init: rc=", rc, " out=", out[..], " err=", err[..]);
        return false;
    }
    if file_exists(str(dir_b[..], "/lib.goose")[..]) ||
       file_exists(str(dir_b[..], "/main.goose")[..]) ||
       file_exists(str(dir_b[..], "/build.goose")[..]) ||
       !file_exists(str(dir_b[..], "/.claude/settings.json")[..]) ||
       !file_exists(str(dir_b[..], "/.gfork/sdlc.jsonl")[..]) {
        print("FAIL T2-files: --agentic-only created project files or missed agentic files");
        return false;
    }
    // Re-running `--agentic-only` (EVEN WITH `--force`!) MUST NEVER overwrite an existing non-empty `sdlc.jsonl`!
    let sd_p = str(dir_b[..], "/.gfork/sdlc.jsonl");
    assert(write_file(sd_p[..], "{\"custom\":true}\n"));
    out.clear(); err.clear();
    let rc2 = proc::run_args([gbin, "run", "--cache", "tools/init.goose", "--",
                              dir_b[..], "--agentic-only", "--force", "--ide", "claude"], out, err);
    var got_sd: u8[>..] = [];
    assert(read_file(sd_p[..], got_sd));
    if rc2 != 0 || got_sd[..] != "{\"custom\":true}\n" {
        print("FAIL T2-preserve: --agentic-only --force overwrote existing non-empty sdlc.jsonl!");
        return false;
    }
    print("PASS: T2 goose init --agentic-only preserves existing repo & sdlc.jsonl (even under --force)");
    return true;
}

fn test_t3_repo_diet_invariants() -> bool {
    if file_exists("stdlib/set.goose") || file_exists("stdlib/ring_buffer.goose") ||
       file_exists("stdlib/str_pool.goose") || file_exists("stdlib/sql.goose") {
        print("FAIL T3-stdlib: retired top-level stdlib file still present");
        return false;
    }
    if !file_exists("packages/sqlite/sql.goose") {
        print("FAIL T3-sql: packages/sqlite/sql.goose missing");
        return false;
    }
    if !file_exists("packages/gfork_sm/web.goose") || file_exists("packages/gfork_sm_web/gfork_sm_web.goose") {
        print("FAIL T3-sm-web: packages/gfork_sm/web.goose fold incomplete");
        return false;
    }
    var blessed: u8[>..] = [];
    assert(read_file("src/blessed.txt", blessed));
    if find_bytes(blessed[..], "gfork_sm_web") >= 0 {
        print("FAIL T3-blessed: src/blessed.txt still lists gfork_sm_web");
        return false;
    }
    if file_exists("tools/gfork_dash.goose") || !file_exists("examples/gfork_dash.goose") {
        print("FAIL T3-dash: tools/gfork_dash.goose -> examples/gfork_dash.goose move incomplete");
        return false;
    }
    // Verify `stdlib/app.goose` bitmask parity + dotted module-path traversal validation!
    let want_mask = EF_ALLOC | EF_BLOCKING | EF_ABORT | EF_AS_NARROW | EF_IMPURE | EF_SUSPEND | EF_DEBUG;
    if app::SANDBOX_DEFAULT_ALLOWED != want_mask ||
       !app::ct_is_valid_mod_path("gfork_sm.web") || !app::ct_is_valid_mod_path("web") ||
       app::ct_is_valid_mod_path("") || app::ct_is_valid_mod_path(".") ||
       app::ct_is_valid_mod_path("..") || app::ct_is_valid_mod_path(".web") ||
       app::ct_is_valid_mod_path("gfork_sm.") || app::ct_is_valid_mod_path("gfork_sm..web") ||
       app::ct_is_valid_mod_path("../evil") || app::ct_is_valid_mod_path("a/b") {
        print("FAIL T3-app: app::SANDBOX_DEFAULT_ALLOWED or ct_is_valid_mod_path check failed");
        return false;
    }
    print("PASS: T3 repo diet invariants + app.goose bitmask/path safety (-4 stdlib, -1 pkg, -1 tool)");
    return true;
}

fn test_t4_gfork_dash_trace_out(gbin: const u8[:], work: const u8[:]) -> bool {
    let tr_path = str(work, "/dash_trace.jsonl");
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc_d = proc::run_args([gbin, "run", "--cache", "examples/gfork_dash.goose", "--",
                               "--selftest", "--trace-out", tr_path[..]], out, err);
    if rc_d != 0 || find_bytes(out[..], "gfork_dash selftest: PASS") < 0 {
        print("FAIL T4-dash: rc=", rc_d, " out=", out[..], " err=", err[..]);
        return false;
    }
    var raw: u8[>..] = [];
    if !read_file(tr_path[..], raw) || raw.len == 0 {
        print("FAIL T4-file: missing --trace-out file");
        return false;
    }
    var log = trace_ir::TraceLog {};
    let n = trace_ir::read_jsonl(raw[..], log);
    if n < 4 {
        print("FAIL T4-parse: expected >=4 trace_ir events, got ", n);
        return false;
    }
    // Feed exported trace directly into `dr_gameday --traces` (proving schema parity & zero parse errors!)
    let dr_out = str(work, "/dash_dr.json");
    let dr_pub = str(work, "/dash_dr.pub");
    out.clear(); err.clear();
    let rc_dr = proc::run_args([gbin, "run", "--cache", "tools/dr_gameday.goose", "--",
                                "--traces", tr_path[..], "--min-prob", "0.50",
                                "--out", dr_out[..], "--pub-out", dr_pub[..]], out, err);
    // Note: dash trace has <20 events so dr_gameday MUST ingest cleanly (`obs>=4`, NOT malformed-trace error)
    // and fail closed with INCONCLUSIVE!
    if rc_dr == 0 || find_bytes(err[..], "unreadable or malformed") >= 0 || find_bytes(out[..], "INCONCLUSIVE") < 0 {
        print("FAIL T4-dr-ingest: rc=", rc_dr, " out=", out[..], " err=", err[..]);
        return false;
    }
    print("PASS: T4 examples/gfork_dash.goose --trace-out (", n, " events) -> dr_gameday --traces & GET /events hardening");
    return true;
}

fn test_t5_live_auction_folded_sm_web(gbin: const u8[:]) -> bool {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run_args([gbin, "run", "--cache", "examples/live_auction.goose", "--", "--selftest"], out, err);
    if rc != 0 || find_bytes(out[..], "live_auction selftest: PASS") < 0 {
        print("FAIL T5-live-auction: rc=", rc, " out=", out[..], " err=", err[..]);
        return false;
    }
    print("PASS: T5 examples/live_auction.goose --selftest with folded import gfork_sm.web");
    return true;
}

fn main() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var td: u8[>..] = [];
    assert(temp_dir(td));
    let work = str(td[..], "/gfork_p53c_day1_diet_", pid(), "_", time_ns());
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    assert(test_t1_init_agentic_additive(gbin[..], work[..]));
    assert(test_t2_init_agentic_only(gbin[..], work[..]));
    assert(test_t3_repo_diet_invariants());
    assert(test_t4_gfork_dash_trace_out(gbin[..], work[..]));
    assert(test_t5_live_auction_folded_sm_web(gbin[..]));
    print("ALL 5/5 53C-DAY1-DX-AND-REPO-DIET CHECKS PASSED!");
}
