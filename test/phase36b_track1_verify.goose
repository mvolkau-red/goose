// Phase 36 / Stage 36B Track 1 Verification Suite:
//   [1/10] Transitive `effects<F>()` (Axiom A3): `#requires`/`#assert`, generic `F`, post-BCE/Z3 `Abort`, negative tests
//   [2/10] `--audit-policy` `allow-effect`/`deny-effect` + transitive `checks::forbid_blocking_in_handlers` / `forbid_os_io_in_sim`
//   [3/10] `index_of` / `alloc_index` BCE range fact (`checkfree fn`, 0 bounds checks)
//   [4/10] Z3 `div`/`mod` (incl. negative signed Euclidean `%`) & `AsCast` narrowing `nochk` (0 surviving traps)
//   [5/10] Optional `#mono` 1-edge BCE difference constraint (`checkfree fn` CSR slice `data[offs[i]..offs[i+1]]`)
//   [6/10] Pure-Goose Zero-Temp Stdlib Pack (`stdlib/csr.goose`, `map_into`/`filter_into`/`filter_map_into`/`zip_*`, `linear binary::PatchScope`)
//   [7/10] Pruned `goose query effects` (`--require`, `--format=json`, blame) & `goose query cache`
//   [8/10] Self-Repairing Diagnostics (`--diagnostics json` code+fixes, `goose explain`, `goose fix --apply-proven`)
//   [9/10] Smart Zero-Ceremony CLI Defaults (bare `.goose` stem, `GOOSE_FORMAT=json`)
//   [10/10] `packages/gfork_bridge/glue.goose` Stage-2 foreign glue generation (`gfork.zig` + `Gfork.roc`)
import std, os, fs, binary, csr;

// ---- Check 3: `index_of` & `alloc_index` BCE range fact ----
checkfree fn read_via_index_of(a: const i64[4]&) -> i64 {
    let r .= a[2];
    let idx = a.index_of(r);
    return a[idx];
}

checkfree fn push_and_read_alloc(v: i64) -> i64 {
    reusable var pool: i64[>..] = [];
    let idx = pool.alloc_index(v);
    return pool[idx];
}

// ---- Check 4: Z3 `div`/`mod` + `AsCast` narrowing `nochk` ----
pure fn safe_div_mod(a: i64, b: i64) -> i64, i64
    requires b > 0 && b <= 100 && a >= -1000 && a <= 1000
{
    let q = a / b;
    let r = a % b;
    return q, r;
}

pure fn safe_narrow_u8(x: i64) -> u8
    requires x >= 0 && x <= 255
    ensures result == x
{
    return x as u8;
}

// ---- Check 5: Optional `#mono` 1-edge BCE difference constraint (gated to trusted fn or sealed field) ----
trusted checkfree fn csr_slice_mono(#mono offs: const u32[:], data: const u8[:], i: i64) -> const u8[:] {
    if i >= 0 && i < offs.len - 1 {
        let lo = offs[i] as i64;
        let hi = offs[i + 1] as i64;
        if hi <= data.len {
            return data[lo..hi];
        }
    }
    return data[0..0];
}

// ---- Check 1: Direct & Generic `effects<F>()` ----
pure fn trap_free_add(x: i64, y: i64) -> i64
    requires x >= 0 && x <= 1000 && y >= 0 && y <= 1000
    ensures result == x + y
{
    return x + y;
}

fn run_nonblocking<F>(x: i64) -> i64
    #requires !effects<F>().has(Blocking)
{
    return F(x, 7);
}

#assert effects<trap_free_add>().has(Pure), "trap_free_add must be pure";
#assert !effects<trap_free_add>().has(Blocking), "trap_free_add must not block";
#assert !effects<trap_free_add>().has(Abort), "trap_free_add must be trap-free after Z3";
#assert !effects<safe_narrow_u8>().has(Abort), "safe_narrow_u8 narrowing cast must be discharged by Z3";

fn push_arg(dst: u8[>..]&, s: const u8[:]) {
    dst.append(s);
    dst.push(0);
}

fn find_substr(hay: const u8[:], needle: const u8[:]) -> i64 {
    if needle.len == 0 { return 0; }
    if hay.len < needle.len { return -1; }
    for i in 0..(hay.len - needle.len + 1) {
        if hay[i..(i + needle.len)] == needle { return i; }
    }
    return -1;
}

fn run_cmd(home: const u8[:], argv_nul: const u8[:], out: u8[>..]&, err: u8[>..]&,
           extra_env: const u8[:] = "") -> i64 {
    out.clear();
    err.clear();
    var env_nul: u8[>..] = [];
    push_arg(env_nul, str("GOOSE_HOME=", home));
    if extra_env.len > 0 { push_arg(env_nul, extra_env); }
    return exec_raw(argv_nul, "", env_nul, 0, out, err);
}

pure fn scale_if_gt2(x: i64) -> i64, bool {
    return x * 10, x > 2;
}

fn main() {
    var passed: i64 = 0;

    // [1/10] Direct & generic `effects<F>()` passed compile-time #requires/#assert!
    // Use a runtime-bounded value (`arg_count()`) so `-O2` cannot constant-fold the call away
    // and Z3 genuinely proves `requires`, `+` overflow-freedom, and `ensures`.
    let x_dyn: i64 = if arg_count() > 0 { 35 } else { 40 };
    assert(trap_free_add(x_dyn, 7) == x_dyn + 7);
    assert(run_nonblocking(x_dyn) { a, b => a + b } == x_dyn + 7);

    // Prepare temp workspace for subprocess CLI / negative / glue checks.
    var goose_bin: u8[>..] = [];
    if arg_count() > 1 {
        arg(1, goose_bin);
    } else {
        #if TARGET_OS == "windows" {
            if file_exists("build_win/goose.exe") { goose_bin.append("build_win/goose.exe"); }
            else { goose_bin.append("goose.exe"); }
        } else {
            if file_exists("/home/dadhi/goose_wsl_unity/goose") {
                goose_bin.append("/home/dadhi/goose_wsl_unity/goose");
            } else {
                goose_bin.append("goose");
            }
        }
    }
    var tmp: u8[>..] = [];
    temp_dir(tmp);
    var work: u8[>..] = [];
    fs::join(work, tmp, str("goose_p36b1_", pid()));
    let _ = fs::remove_tree(work);
    assert(make_dir(work));
    var home: u8[>..] = [];
    fs::join(home, work, "home");
    assert(make_dir(home));

    var out: u8[>..] = [];
    var err: u8[>..] = [];

    // Negative check for [1/10]: `#assert !effects<bad_block>().has(Blocking)` MUST fail!
    var f_neg_eff: u8[>..] = [];
    fs::join(f_neg_eff, work, "neg_eff.goose");
    assert(write_file(f_neg_eff, """
import std, os;
fn helper() { sleep_ms(1); }
fn bad_block() { helper(); }
#assert !effects<bad_block>().has(Blocking), "blocking forbidden";
fn main() { bad_block(); }
"""));
    var cmd: u8[>..] = [];
    push_arg(cmd, goose_bin);
    push_arg(cmd, "check");
    push_arg(cmd, "--no-z3");
    push_arg(cmd, f_neg_eff);
    let rc_neg = run_cmd(home, cmd, out, err);
    if rc_neg == 0 || find_substr(err, "blocking forbidden") < 0 {
        eprint("FAIL T1 neg effects rc=", rc_neg, "\nerr=", err);
        assert(false);
    }

    // Negative check for [1/10]: `#assert !effects<may_trap>().has(Abort)` MUST fail on unguarded index!
    var f_neg_abort: u8[>..] = [];
    fs::join(f_neg_abort, work, "neg_abort.goose");
    assert(write_file(f_neg_abort, """
import os;
fn may_trap(a: const i64[:], i: i64) -> i64 { return a[i]; }
#assert !effects<may_trap>().has(Abort), "must be trap-free";
fn main() { let a: i64[2] = [1, 2]; let _ = may_trap(a[..], arg_count()); }
"""));
    cmd.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "check");
    push_arg(cmd, f_neg_abort);
    let rc_ab = run_cmd(home, cmd, out, err);
    if rc_ab == 0 || find_substr(err, "must be trap-free") < 0 {
        eprint("FAIL T1 neg abort rc=", rc_ab, "\nerr=", err);
        assert(false);
    }
    passed += 1;
    print("[1/10] Transitive effects<F>() (Pure, Blocking, post-Z3 Abort, generic F): PASS");

    // [2/10] `--audit-policy` `deny-effect Blocking` + transitive `checks::forbid_blocking_in_handlers`
    var f_pol: u8[>..] = [];
    fs::join(f_pol, work, "eff.policy");
    assert(write_file(f_pol, "deny-effect Blocking *\n"));
    var f_pol_src: u8[>..] = [];
    fs::join(f_pol_src, work, "pol_target.goose");
    assert(write_file(f_pol_src, """
import std, os;
fn leaf_sleep() { sleep_ms(1); }
fn handle_req() { leaf_sleep(); }
fn main() { handle_req(); }
"""));
    cmd.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "check");
    push_arg(cmd, "--no-z3");
    push_arg(cmd, "--audit-policy");
    push_arg(cmd, f_pol);
    push_arg(cmd, f_pol_src);
    let rc_pol = run_cmd(home, cmd, out, err);
    if rc_pol == 0 || find_substr(err, "disallowed transitive effect Blocking") < 0 {
        eprint("FAIL T2 audit-policy rc=", rc_pol, "\nerr=", err);
        assert(false);
    }
    // Transitive checks::forbid_blocking_in_handlers (2-hop call!)
    var f_chk_src: u8[>..] = [];
    fs::join(f_chk_src, work, "chk_blocking.goose");
    assert(write_file(f_chk_src, """
import std, os, checks;
fn deep_block() { sleep_ms(1); }
fn mid() { deep_block(); }
fn handle_api() { mid(); }
#check #run checks::forbid_blocking_in_handlers("handle_");
fn main() { handle_api(); }
"""));
    cmd.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "check");
    push_arg(cmd, "--no-z3");
    push_arg(cmd, f_chk_src);
    let rc_chk = run_cmd(home, cmd, out, err);
    if rc_chk == 0 || find_substr(err, "transitive Blocking effect") < 0 {
        eprint("FAIL T2 checks::forbid_blocking_in_handlers rc=", rc_chk, "\nerr=", err);
        assert(false);
    }
    passed += 1;
    print("[2/10] --audit-policy deny-effect & transitive checks::forbid_blocking_in_handlers: PASS");

    // [3/10] `index_of` / `alloc_index` BCE range fact (already compiled as `checkfree fn`!)
    let arr: i64[4] = [10, 20, 30, 40];
    assert(read_via_index_of(arr) == 30);
    assert(push_and_read_alloc(99) == 99);
    assert(push_and_read_alloc(123) == 123);
    passed += 1;
    print("[3/10] index_of & alloc_index BCE range fact (checkfree): PASS");

    // [4/10] Z3 `div`/`mod` (incl. negative signed Euclidean `%`) + `AsCast` narrowing `nochk`
    let q1, r1 = safe_div_mod(-7, 3);
    assert(q1 == -2 && r1 == 2); // Euclidean: -7 = (-3)*3 + 2, C trunc div is -2, Goose `%` is +2!
    let q2, r2 = safe_div_mod(17, 5);
    assert(q2 == 3 && r2 == 2);
    let n_dyn: i64 = if arg_count() > 0 { 200 } else { 150 };
    assert(safe_narrow_u8(n_dyn) == n_dyn);
    // Verify 0 surviving div/overflow traps in `--verdict --format=json` on a pure div+narrow file!
    var f_z3d: u8[>..] = [];
    fs::join(f_z3d, work, "z3_div_narrow.goose");
    assert(write_file(f_z3d, """
import os;
pure fn div_and_narrow(a: i64, b: i64) -> u8
    requires a >= 0 && a <= 255 && b > 0 && b <= 10
{
    let q = a / b;
    let r = a % b;
    return (q + r) as u8;
}
fn main() {
    let a: i64 = if arg_count() > 0 { 100 } else { 80 };
    let _ = div_and_narrow(a, 7);
}
"""));
    cmd.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "check");
    push_arg(cmd, "--verdict");
    push_arg(cmd, "--format=json");
    push_arg(cmd, f_z3d);
    let rc_z3d = run_cmd(home, cmd, out, err);
    if rc_z3d != 0 || find_substr(err, "\"verdict\":\"PASS\"") < 0 ||
       find_substr(err, "\"proved\":1") < 0 ||
       find_substr(err, "\"div\":0") < 0 || find_substr(err, "\"overflow\":0") < 0 {
        eprint("FAIL T4 Z3 div/narrow verdict rc=", rc_z3d, "\nout=", out, "\nerr=", err);
        assert(false);
    }
    passed += 1;
    print("[4/10] Z3 div/mod (Euclidean %) & AsCast narrowing nochk (0 surviving traps): PASS");

    // [5/10] Optional `#mono` 1-edge BCE difference constraint (`checkfree fn` compiled!)
    let mo: u32[4] = [0, 3, 7, 10];
    let md = "abcdefghij";
    assert(csr_slice_mono(mo[..], md, 0) == "abc");
    assert(csr_slice_mono(mo[..], md, 1) == "defg");
    assert(csr_slice_mono(mo[..], md, 2) == "hij");
    passed += 1;
    print("[5/10] Optional #mono 1-edge BCE difference constraint (checkfree): PASS");

    // [6/10] Pure-Goose Zero-Temp Stdlib Pack (`csr`, `*_into`/`zip_*`, `linear PatchScope`)
    var cb = csr::CsrBytes {};
    csr::csr_init(cb);
    assert(csr::csr_push(cb, "hello") == 0);
    assert(csr::csr_push(cb, "") == 1);
    assert(csr::csr_push(cb, "gfork") == 2);
    assert(csr::csr_len(cb) == 3);
    assert(csr::csr_get(cb, 0) == "hello");
    assert(csr::csr_get(cb, 1) == "");
    assert(csr::csr_get(cb, 2) == "gfork");
    assert(csr::csr_offs_bytes(cb).len == 16);
    assert(csr::csr_data_bytes(cb) == "hellogfork");

    var cs = csr::CsrSlice<i64> {};
    csr::slice_clear(cs);
    let row0: i64[2] = [10, 20];
    assert(csr::slice_push(cs, row0[..]) == 0);
    csr::slice_push_elem(cs, 30);
    csr::slice_push_elem(cs, 40);
    csr::slice_push_elem(cs, 50);
    assert(csr::slice_end_row(cs) == 1);
    assert(csr::slice_len(cs) == 2);
    assert(csr::slice_get(cs, 0).len == 2 && csr::slice_get(cs, 1)[2] == 50);

    let xs: i64[4] = [1, 2, 3, 4];
    let ys: i64[4] = [10, 20, 30, 40];
    var mapped: i64[>..] = [];
    map_into(xs[..], mapped) { x => x * 2 }
    assert(mapped.len == 4 && mapped[3] == 8);
    var evens: i64[>..] = [];
    filter_into(xs[..], evens) { x => (x % 2) == 0 }
    assert(evens.len == 2 && evens[0] == 2 && evens[1] == 4);
    var fm: i64[>..] = [];
    filter_map_into(xs[..], fm, scale_if_gt2);
    assert(fm.len == 2 && fm[0] == 30 && fm[1] == 40);
    var zsum: i64 = 0;
    zip_each(xs[..], ys[..]) { a, b => zsum += a + b; }
    assert(zsum == 110);
    var zprod: i64[>..] = [];
    zip_map_into(xs[..], ys[..], zprod) { a, b => a * b }
    assert(zprod.len == 4 && zprod[2] == 90);

    var frame: u8[>..] = [];
    let sc = binary::open_u32_scope(frame);
    frame.append("payload!");
    let plen = binary::seal_u32_scope(frame, sc);
    assert(plen == 8 && frame.len == 12);
    let hdr, hok = binary::read_u32le(frame[..], 0);
    assert(hok && hdr == 8);
    var frame_be: u8[>..] = [];
    let sc_be = binary::open_u32be_scope(frame_be);
    frame_be.append("abcd");
    assert(binary::seal_u32be_scope(frame_be, sc_be) == 4);
    let hdr_be, hok_be = binary::read_u32be(frame_be[..], 0);
    assert(hok_be && hdr_be == 4);
    // Negative test: unsealed linear PatchScope must fail to compile!
    var f_lin: u8[>..] = [];
    fs::join(f_lin, work, "unsealed_scope.goose");
    assert(write_file(f_lin, """
import binary;
fn main() { var b: u8[>..] = []; let s = binary::open_u32_scope(b); b.append("hi"); }
"""));
    cmd.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "check");
    push_arg(cmd, "--no-z3");
    push_arg(cmd, f_lin);
    let rc_lin = run_cmd(home, cmd, out, err);
    assert(rc_lin != 0);
    passed += 1;
    print("[6/10] Zero-Temp Stdlib Pack (csr, *_into/zip_*, linear binary::PatchScope): PASS");

    // [7/10] Pruned `goose query effects` & `goose query cache`
    cmd.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "query");
    push_arg(cmd, "effects");
    push_arg(cmd, f_z3d);
    push_arg(cmd, "div_and_narrow");
    push_arg(cmd, "--require");
    push_arg(cmd, "pure,noalloc,noblock,nopanic");
    push_arg(cmd, "--format=json");
    let rc_qe = run_cmd(home, cmd, out, err);
    if rc_qe != 0 || find_substr(out, "\"ok\":true") < 0 {
        eprint("FAIL T7 query effects ok rc=", rc_qe, "\nout=", out, "\nerr=", err);
        assert(false);
    }
    cmd.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "query");
    push_arg(cmd, "effects");
    push_arg(cmd, f_pol_src);
    push_arg(cmd, "handle_req");
    push_arg(cmd, "--require=noblock");
    push_arg(cmd, "--format=json");
    let rc_qef = run_cmd(home, cmd, out, err);
    if rc_qef == 0 || find_substr(out, "\"ok\":false") < 0 {
        eprint("FAIL T7 query effects fail rc=", rc_qef, "\nout=", out, "\nerr=", err);
        assert(false);
    }
    cmd.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "query");
    push_arg(cmd, "cache");
    push_arg(cmd, f_z3d);
    push_arg(cmd, "--format=json");
    let rc_qc = run_cmd(home, cmd, out, err);
    if rc_qc != 0 || find_substr(out, "\"query\":\"cache\"") < 0 || find_substr(out, "\"verdict_hit\":true") < 0 {
        eprint("FAIL T7 query cache rc=", rc_qc, "\nout=", out, "\nerr=", err);
        assert(false);
    }
    passed += 1;
    print("[7/10] Pruned goose query effects (--require + blame) & goose query cache: PASS");

    // [8/10] Self-Repairing Diagnostics (`--diagnostics json`, `goose explain`, `goose fix --apply-proven`)
    var f_fix: u8[>..] = [];
    fs::join(f_fix, work, "fix_me.goose");
    assert(write_file(f_fix, """
fn bump(x: i64&) { x += 1; }
fn main() {
    var v: i64 = 1 bump(&v);
    assert(v == 2);
}
"""));
    cmd.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "check");
    push_arg(cmd, "--no-z3");
    push_arg(cmd, "--diagnostics");
    push_arg(cmd, "json");
    push_arg(cmd, f_fix);
    let rc_dj = run_cmd(home, cmd, out, err);
    if rc_dj == 0 || find_substr(out, "\"code\": \"G0001\"") < 0 || find_substr(out, "\"class\": \"proven\"") < 0 {
        eprint("FAIL T8 diagnostics json rc=", rc_dj, "\nout=", out, "\nerr=", err);
        assert(false);
    }
    // Apply proven fixes (round 1 fixes missing `;`, round 2 fixes redundant `&`!)
    for _ in 0..2 {
        cmd.clear();
        push_arg(cmd, goose_bin);
        push_arg(cmd, "fix");
        push_arg(cmd, "--apply-proven");
        push_arg(cmd, f_fix);
        let rc_ap = run_cmd(home, cmd, out, err);
        assert(rc_ap == 0);
    }
    // Now `f_fix` must compile and run cleanly with 0 warnings!
    cmd.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "run");
    push_arg(cmd, "--no-z3");
    push_arg(cmd, f_fix);
    let rc_af = run_cmd(home, cmd, out, err);
    if rc_af != 0 {
        eprint("FAIL T8 post-fix run rc=", rc_af, "\nerr=", err);
        assert(false);
    }
    // Offline `goose explain G0001` & `--list --format=json`
    cmd.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "explain");
    push_arg(cmd, "G0001");
    let rc_ex = run_cmd(home, cmd, out, err);
    if rc_ex != 0 || find_substr(out, "Missing semicolon") < 0 {
        eprint("FAIL T8 explain G0001 rc=", rc_ex, "\nout=", out);
        assert(false);
    }
    cmd.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "explain");
    push_arg(cmd, "--list");
    push_arg(cmd, "--format=json");
    let rc_exl = run_cmd(home, cmd, out, err);
    if rc_exl != 0 || find_substr(out, "\"G0021\"") < 0 {
        eprint("FAIL T8 explain list rc=", rc_exl, "\nout=", out);
        assert(false);
    }
    passed += 1;
    print("[8/10] Self-Repairing Diagnostics (--diagnostics json, explain, fix --apply-proven): PASS");

    // [9/10] Smart Zero-Ceremony CLI Defaults (bare stem `.goose` + `GOOSE_FORMAT=json`)
    var stem_path: u8[>..] = [];
    fs::join(stem_path, work, "z3_div_narrow");
    cmd.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "query");
    push_arg(cmd, "cache");
    push_arg(cmd, stem_path);
    let rc_st = run_cmd(home, cmd, out, err, "GOOSE_FORMAT=json");
    if rc_st != 0 || find_substr(out, "\"query\":\"cache\"") < 0 {
        eprint("FAIL T9 smart CLI defaults rc=", rc_st, "\nout=", out, "\nerr=", err);
        assert(false);
    }
    passed += 1;
    print("[9/10] Smart Zero-Ceremony CLI Defaults (bare .goose stem & GOOSE_FORMAT=json): PASS");

    // [10/10] `packages/gfork_bridge/glue.goose` emits `gfork.zig` & `Gfork.roc` from reflection tables
    var f_glue_drv: u8[>..] = [];
    fs::join(f_glue_drv, work, "glue_driver.goose");
    var z_out: u8[>..] = [];
    fs::join(z_out, work, "gfork.zig");
    var r_out: u8[>..] = [];
    fs::join(r_out, work, "Gfork.roc");
    var z_lit: u8[>..] = [];
    for b in z_out { z_lit.push(if b == '\\' { '/' } else { b }); }
    var r_lit: u8[>..] = [];
    for b in r_out { r_lit.push(if b == '\\' { '/' } else { b }); }
    var cwd_buf: u8[>..] = [];
    assert(cwd(cwd_buf));
    var pkg_dir: u8[>..] = [];
    for b in cwd_buf { pkg_dir.push(if b == '\\' { '/' } else { b }); }
    pkg_dir.append("/packages/gfork_bridge");
    var glue_src: u8[>..] = [];
    glue_src.append("import std, comptime;\nimport glue from \"");
    glue_src.append(pkg_dir);
    glue_src.append("\";\n\n");
    glue_src.append("#record\nstruct KvMeta { id: i64, lsn: u64, active: bool }\n\n");
    glue_src.append("export fn bridge_open(shards: i64) -> i64 { return shards; }\n");
    glue_src.append("export fn bridge_get(h: i64, key: const u8[:]) -> const u8[:] { if h > 0 { return key; } return \"\"; }\n\n");
    glue_src.append("#check #run gfork_glue::write_glue(\"");
    glue_src.append(z_lit);
    glue_src.append("\", \"");
    glue_src.append(r_lit);
    glue_src.append("\");\nfn main() { assert(bridge_open(4) == 4); }\n");
    assert(write_file(f_glue_drv, glue_src));
    cmd.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "check");
    push_arg(cmd, "--no-z3");
    push_arg(cmd, f_glue_drv);
    let rc_gl = run_cmd(home, cmd, out, err);
    if rc_gl != 0 {
        eprint("FAIL T10 glue check rc=", rc_gl, "\nout=", out, "\nerr=", err);
        assert(false);
    }
    var zig_txt: u8[>..] = [];
    var roc_txt: u8[>..] = [];
    assert(read_file(z_out, zig_txt));
    assert(read_file(r_out, roc_txt));
    if find_substr(zig_txt, "pub const KvMeta = extern struct") < 0 ||
       find_substr(zig_txt, "id: i64 align(1),") < 0 ||
       find_substr(zig_txt, "pub extern \"c\" fn bridge_get(h: i64, key: SliceU8, out_len: *i64) ?[*]const u8;") < 0 ||
       find_substr(zig_txt, "pub inline fn bridge_get_slice(") < 0 {
        eprint("FAIL T10 zig glue mismatch:\n", zig_txt);
        assert(false);
    }
    if find_substr(roc_txt, "hosted [") < 0 ||
       find_substr(roc_txt, "KvMeta : {") < 0 ||
       find_substr(roc_txt, "bridge_get! : I64, List U8 => List U8") < 0 {
        eprint("FAIL T10 roc glue mismatch:\n", roc_txt);
        assert(false);
    }
    passed += 1;
    print("[10/10] packages/gfork_bridge/glue.goose emits zero-drift gfork.zig & Gfork.roc: PASS");

    let _ = fs::remove_tree(work);
    print("ALL ", passed, "/10 STAGE 36B TRACK 1 CHECKS PASSED");
}
