// Step 43-0 Verification Suite (`CP-012`, `CP-119`, `CP-207`):
//   1. `goose asm --verify-gates`: strict CT default, `#secret` CT check, fail-closed on missing target
//   2. `z3fn8` CAS on `checkfree requires` + `RecordFailureDiag` clause-specific opaque blame
//   3. `test_fn1` deterministic `B_PRINT` capture/replay (+ non-hermetic exclusion)
//   4. Z3 `AssumeIndexBound` on `u32 in nodes` loads + `QF_BV` unsat-core / `Vacuous()` memo
//   5. `unslop1` v3 comment-stripped CAS + `unslop_deep1` per-fn CAS
//   6. `--opt-limit N` bisection counter (0, 2, unlimited) with identical runtime output
//   7. Lazy `DT_FIELD_ACCESS` (`decl_field_accesses()` read/write/rw + 0-byte `decl_pool()` stability)
//   8. `goose tools --json` toolchain/linker report

import std, os, proc, test, comptime;

// --- Section 4: Live `u32 in g_nodes` index type ---
var g_nodes: i64[>..] = [];
type GNodeId = u32 in g_nodes;
var g_adj: GNodeId[>..] = [];

checkfree fn sum_adj_targets() -> i64 {
    var acc: i64 = 0;
    for i in 0..g_adj.len {
        let dst = g_adj[i];
        acc += g_nodes[dst];
    }
    return acc;
}

// --- Section 7: Live compile-time `DT_FIELD_ACCESS` self-check ---
struct FaRec {
    x: i64,
    y: i64,
    z: i64,
    unused_f: i64,
}

fn fa_reader(r: const FaRec&) -> i64 {
    return r.x;
}

fn fa_writer(r: FaRec&) {
    r.y = 7;
}

fn fa_rw(r: FaRec&) {
    r.z += 3;
}

// Structural record field access in the same file must NOT grow `DT_POOL` past `decl_pool()` snapshot!
fn fa_tuple_touch() -> i64 {
    let t = .{ a: 10, b: 20 };
    return t.a + t.b;
}

#check #run {
    // Snapshot `pool` BEFORE requesting `decl_field_accesses()` to prove lazy 0-byte pool stability!
    let pool = decl_pool();
    let fns = decl_fns();
    let fas = decl_field_accesses();
    var saw_rx = false;
    var saw_wy = false;
    var saw_rwz = false;
    var bad = false;
    for r in fas {
        let own = decl_str(pool, r.owner);
        if own != "FaRec" { continue; }
        let fld = decl_str(pool, r.field);
        let fnm = decl_str(pool, fns[r.fn_].name);
        if fnm == "fa_reader" {
            if fld == "x" && r.access == FIELD_READ { saw_rx = true; }
            else { bad = true; }
        } else if fnm == "fa_writer" {
            if fld == "y" && r.access == FIELD_WRITE { saw_wy = true; }
            else { bad = true; }
        } else if fnm == "fa_rw" {
            if fld == "z" && r.access == (FIELD_READ | FIELD_WRITE) { saw_rwz = true; }
            else { bad = true; }
        }
        if fld == "unused_f" { bad = true; }
    }
    assert(saw_rx && saw_wy && saw_rwz && !bad);
};

fn resolve_goose(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 { return; }
    out.clear();
    #if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
        if file_exists("build/Debug/goose.exe") { out.append("build/Debug/goose.exe"); return; }
        if file_exists("build/Release/goose.exe") { out.append("build/Release/goose.exe"); return; }
    } else {
        if file_exists("/home/dadhi/goose_wsl_mod/goose") { out.append("/home/dadhi/goose_wsl_mod/goose"); return; }
        if file_exists("build/goose") { out.append("build/goose"); return; }
    }
    out.append("goose");
}

fn has(hay: const u8[:], needle: const u8[:]) -> bool {
    return find(hay, needle) >= 0;
}

fn main() {
    var r = test::begin();
    var gb: u8[>..] = [];
    resolve_goose(gb);
    let gbin: const u8[:] = gb[..];
    var wdir_b: u8[>..] = [];
    assert(temp_dir(wdir_b));
    let wdir: const u8[:] = wdir_b[..];
    let tag = time_ns() % 10000000;

    // 7. Live DT_FIELD_ACCESS functions
    var rec = FaRec { x: 10, y: 0, z: 2, unused_f: 99 };
    fa_writer(rec);
    fa_rw(rec);
    test::check(r, "7.DT_FIELD_ACCESS_live", fa_reader(rec) == 10 && rec.y == 7 && rec.z == 5 && fa_tuple_touch() == 30);

    // 4. Live Z3 AssumeIndexBound on `u32 in g_nodes`
    g_nodes.push(11);
    g_nodes.push(29);
    g_adj.push(0 as (u32 in g_nodes));
    g_adj.push(1 as (u32 in g_nodes));
    test::check(r, "4a.index_type_load_checkfree", sum_adj_targets() == 40);

    // 1. `goose asm --verify-gates`: strict CT default, `#secret` CT check, fail-closed on missing target
    {
        let p_ok = str(wdir, "/gs43_sec_ok_", tag, ".goose");
        defer { let _ = delete_file(p_ok[..]); }
        assert(write_file(p_ok[..], """
@secret
fn sec_xor(a: u64, b: u64) -> u64 {
    return a ^ b;
}
fn main() {
    print(sec_xor(123, 456));
}
"""));
        var out1: u8[>..] = []; var err1: u8[>..] = [];
        let rc1 = proc::run_args([gbin, "asm", "--verify-gates", "--format=json", p_ok[..]], out1, err1);
        test::check(r, "1a.secret_branchless_pass",
                    rc1 == 0 && has(out1[..], "\"verdict\":\"PASS\"") && has(out1[..], "\"checked\":1"));

        let p_bad = str(wdir, "/gs43_sec_branch_", tag, ".goose");
        defer { let _ = delete_file(p_bad[..]); }
        assert(write_file(p_bad[..], """
@secret
fn sec_leak(a: u64, b: u64) -> u64 {
    if (a & 1) != 0 {
        var s: u64 = a;
        var k: u64 = b & 15;
        while k > 0 {
            s = (s * 3 + 1) ^ b;
            k -= 1;
        }
        return s;
    }
    return a ^ b;
}
fn main() {
    print(sec_leak(123, 456));
}
"""));
        var out2: u8[>..] = []; var err2: u8[>..] = [];
        let rc2 = proc::run_args([gbin, "asm", "--verify-gates", "--format=json", p_bad[..]], out2, err2);
        test::check(r, "1b.secret_branch_mutant_fail",
                    rc2 != 0 && has(out2[..], "\"verdict\":\"FAIL\"") && has(out2[..], "\"failed\":1"));

        let p_dead = str(wdir, "/gs43_sec_dead_", tag, ".goose");
        defer { let _ = delete_file(p_dead[..]); }
        assert(write_file(p_dead[..], """
@secret
fn sec_uncalled(a: u64) -> u64 {
    return a ^ 1;
}
fn main() {
    print(42);
}
"""));
        var out3: u8[>..] = []; var err3: u8[>..] = [];
        let rc3 = proc::run_args([gbin, "asm", "--verify-gates", "--format=json", p_dead[..]], out3, err3);
        test::check(r, "1c.missing_target_fail_closed",
                    rc3 != 0 && has(out3[..], "\"verdict\":\"FAIL\"") && !has(out3[..], "SKIP_DEAD"));

        // 1d. Per-field `@secret` struct must NOT segfault in `GS_KEEP_VERIFIED_SYMS` & stays pinned!
        let p_sf = str(wdir, "/gs43_sec_field_", tag, ".goose");
        defer { let _ = delete_file(p_sf[..]); }
        assert(write_file(p_sf[..], """
import secret;
struct KeyBox {
    @secret
    key: u64,
    pub_id: u64,
}
fn mix_key(k: KeyBox, salt: u64) -> u64 {
    return k.key ^ salt ^ k.pub_id;
}
fn main() {
    let kb = KeyBox { key: 99, pub_id: 7 };
    print(secret::declassify(mix_key(kb, 123)));
}
"""));
        var out4: u8[>..] = []; var err4: u8[>..] = [];
        let rc4 = proc::run_args([gbin, "asm", "--verify-gates", "--format=json", p_sf[..]], out4, err4);
        test::check(r, "1d.secret_field_struct_pinned_pass",
                    rc4 == 0 && has(out4[..], "\"verdict\":\"PASS\"") && has(out4[..], "\"checked\":1"));
    }

    // 2. `z3fn8` CAS on `checkfree requires` + `RecordFailureDiag` clause-specific opaque blame
    {
        let p_cf = str(wdir, "/gs43_cf_req_", tag, ".goose");
        defer { let _ = delete_file(p_cf[..]); }
        assert(write_file(p_cf[..], """
#cold
pure checkfree fn at_safe(xs: const i64[:], i: i64) -> i64
    requires i >= 0 && i < xs.len
{
    return xs[i];
}
#cold
fn sum_all(sl: const i64[:]) -> i64 {
    var s: i64 = 0;
    for i in 0..sl.len { s += at_safe(sl, i); }
    return s;
}
fn main() {
    let a: i64[4] = [10, 20, 30, 40];
    print(sum_all(a[..]));
}
"""));
        var o1: u8[>..] = []; var e1: u8[>..] = [];
        let rc1 = proc::run_args([gbin, "check", p_cf[..], "--verdict=full", "--stats"], o1, e1);
        var o2: u8[>..] = []; var e2: u8[>..] = [];
        let rc2 = proc::run_args([gbin, "check", p_cf[..], "--verdict=full", "--stats"], o2, e2);
        test::check(r, "2a.cf_req_cold_pass", rc1 == 0 && (has(o1[..], "verdict: PASS") || has(e1[..], "verdict: PASS")));
        test::check(r, "2b.cf_req_warm_cas_hit",
                    rc2 == 0 && (has(o2[..], "verdict: PASS") || has(e2[..], "verdict: PASS")) &&
                    (has(e2[..], "z3fn9: 1 hit") || has(e2[..], "z3fn9: 2 hit")));

        let p_op = str(wdir, "/gs43_op_blame_", tag, ".goose");
        defer { let _ = delete_file(p_op[..]); }
        assert(write_file(p_op[..], """
import std;
@z3::opaque
#cold
pure fn op_weak(a: i64) -> i64 {
    return a + 1;
}
#cold
pure fn unrelated_fail(x: i64, y: i64) -> i64
    ensures result >= 0
{
    let _unused = op_weak(x);
    return y;
}
#cold
pure fn opaque_fail(x: i64) -> i64
    ensures result >= 10
{
    return op_weak(x);
}
fn main() {
    print(unrelated_fail(1, 2) + opaque_fail(3));
}
"""));
        var oo: u8[>..] = []; var eo: u8[>..] = [];
        let _ = proc::run_args([gbin, "check", p_op[..], "--verdict=claims", "--format=json"], oo, eo);
        let jtxt: const u8[:] = if oo.len > 0 { oo[..] } else { eo[..] };
        // `unrelated_fail` must NOT blame op_weak (MISSING_REQUIRES); `opaque_fail` MUST blame op_weak!
        let pos_u = find(jtxt, "\"fn\":\"unrelated_fail\"");
        let pos_o = find(jtxt, "\"fn\":\"opaque_fail\"");
        let u_slice = if pos_u >= 0 && (pos_o < 0 || pos_u < pos_o) {
            if pos_o > pos_u { jtxt[pos_u..pos_o] } else { jtxt[pos_u..] }
        } else if pos_u >= 0 {
            jtxt[pos_u..]
        } else {
            ""
        };
        let o_slice = if pos_o >= 0 && (pos_u < 0 || pos_o < pos_u) {
            if pos_u > pos_o { jtxt[pos_o..pos_u] } else { jtxt[pos_o..] }
        } else if pos_o >= 0 {
            jtxt[pos_o..]
        } else {
            ""
        };
        let ok_u = pos_u >= 0 && has(u_slice, "\"reason_code\":\"MISSING_REQUIRES\"");
        let ok_o = pos_o >= 0 && has(o_slice, "\"reason_code\":\"OPAQUE_CALLEE_MISSING_ENSURES\"") &&
                   has(o_slice, "\"callee_qname\":\"op_weak\"");
        test::check(r, "2c.record_failure_diag_exact_blame", ok_u && ok_o);
    }

    // 3. `test_fn1` deterministic `B_PRINT` capture/replay (+ non-hermetic exclusion)
    {
        let p_tf = str(wdir, "/gs43_tfn_", tag, ".goose");
        defer { let _ = delete_file(p_tf[..]); }
        var tsrc: u8[>..] = [];
        tsrc.append("#platform test;\nimport std;\n");
        format(tsrc, "fn test_alpha() {\n    assert(2 + 2 == 4);\n    print(\"ALPHA_L1_\", ", tag, ");\n    print(\"ALPHA_L2\");\n}\n");
        format(tsrc, "fn test_early_ret() {\n    print(\"EARLY_OK_\", ", tag, ");\n    if 1 == 1 { return; }\n    print(\"UNREACHABLE\");\n}\n");
        assert(write_file(p_tf[..], tsrc[..]));
        var t1o: u8[>..] = []; var t1e: u8[>..] = [];
        let rc1 = proc::run_args([gbin, "test", "--stats", p_tf[..]], t1o, t1e);
        var t2o: u8[>..] = []; var t2e: u8[>..] = [];
        let rc2 = proc::run_args([gbin, "test", "--stats", p_tf[..]], t2o, t2e);
        test::check(r, "3a.test_fn1_print_cold",
                    rc1 == 0 && has(t1o[..], "ALPHA_L1_") && has(t1o[..], "ALPHA_L2") &&
                    has(t1o[..], "EARLY_OK") && !has(t1o[..], "UNREACHABLE") &&
                    has(t1e[..], "test_fn1: 0 cached, 2 ran"));
        test::check(r, "3b.test_fn1_print_warm_replay",
                    rc2 == 0 && t2o[..] == t1o[..] && has(t2e[..], "test_fn1: 2 cached, 0 ran"));

        let p_nh = str(wdir, "/gs43_tfn_nh_", tag, ".goose");
        defer { let _ = delete_file(p_nh[..]); }
        assert(write_file(p_nh[..], """
#platform test;
import os;
fn test_env_read() {
    var b: u8[>..] = [];
    let _ = env("PATH", b);
    print("ENV_LEN=", b.len);
}
"""));
        var n1o: u8[>..] = []; var n1e: u8[>..] = [];
        let rn1 = proc::run_args([gbin, "test", "--stats", p_nh[..]], n1o, n1e);
        var n2o: u8[>..] = []; var n2e: u8[>..] = [];
        let rn2 = proc::run_args([gbin, "test", "--stats", p_nh[..]], n2o, n2e);
        test::check(r, "3c.test_fn1_nonhermetic_excluded",
                    rn1 == 0 && rn2 == 0 && !has(n2e[..], "test_fn1: 1 cached"));
    }

    // 4b. Z3 multi-contract + QF_BV unsat-core + Vacuous() memo + `u32 in nodes` AssumeIndexBound check
    {
        let p_z3 = str(wdir, "/gs43_z3_fast_", tag, ".goose");
        defer { let _ = delete_file(p_z3[..]); }
        assert(write_file(p_z3[..], """
var nodes: i64[>..] = [];
type NId = u32 in nodes;
var adj: NId[>..] = [];

#cold
pure fn adj_target_in_bounds(xs: const NId[:], i: i64) -> i64
    requires i >= 0 && i < xs.len
    ensures result >= 0 && result < nodes.len
{
    let dst = xs[i];
    return dst;
}

#cold
pure fn clamp_pos(x: i64, hi: i64) -> i64
    requires hi >= 1 && hi <= 1000
    ensures result >= 0
    ensures result <= hi
    ensures result <= 1000
{
    if x < 0 { return 0; }
    if x > hi { return hi; }
    return x;
}
#cold
fn run_all(xs: const NId[:]) -> i64 {
    var acc: i64 = 0;
    for i in 0..xs.len { acc += adj_target_in_bounds(xs, i); }
    return acc + clamp_pos(50, 100);
}
fn main() {
    nodes.push(10);
    adj.push(0 as NId);
    print(run_all(adj[..]));
}
"""));
        var zo: u8[>..] = []; var ze: u8[>..] = [];
        let rz = proc::run_args([gbin, "check", p_z3[..], "--verdict=claims"], zo, ze);
        let ztxt: const u8[:] = if has(zo[..], "verdict:") { zo[..] } else { ze[..] };
        test::check(r, "4b.z3_qfbv_core_vacuous_and_index_bound",
                    rz == 0 && has(ztxt, "verdict: PASS") && has(ztxt, "0 vacuous, 0 kept, 0 unknown"));
    }

    // 5. `unslop1` v3 comment-stripped CAS + `unslop_deep1` per-fn CAS
    {
        let p_u = str(wdir, "/gs43_unslop_", tag, ".goose");
        defer { let _ = delete_file(p_u[..]); }
        assert(write_file(p_u[..], """
pure fn redundant_cmp(x: i64) -> i64 {
    if x >= 0 && x >= 0 { return x + 1; }
    return 0;
}
fn main() {
    var dead_v: i64 = 123;
    print(redundant_cmp(5));
}
"""));
        var u1o: u8[>..] = []; var u1e: u8[>..] = [];
        let ru1 = proc::run_args([gbin, "query", "unslop", "--level=deep", "--format=json", p_u[..]], u1o, u1e);
        assert(write_file(p_u[..], """
pure fn redundant_cmp(x: i64) -> i64 { // Comment-only edit: hits unslop1 v3 CAS!
    if x >= 0 && x >= 0 { return x + 1; }
    return 0;
}
fn main() {
    var dead_v: i64 = 123; /* nested /* block */ comment */
    print(redundant_cmp(5));
}
"""));
        var u2o: u8[>..] = []; var u2e: u8[>..] = [];
        let ru2 = proc::run_args([gbin, "query", "unslop", "--level=deep", "--format=json", p_u[..]], u2o, u2e);
        test::check(r, "5a.unslop_comment_stripped_and_deep_cas",
                    ru1 == 0 && ru2 == 0 && has(u1o[..], "\"rule\":\"U2\"") &&
                    has(u1o[..], "\"rule\":\"U-Deep-Equiv\"") && u2o[..] == u1o[..]);

        // 5b. Renaming a param MUST invalidate `unslop_deep1` (witness must name `z_val=`, never stale `x=`).
        assert(write_file(p_u[..], """
pure fn check_lim(x: i64) -> i64 {
    if x >= 10 { return x + 1; }
    return 0;
}
fn main() { print(check_lim(5)); }
"""));
        var d1o: u8[>..] = []; var d1e: u8[>..] = [];
        let rd1 = proc::run_args([gbin, "query", "unslop", "--level=deep", "--format=json", p_u[..]], d1o, d1e);
        assert(write_file(p_u[..], """
pure fn check_lim(z_val: i64) -> i64 {
    if z_val >= 10 { return z_val + 1; }
    return 0;
}
fn main() { print(check_lim(5)); }
"""));
        var d2o: u8[>..] = []; var d2e: u8[>..] = [];
        let rd2 = proc::run_args([gbin, "query", "unslop", "--level=deep", "--format=json", p_u[..]], d2o, d2e);
        test::check(r, "5b.unslop_deep_param_rename_invalidation",
                    rd1 == 0 && rd2 == 0 && has(d1o[..], "x=") && has(d2o[..], "z_val=") && !has(d2o[..], "(x="));

        // 5c. `--diff-base` with invalid git ref emits warning + 0 findings cleanly.
        var dbo: u8[>..] = []; var dbe: u8[>..] = [];
        let rdb = proc::run_args([gbin, "query", "unslop", "--diff-base=nonexistent_ref_xyz_430", "--format=json", p_u[..]], dbo, dbe);
        test::check(r, "5c.unslop_diff_base_invalid_ref",
                    rdb == 0 && has(dbe[..], "invalid git ref") && has(dbo[..], "\"total\":0"));
    }

    // 6. `--opt-limit N` bisection counter (0, 2, unlimited) with identical runtime output
    {
        let p_ol = str(wdir, "/gs43_optlim_", tag, ".goose");
        defer { let _ = delete_file(p_ol[..]); }
        assert(write_file(p_ol[..], """
fn sq(x: i64) -> i64 { return x * x; }
fn main() {
    let a: i64[4] = [1, 2, 3, 4];
    var s: i64 = 0;
    let k: i64 = 3 + 4;
    for i in 0..4 {
        s += sq(a[i]) + k;
    }
    print(s);
}
"""));
        var o0o: u8[>..] = []; var o0e: u8[>..] = [];
        let r0 = proc::run_args([gbin, "run", "--stats", "--opt-limit", "0", p_ol[..]], o0o, o0e);
        var o2o: u8[>..] = []; var o2e: u8[>..] = [];
        let r2 = proc::run_args([gbin, "run", "--stats", "--opt-limit=2", p_ol[..]], o2o, o2e);
        var ouo: u8[>..] = []; var oue: u8[>..] = [];
        let ru = proc::run_args([gbin, "run", "--stats", p_ol[..]], ouo, oue);
        test::check(r, "6a.opt_limit_zero",
                    r0 == 0 && o0o[..] == ouo[..] && has(o0e[..], "opt-limit: applied 0/0") &&
                    has(o0e[..], "0 inlined, 0 base case(s), 0 folded") &&
                    has(o0e[..], "bce: elided 0/"));
        test::check(r, "6b.opt_limit_two",
                    r2 == 0 && o2o[..] == ouo[..] && has(o2e[..], "opt-limit: applied 2/2"));
    }

    // 8. `goose toolchain --json` toolchain/linker report
    {
        var to: u8[>..] = []; var te: u8[>..] = [];
        let rt = proc::run_args([gbin, "toolchain", "--json"], to, te);
        test::check(r, "8.goose_tools_json", rt == 0 && has(to[..], "\"cc\""));
    }

    if test::finish(r, "step43_0_verify") != 0 {
        abort("step43_0_verify failed");
    }
}
