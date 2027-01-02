import std;
import os;
import proc;
import crypto;
import swar;

pure extern fn bits_f32_to_u32(x: f32) -> u32 = "gs_f32_to_bits";
pure extern fn bits_u32_to_f32(u: u32) -> f32 = "gs_f32_from_bits";
pure extern fn bits_f64_to_u64(x: f64) -> u64 = "gs_f64_to_bits";
pure extern fn bits_u64_to_f64(u: u64) -> f64 = "gs_f64_from_bits";

fn count_occ(hay: const u8[:], needle: const u8[:]) -> i64 {
    var c: i64 = 0;
    var pos: i64 = 0;
    while pos + needle.len <= hay.len {
        let f = find_bytes(hay[pos..], needle);
        if f < 0 { break; }
        c += 1;
        pos += f + needle.len;
    }
    return c;
}

fn is_ascii_digit(b: u8) -> bool { return b >= 48 && b <= 57; }
fn is_ident_char(b: u8) -> bool {
    return (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || (b >= 48 && b <= 57) || b == 95;
}

// Matches a column-0 C function definition matching `<prefix>[digits](` (ending with `{`).
fn slice_c_fn_prefix(code_sec: const u8[:], prefix: const u8[:]) -> i64, i64 {
    var pos: i64 = 0;
    while pos < code_sec.len {
        let f = find_bytes(code_sec[pos..], prefix);
        assert(f >= 0);
        let p = pos + f;
        var s = p;
        while s > 0 && code_sec[s - 1] != 10 { s -= 1; }
        let eol = find_bytes(code_sec[p..], "\n");
        assert(eol > 0);
        // Must be preceded by whitespace/start-of-line and followed by optional digits + `(`.
        let prev_ok = p == s || !is_ident_char(code_sec[p - 1]);
        var k = p + prefix.len;
        while k < p + eol && is_ascii_digit(code_sec[k]) { k += 1; }
        let next_ok = k < p + eol && code_sec[k] == 40; // '('
        let col0 = code_sec[s] != 32 && code_sec[s] != 9;
        let line = code_sec[s..p + eol];
        if prev_ok && next_ok && col0 && find_bytes(line, "{") >= 0 {
            let e = find_bytes(code_sec[s..], "\n}\n");
            assert(e > 0);
            return s, s + e;
        }
        pos = p + eol + 1;
    }
    abort("slice_c_fn_prefix: definition not found");
    return 0, 0;
}

// Matches a column-0 forward prototype `<prefix>[digits](...);` before definitions.
fn slice_c_proto_prefix(sec: const u8[:], prefix: const u8[:]) -> i64, i64 {
    var pos: i64 = 0;
    while pos < sec.len {
        let f = find_bytes(sec[pos..], prefix);
        assert(f >= 0);
        let p = pos + f;
        var s = p;
        while s > 0 && sec[s - 1] != 10 { s -= 1; }
        let eol = find_bytes(sec[p..], "\n");
        assert(eol > 0);
        let prev_ok = p == s || !is_ident_char(sec[p - 1]);
        var k = p + prefix.len;
        while k < p + eol && is_ascii_digit(sec[k]) { k += 1; }
        let next_ok = k < p + eol && sec[k] == 40;
        let col0 = sec[s] != 32 && sec[s] != 9;
        let line = sec[s..p + eol];
        if prev_ok && next_ok && col0 && find_bytes(line, ";") >= 0 && find_bytes(line, "{") < 0 {
            return s, p + eol;
        }
        pos = p + eol + 1;
    }
    abort("slice_c_proto_prefix: prototype not found");
    return 0, 0;
}

fn monoid_add8_sum(xs: const u64[:]) -> u64 {
    var acc: u64 = 0;
    for v in xs {
        acc = swar::add8_wrap(acc, v);
    }
    return acc;
}

fn test_t1_stdlib_located_and_monoid_4x_ilp() {
    let lens: i64[7] = [0, 1, 3, 4, 5, 17, 64];
    for li in 0..7 {
        let n = lens[li];
        var arr: u64[>..] = [];
        var exp: u64 = 0;
        for i in 0..n {
            let v = ((i as! u64) * 0x0102030405060708 + 0x1122334455667788);
            arr.push(v);
            exp = swar::add8_wrap(exp, v);
        }
        assert(monoid_add8_sum(arr[..]) == exp);
    }
    var wrap_arr: u64[>..] = [0xFF00FF00FF00FF00, 0x0101010101010101, 0x0202020202020202, 0x0303030303030303, 0x0404040404040404];
    assert(monoid_add8_sum(wrap_arr[..]) == 0x090A090A090A090A);

    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var td = temp_dir();
    if td.len == 0 { td.append("."); }
    var psrc: u8[>..] = []; format(psrc, td[..], "/gfork_54a_perf_t1_", pid(), ".goose");
    var pc: u8[>..] = []; format(pc, td[..], "/gfork_54a_perf_t1_", pid(), ".c");
    var p64src: u8[>..] = []; format(p64src, td[..], "/gfork_54a_perf_t1_p64_", pid(), ".goose");
    defer {
        let _ = delete_file(psrc[..]);
        let _ = delete_file(pc[..]);
        let _ = delete_file(p64src[..]);
    }
    // Probe with Z3 enabled:
    // - `swar::add8_wrap`: pure stdlib `@monoid(0)` -> drops `gs_at`, unblocks 4x ILP in `monoid_probe`.
    // - `crypto::ct_eq` & `crypto::ct_u64_nz_mask`: abortfree stdlib -> drop `gs_at` (and `@constant_time` gets NO `GS_PURE`/`GS_CONST`!).
    // - `gcd<i64>` -> `gcd_fit<i64>` (1-hop transitive located!) & `crypto::hmac_sha256` -> `hmac_sha256_with_key` (2-hop transitive located!) keep `gs_at`!
    let code = """
import std;
import crypto;
import swar;
export fn monoid_probe(xs: const u64[:]) -> u64 {
    var acc: u64 = 0;
    for v in xs { acc = swar::add8_wrap(acc, v); }
    return acc;
}
export fn std_ct_caller(a: const u8[:], b: const u8[:], x: u64) -> u64 {
    let ok = crypto::ct_eq(a, b) && crypto::ct_eq(b, a);
    let m = crypto::ct_u64_nz_mask(x) ^ crypto::ct_u64_nz_mask(x + 1);
    return if ok { m } else { 0 };
}
export fn std_1hop_located(a: i64, b: i64) -> i64 {
    return gcd(a, b) + gcd(b, a + 1);
}
export fn std_2hop_located(k: const u8[:], msg: const u8[:]) -> u8 {
    let d1 = crypto::hmac_sha256(k, msg);
    let d2 = crypto::hmac_sha256(msg, k);
    return d1[0] ^ d2[0];
}
fn main() {
    let lens: i64[7] = [0, 1, 3, 4, 5, 17, 64];
    for li in 0..7 {
        var a: u64[>..] = [];
        var exp: u64 = 0;
        for i in 0..lens[li] {
            let v = (i as! u64) * 0x0101010101010101 + 1;
            a.push(v);
            exp = swar::add8_wrap(exp, v);
        }
        assert(monoid_probe(a[..]) == exp);
    }
    let _ = std_ct_caller("ab", "ab", 7);
    assert(std_1hop_located(12, 18) == 7);
    let _ = std_2hop_located("key", "msg");
}
""";
    assert(write_file(psrc[..], code));
    var sout: u8[>..] = []; var serr: u8[>..] = [];
    let av: (const u8[:])[4] = [gbin[..], psrc[..], "-o", pc[..]];
    let rc = proc::run_args(av[..], sout, serr);
    if rc != 0 { eprint("T1 emit err: ", serr[..]); exit(1); }
    var csrc: u8[>..] = [];
    assert(read_file(pc[..], csrc));
    let cpos = find_bytes(csrc[..], "/* ---- code ---- */");
    assert(cpos >= 0);
    let csec = csrc[cpos..];

    // 1a. `swar::add8_wrap` has NO `gs_loc *gs_at`!
    let as_s, as_e = slice_c_fn_prefix(csec, "swar_add8_wrap_g");
    assert(find_bytes(csec[as_s..as_e], "gs_loc *gs_at") < 0);

    // 1b. `crypto::ct_eq` & `crypto::ct_u64_nz_mask` drop `gs_loc *gs_at`, AND `@constant_time` has NO `GS_PURE`/`GS_CONST`!
    let ct_s, ct_e = slice_c_fn_prefix(csec, "crypto_ct_eq_g");
    assert(find_bytes(csec[ct_s..ct_e], "gs_loc *gs_at") < 0);
    assert(find_bytes(csec[ct_s..ct_e], "GS_PURE ") < 0);
    assert(find_bytes(csec[ct_s..ct_e], "GS_CONST ") < 0);

    // 1c. `monoid_probe_g` unrolls 4-way ILP (`>= 4` calls to `swar_add8_wrap_g`).
    let mp_s, mp_e = slice_c_fn_prefix(csec, "monoid_probe_g");
    assert(count_occ(csec[mp_s..mp_e], "swar_add8_wrap_g") >= 4);

    // 1d. 1-hop transitive located (`gcd` -> `gcd_fit`) AND 2-hop (`hmac_sha256` -> `hmac_sha256_with_key` -> trap) keep `gs_loc *gs_at`!
    let g_s, g_e = slice_c_fn_prefix(csec, "gcd_g");
    assert(find_bytes(csec[g_s..g_e], "gs_loc *gs_at") >= 0);
    let h1_s, h1_e = slice_c_fn_prefix(csec, "crypto_hmac_sha256_g");
    assert(find_bytes(csec[h1_s..h1_e], "gs_loc *gs_at") >= 0);

    // 1e. Execute the Z3-enabled T1 probe so the 4x ILP unrolled `@monoid` code actually runs!
    sout.clear(); serr.clear();
    let rav: (const u8[:])[3] = [gbin[..], "run", psrc[..]];
    if proc::run_args(rav[..], sout, serr) != 0 { eprint("T1 run err: ", serr[..]); exit(1); }

    // 1f. Parallel `scan_one` (`>= 64` live specs) + post-convergence `callerlocs` pre-warm test!
    var p64: u8[>..] = [];
    p64.append("import std;\nimport swar;\n");
    for k in 0..68 {
        format(p64, "export fn pf_", k, "(a: i64, b: i64) -> i64 { let w = swar::add8_wrap(a as! u64, b as! u64); return gcd(a + ", k + 1, ", b + 3) + (w & 7) as! i64; }\n");
    }
    p64.append("fn main() {\n  var s: i64 = 0;\n");
    for k in 0..68 {
        format(p64, "  s += pf_", k, "(12, 18);\n");
    }
    p64.append("  assert(s > 0);\n}\n");
    assert(write_file(p64src[..], p64[..]));
    sout.clear(); serr.clear();
    let p64av: (const u8[:])[4] = [gbin[..], "run", "--no-z3", p64src[..]];
    if proc::run_args(p64av[..], sout, serr) != 0 { eprint("T1 p64 err: ", serr[..]); exit(1); }
    print("T1 PASS: transitive si.located (0/1/2-hop + >=64 parallel scan_one), 4x ILP @monoid live, & @constant_time safe");
}

fn test_t2_gs_pure_const_and_fail_closed_guards() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var td = temp_dir();
    if td.len == 0 { td.append("."); }
    var psrc: u8[>..] = []; format(psrc, td[..], "/gfork_54a_perf_t2_", pid(), ".goose");
    var pc: u8[>..] = []; format(pc, td[..], "/gfork_54a_perf_t2_", pid(), ".c");
    var rsrc: u8[>..] = []; format(rsrc, td[..], "/gfork_54a_perf_t2_rel_", pid(), ".goose");
    var rexe: u8[>..] = []; format(rexe, td[..], "/gfork_54a_perf_t2_rel_", pid(), ".exe");
    var dsrc: u8[>..] = []; format(dsrc, td[..], "/gfork_54a_perf_t2_dbg_", pid(), ".goose");
    defer {
        let _ = delete_file(psrc[..]);
        let _ = delete_file(pc[..]);
        let _ = delete_file(rsrc[..]);
        let _ = delete_file(rexe[..]);
        let _ = delete_file(dsrc[..]);
    }
    let code = """
import std;
const LUT4: u32[4] = [11, 29, 47, 73];
const LUT256: u32[256] = [7; 256];
struct Big4 { a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0 }
struct Big40 { v: u64[40] = [0; 40] }

export pure abortfree fn fn_const_ok(x: u64, y: u64) -> u64 {
    var h = x ^ y;
    for _ in 0..3 { h = (h * 0x9e3779b97f4a7c15) ^ (h >> 27); }
    return h;
}
export pure abortfree fn fn_pure_slice_ok(a: const u32[:]) -> u64 {
    var s: u64 = 0;
    for i in 0..a.len { s += a[i]; }
    return s;
}
export pure abortfree fn fn_pure_global_ok(k: u64) -> u32 {
    return LUT4[(k & 3) as i64];
}
export pure abortfree fn fn_pure_calls_global_ok(k: u64) -> u32 {
    return fn_pure_global_ok(k) + fn_pure_global_ok(k + 1);
}
export pure abortfree fn fn_pure_ptr_param_ok(p: const Big4&) -> u64 {
    return p.a ^ p.b ^ p.c ^ p.d;
}
export pure fn fn_no_abortfree(a: const i32[:], i: i64) -> i32 {
    return a[i];
}
export abortfree fn fn_impure_no(x: u64) -> u64 {
    return x + 1;
}
export pure abortfree fn fn_req_precond(a: const i32[:], i: i64) -> i32
    requires i >= 0 && i < a.len
{
    return a[i];
}
@noinline
pure abortfree fn fn_index_param_no(i: u32 in LUT4) -> u32 {
    var acc: u32 = LUT4[i];
    for k in 0..8 {
        acc ^= (LUT4[i] + (k as! u32)) * 3;
        acc = (acc << 3) ^ (acc >> 5) ^ (k as! u32);
    }
    return acc ^ (acc >> 11) ^ (acc << 7);
}
@noinline
pure abortfree fn fn_site_dep_no(a: const i32[:], i: i64) -> i32 {
    var acc: i32 = a[i];
    for k in 0..8 {
        acc += (a[i] ^ (k as! i32)) * 3;
        acc ^= (acc >> 3) + (k as! i32);
    }
    return acc ^ (acc >> 7);
}
export pure abortfree recursive fn fn_rec_no(n: u64) -> u64 {
    if n == 0 { return 1; }
    return fn_rec_no(n - 1) + 1;
}
export pure abortfree fn fn_calls_rec_no(n: u64) -> u64 {
    return fn_rec_no(n) + 1;
}
export pure abortfree recursive fn fn_mrec_a_no(n: u64) -> u64 {
    if n == 0 { return 1; }
    return fn_mrec_b_no(n - 1) + 1;
}
export pure abortfree recursive fn fn_mrec_b_no(n: u64) -> u64 {
    if n == 0 { return 2; }
    return fn_mrec_a_no(n - 1) + 2;
}
export pure abortfree fn fn_while_no(x: u64) -> u64 {
    var k = x;
    while k > 4 { k -= 1; }
    return k;
}
export pure abortfree fn fn_calls_while_no(x: u64) -> u64 {
    return fn_while_no(x) + 1;
}
export pure abortfree fn fn_loop_no(x: u64) -> u64 {
    var k = x;
    loop {
        if k <= 4 { return k; }
        k -= 1;
    }
}
export pure abortfree fn fn_calls_loop_no(x: u64) -> u64 {
    return fn_loop_no(x) + 1;
}
@noinline
pure abortfree fn fn_multi_ret_no(x: u64) -> u64, u64 {
    return x + 1, x + 2;
}
export pure abortfree fn fn_big_ret_no(x: u64) -> Big40 {
    var out = Big40 {};
    out.v[0] = x;
    out.v[39] = x + 39;
    return out;
}
export pure abortfree fn fn_par_no(a: const u32[:]) -> u64 {
    var s: u64 = 0;
    par for i in 0..a.len { s += a[i]; }
    return s;
}
export pure abortfree fn fn_needssp_no(x: i64) -> i64 {
    var tmp: i64[>..] = [x, x + 1];
    return tmp.len;
}
export pure abortfree fn fn_rf_target_no(x: i64) -> i64 {
    fn inner_rf(v: i64) -> i64 {
        var acc = v;
        for k in 0..10 {
            acc = (acc * 3) ^ (k + 1);
            if acc < 0 { return 77 from fn_rf_target_no; }
        }
        if acc == 42 { return 99 from fn_rf_target_no; }
        return acc ^ (acc >> 3) ^ (acc << 2);
    }
    return inner_rf(x) + inner_rf(x + 1) + inner_rf(x + 2) + inner_rf(x + 3);
}
export pure abortfree fn fn_calls_rf_target_no(x: i64) -> i64 {
    return fn_rf_target_no(x) + fn_rf_target_no(x + 1);
}
@constant_time
export pure abortfree fn fn_ct_no(x: u64) -> u64 {
    return ct_select(x != 0, x ^ 0x55, x ^ 0xaa);
}
export pure abortfree fn fn_ct_builtin_no(x: u64) -> u64 {
    return ct_mask(x != 0);
}
export pure abortfree simd fn fn_simd_no(x: u64) -> u64 {
    return x * 3 + 1;
}
@noinline
pure abortfree fn fn_rebind_slice_no(a: const i32[:], b: const i32[:]) -> i32 {
    var s: const (const i32[:])& .= a;
    var acc: i32 = 0;
    for i in 0..s.len {
        s .= b;
        acc += s[i] * 3 + (i as! i32);
    }
    return acc ^ (acc >> 3);
}
@noinline
pure abortfree fn fn_narrow_lut_no(x: u64) -> u32 {
    if ((x & 200) as! i8) < 0 { return 0; }
    var acc: u32 = LUT256[((x & 200) as! i8) as i64];
    for k in 0..6 {
        acc ^= LUT256[((x & 200) as! i8) as i64] + (k as! u32);
    }
    return acc ^ (acc >> 5);
}
export pure abortfree fn fn_secret_param_no(#secret k: u64) -> u64 {
    return k ^ 0x55aa55aa55aa55aa;
}
export fn wrap_helpers(x: u64, b: const i32[:]) -> u64 {
    let a, c = fn_multi_ret_no(x);
    let d, e = fn_multi_ret_no(x + 1);
    var acc = a + c + d + e;
    if b.len > 2 {
        let idx0 = 0 as (u32 in LUT4);
        let idx1 = 1 as (u32 in LUT4);
        let idx2 = 2 as (u32 in LUT4);
        acc += fn_index_param_no(idx0) + fn_index_param_no(idx1) + fn_index_param_no(idx2);
        acc += (fn_site_dep_no(b, 0) + fn_site_dep_no(b, 1) + fn_site_dep_no(b, 2)) as! u64;
        acc += (fn_rebind_slice_no(b, b) + fn_rebind_slice_no(b, b) + fn_rebind_slice_no(b, b)) as! u64;
    }
    if x < 100 {
        acc += fn_narrow_lut_no(x) + fn_narrow_lut_no(x & 63) + fn_narrow_lut_no(x & 31);
    }
    return acc;
}
fn main() {
    var a: u32[>..] = [1, 2, 3];
    var b: i32[>..] = [4, 5, 6];
    let bg = Big4 { a: 1, b: 2, c: 3, d: 4 };
    let _ = fn_const_ok(1, 2);
    let _ = fn_pure_slice_ok(a[..]);
    let _ = fn_pure_global_ok(1);
    let _ = fn_pure_calls_global_ok(1);
    let _ = fn_pure_ptr_param_ok(bg);
    let _ = fn_no_abortfree(b[..], 0);
    let _ = fn_impure_no(5);
    let bs = b[..];
    if bs.len > 0 { let _ = fn_req_precond(bs, 0); }
    let _ = fn_rec_no(3);
    let _ = fn_calls_rec_no(3);
    let _ = fn_mrec_a_no(3);
    let _ = fn_while_no(6);
    let _ = fn_calls_while_no(6);
    let _ = fn_loop_no(6);
    let _ = fn_calls_loop_no(6);
    let _ = fn_big_ret_no(5);
    let _ = fn_par_no(a[..]);
    let _ = fn_needssp_no(5);
    let _ = fn_rf_target_no(2);
    let _ = fn_calls_rf_target_no(2);
    let _ = fn_ct_no(5);
    let _ = fn_ct_builtin_no(5);
    let _ = fn_simd_no(5);
    let _ = fn_secret_param_no(5);
    let _ = wrap_helpers(5, bs);
}
""";
    assert(write_file(psrc[..], code));
    var sout: u8[>..] = []; var serr: u8[>..] = [];
    let av: (const u8[:])[4] = [gbin[..], psrc[..], "-o", pc[..]];
    let rc = proc::run_args(av[..], sout, serr);
    if rc != 0 { eprint("T2 emit err: ", serr[..]); exit(1); }
    var csrc: u8[>..] = [];
    assert(read_file(pc[..], csrc));
    // Verify `#if !GS_DEBUG` guards `GS_PURE`/`GS_CONST` in the emitted C header.
    assert(find_bytes(csrc[..], "#if !GS_DEBUG && (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)") >= 0);
    let cpos = find_bytes(csrc[..], "/* ---- code ---- */");
    assert(cpos >= 0);
    let psec = csrc[..cpos];
    let csec = csrc[cpos..];

    // Positive `GS_CONST` (both prototype AND definition!).
    let ps1, pe1 = slice_c_proto_prefix(psec, "fn_const_ok_g");
    assert(find_bytes(psec[ps1..pe1], "GS_CONST ") >= 0 && find_bytes(psec[ps1..pe1], "GS_PURE ") < 0);
    let s1, e1 = slice_c_fn_prefix(csec, "fn_const_ok_g");
    assert(find_bytes(csec[s1..e1], "GS_CONST ") >= 0 && find_bytes(csec[s1..e1], "GS_PURE ") < 0);

    // Positive `GS_PURE` (and NOT `GS_CONST`): slice, global, transitive global, & const-ref struct param.
    let pure_pos: (const u8[:])[4] = [
        "fn_pure_slice_ok_g",
        "fn_pure_global_ok_g",
        "fn_pure_calls_global_ok_g",
        "fn_pure_ptr_param_ok_g",
    ];
    for pi in 0..4 {
        let pps, ppe = slice_c_proto_prefix(psec, pure_pos[pi]);
        assert(find_bytes(psec[pps..ppe], "GS_PURE ") >= 0 && find_bytes(psec[pps..ppe], "GS_CONST ") < 0);
        let ds, de = slice_c_fn_prefix(csec, pure_pos[pi]);
        assert(find_bytes(csec[ds..de], "GS_PURE ") >= 0 && find_bytes(csec[ds..de], "GS_CONST ") < 0);
    }

    // Complete fail-closed negative matrix (24 functions): NONE may carry `GS_PURE ` or `GS_CONST `!
    let negs: (const u8[:])[24] = [
        "fn_no_abortfree_g",
        "fn_impure_no_g",
        "fn_req_precond_g",
        "fn_index_param_no_g",
        "fn_site_dep_no_g",
        "fn_rebind_slice_no_g",
        "fn_narrow_lut_no_g",
        "fn_secret_param_no_g",
        "fn_rec_no_g",
        "fn_calls_rec_no_g",
        "fn_mrec_a_no_g",
        "fn_mrec_b_no_g",
        "fn_while_no_g",
        "fn_calls_while_no_g",
        "fn_loop_no_g",
        "fn_calls_loop_no_g",
        "fn_multi_ret_no_g",
        "fn_big_ret_no_g",
        "fn_par_no_g",
        "fn_needssp_no_g",
        "fn_rf_target_no_g",
        "fn_calls_rf_target_no_g",
        "fn_ct_no_g",
        "fn_ct_builtin_no_g",
    ];
    for ni in 0..24 {
        let pps, ppe = slice_c_proto_prefix(psec, negs[ni]);
        assert(find_bytes(psec[pps..ppe], "GS_PURE ") < 0 && find_bytes(psec[pps..ppe], "GS_CONST ") < 0);
        let sn, en = slice_c_fn_prefix(csec, negs[ni]);
        assert(find_bytes(csec[sn..en], "GS_PURE ") < 0 && find_bytes(csec[sn..en], "GS_CONST ") < 0);
    }
    let smd_s, smd_e = slice_c_fn_prefix(csec, "fn_simd_no_g");
    assert(find_bytes(csec[smd_s..smd_e], "GS_PURE ") < 0 && find_bytes(csec[smd_s..smd_e], "GS_CONST ") < 0);

    // Non-vacuous `--release` loop-invariant guarded-abort anti-hoist runtime check!
    assert(write_file(rsrc[..], """
import std;
import os;
@noinline
pure fn trap_at(a: const i32[:], bad_idx: i64) -> i32 {
    return a[bad_idx];
}
@noinline
pure abortfree fn site_dep_oob(a: const i32[:], idx: i64) -> i32 {
    return a[idx];
}
fn main() {
    var a: i32[>..] = [10, 20, 30];
    let bad = a.len;
    let run_zero = (pid() == 0);
    var s: i64 = 0;
    for i in 0..8 {
        if run_zero { s += trap_at(a[..], bad); }
        if i < a.len { s += site_dep_oob(a[..], i); }
    }
    assert(s == 60);
}
"""));
    sout.clear(); serr.clear();
    let rbav: (const u8[:])[6] = [gbin[..], "build", "--release", rsrc[..], "-o", rexe[..]];
    if proc::run_args(rbav[..], sout, serr) != 0 { eprint("T2 rel build err: ", serr[..]); exit(1); }
    sout.clear(); serr.clear();
    let rrav: (const u8[:])[1] = [rexe[..]];
    assert(proc::run_args(rrav[..], sout, serr) == 0);

    // Non-vacuous `--debug` loop-invariant guarded signed-overflow check.
    assert(write_file(dsrc[..], """
import std;
import os;
@noinline
pure abortfree fn signed_inc(x: i32) -> i32 { return x + 1; }
fn main() {
    let huge: i32 = 2147483647;
    let run_zero = (pid() == 0);
    var s: i64 = 0;
    for _ in 0..4 {
        if run_zero { s += signed_inc(huge); }
    }
    assert(s == 0);
    assert(signed_inc(41) == 42);
}
"""));
    sout.clear(); serr.clear();
    let dav: (const u8[:])[5] = [gbin[..], "run", "--no-z3", "--debug", dsrc[..]];
    assert(proc::run_args(dav[..], sout, serr) == 0);
    print("T2 PASS: GS_CONST/GS_PURE proto+def parity, 24+1 fail-closed matrix, --release anti-hoist & --debug safe");
}

fn test_t3_bit_exact_select_f32_f64() {
    let f32_pz = bits_u32_to_f32(0x00000000);
    let f32_nz = bits_u32_to_f32(0x80000000);
    let f32_q1 = bits_u32_to_f32(0x7fc01234);
    let f32_q2 = bits_u32_to_f32(0x7fc05678);
    let f32_nq = bits_u32_to_f32(0xffc0cafe);
    let f32_psub = bits_u32_to_f32(0x00000001);
    let f32_nsub = bits_u32_to_f32(0x80000001);
    let f32_pinf = bits_u32_to_f32(0x7f800000);
    let f32_ninf = bits_u32_to_f32(0xff800000);

    var c_true = true;
    var c_false = false;
    // Both operand orders (-0.0/+0.0 AND +0.0/-0.0) + qNaN + neg-qNaN + subnormals + +/-inf!
    assert(bits_f32_to_u32(select(c_true, f32_nz, f32_pz)) == 0x80000000);
    assert(bits_f32_to_u32(select(c_false, f32_nz, f32_pz)) == 0x00000000);
    assert(bits_f32_to_u32(select(c_true, f32_pz, f32_nz)) == 0x00000000);
    assert(bits_f32_to_u32(select(c_false, f32_pz, f32_nz)) == 0x80000000);
    assert(bits_f32_to_u32(select(c_true, f32_q1, f32_q2)) == 0x7fc01234);
    assert(bits_f32_to_u32(select(c_false, f32_q1, f32_q2)) == 0x7fc05678);
    assert(bits_f32_to_u32(select(c_true, f32_nq, f32_psub)) == 0xffc0cafe);
    assert(bits_f32_to_u32(select(c_false, f32_nq, f32_psub)) == 0x00000001);
    assert(bits_f32_to_u32(select(c_true, f32_nsub, f32_pinf)) == 0x80000001);
    assert(bits_f32_to_u32(select(c_false, f32_nsub, f32_pinf)) == 0x7f800000);
    assert(bits_f32_to_u32(select(c_true, f32_ninf, f32_pinf)) == 0xff800000);
    assert(bits_f32_to_u32(select(c_false, f32_ninf, f32_pinf)) == 0x7f800000);

    let f64_pz = bits_u64_to_f64(0x0000000000000000);
    let f64_nz = bits_u64_to_f64(0x8000000000000000);
    let f64_q1 = bits_u64_to_f64(0x7ff8112233445566);
    let f64_q2 = bits_u64_to_f64(0x7ff899aabbccddee);
    let f64_nq = bits_u64_to_f64(0xfff8deadbeefcafe);
    let f64_psub = bits_u64_to_f64(0x0000000000000001);
    let f64_nsub = bits_u64_to_f64(0x8000000000000001);
    let f64_pinf = bits_u64_to_f64(0x7ff0000000000000);
    let f64_ninf = bits_u64_to_f64(0xfff0000000000000);

    assert(bits_f64_to_u64(select(c_true, f64_nz, f64_pz)) == 0x8000000000000000);
    assert(bits_f64_to_u64(select(c_false, f64_nz, f64_pz)) == 0x0000000000000000);
    assert(bits_f64_to_u64(select(c_true, f64_pz, f64_nz)) == 0x0000000000000000);
    assert(bits_f64_to_u64(select(c_false, f64_pz, f64_nz)) == 0x8000000000000000);
    assert(bits_f64_to_u64(select(c_true, f64_q1, f64_q2)) == 0x7ff8112233445566);
    assert(bits_f64_to_u64(select(c_false, f64_q1, f64_q2)) == 0x7ff899aabbccddee);
    assert(bits_f64_to_u64(select(c_true, f64_nq, f64_psub)) == 0xfff8deadbeefcafe);
    assert(bits_f64_to_u64(select(c_false, f64_nq, f64_psub)) == 0x0000000000000001);
    assert(bits_f64_to_u64(select(c_true, f64_nsub, f64_pinf)) == 0x8000000000000001);
    assert(bits_f64_to_u64(select(c_false, f64_nsub, f64_pinf)) == 0x7ff0000000000000);
    assert(bits_f64_to_u64(select(c_true, f64_ninf, f64_pinf)) == 0xfff0000000000000);
    assert(bits_f64_to_u64(select(c_false, f64_ninf, f64_pinf)) == 0x7ff0000000000000);

    // Non-vacuous `--release` binary executing live `@noinline` `gs_select_f32`/`gs_select_f64` (`cmovnel`/`cmovneq`)!
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var td = temp_dir();
    if td.len == 0 { td.append("."); }
    var rsrc: u8[>..] = []; format(rsrc, td[..], "/gfork_54a_perf_t3_rel_", pid(), ".goose");
    var rexe: u8[>..] = []; format(rexe, td[..], "/gfork_54a_perf_t3_rel_", pid(), ".exe");
    defer {
        let _ = delete_file(rsrc[..]);
        let _ = delete_file(rexe[..]);
    }
    assert(write_file(rsrc[..], """
import std;
import os;
pure extern fn f32b(x: f32) -> u32 = "gs_f32_to_bits";
pure extern fn b32f(u: u32) -> f32 = "gs_f32_from_bits";
pure extern fn f64b(x: f64) -> u64 = "gs_f64_to_bits";
pure extern fn b64f(u: u64) -> f64 = "gs_f64_from_bits";
@noinline fn sel32(c: bool, a: f32, b: f32) -> f32 { return select(c, a, b); }
@noinline fn sel64(c: bool, a: f64, b: f64) -> f64 { return select(c, a, b); }
fn main() {
    let seed = (pid() as! u64) ^ 0x9e3779b97f4a7c15;
    let p32: u32[6] = [0x80000000, 0x00000000, 0x7fc01234, 0xffc0cafe, 0x80000001, 0xff800000];
    let q32: u32[6] = [0x00000000, 0x80000000, 0x7fc05678, 0x00000001, 0x7f800000, 0x7f800000];
    let p64: u64[6] = [0x8000000000000000, 0x0000000000000000, 0x7ff8112233445566, 0xfff8deadbeefcafe, 0x8000000000000001, 0xfff0000000000000];
    let q64: u64[6] = [0x0000000000000000, 0x8000000000000000, 0x7ff899aabbccddee, 0x0000000000000001, 0x7ff0000000000000, 0x7ff0000000000000];
    var st = seed;
    for i in 0..24 {
        st ^= st << 13; st ^= st >> 7; st ^= st << 17;
        let idx = i % 6;
        let fl = (st & 1) != 0;
        let r32 = f32b(sel32(fl, b32f(p32[idx]), b32f(q32[idx])));
        let r64 = f64b(sel64(fl, b64f(p64[idx]), b64f(q64[idx])));
        assert(r32 == (if fl { p32[idx] } else { q32[idx] }));
        assert(r64 == (if fl { p64[idx] } else { q64[idx] }));
    }
}
"""));
    var sout: u8[>..] = []; var serr: u8[>..] = [];
    let rbav: (const u8[:])[6] = [gbin[..], "build", "--release", rsrc[..], "-o", rexe[..]];
    if proc::run_args(rbav[..], sout, serr) != 0 { eprint("T3 rel build err: ", serr[..]); exit(1); }
    sout.clear(); serr.clear();
    let rrav: (const u8[:])[1] = [rexe[..]];
    assert(proc::run_args(rrav[..], sout, serr) == 0);
    print("T3 PASS: GS_SELECT_F32 & GS_SELECT_F64 bit-exact (-0.0/+0.0 both orders, qNaN, +/-subnormal, +/-inf) incl. --release");
}

fn rf_outer(limit: i64) -> i64 {
    fn rf_mid(x: i64) -> i64 {
        fn rf_inner(y: i64) -> i64 {
            if y > 50 { return y * 10 from rf_outer; }
            return y + 1;
        }
        return rf_inner(x) + 2;
    }
    return rf_mid(limit) + 3;
}

fn test_t4_gs_rf_unlikely_and_b_abort_unreachable() {
    assert(rf_outer(10) == 16);
    assert(rf_outer(60) == 600);

    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var td = temp_dir();
    if td.len == 0 { td.append("."); }
    var psrc: u8[>..] = []; format(psrc, td[..], "/gfork_54a_perf_t4_", pid(), ".goose");
    var pc: u8[>..] = []; format(pc, td[..], "/gfork_54a_perf_t4_", pid(), ".c");
    var pc_prop: u8[>..] = []; format(pc_prop, td[..], "/gfork_54a_perf_t4_prop_", pid(), ".c");
    defer {
        let _ = delete_file(psrc[..]);
        let _ = delete_file(pc[..]);
        let _ = delete_file(pc_prop[..]);
    }
    let code = """
import std;
export fn sel_f32_fn(c: bool, a: f32, b: f32) -> f32 { return select(c, a, b); }
export fn sel_f64_fn(c: bool, a: f64, b: f64) -> f64 { return select(c, a, b); }
export fn rf_probe(x: i64) -> i64 {
    recursive fn mid(m: i64) -> i64 {
        recursive fn step(v: i64) -> i64 {
            if v < 0 { return -99 from rf_probe; }
            if v == 0 { return 1; }
            return step(v - 1) + 1;
        }
        if m == 0 { return step(x); }
        return mid(m - 1) + step(m);
    }
    return mid(1) + 10;
}
export fn dead_abort_fn(x: i64) -> i64 {
    if x >= 0 {
        if x < 0 { abort("impossible"); }
        return x + 1;
    }
    return 0;
}
export fn live_abort_fn(flag: bool) -> i64 {
    if flag { abort("reachable"); }
    return 7;
}
fn main() {
    let _ = sel_f32_fn(true, 1.0, 2.0);
    let _ = sel_f64_fn(false, 1.0, 2.0);
    assert(rf_probe(-1) == -99);
    assert(dead_abort_fn(3) == 4);
    assert(live_abort_fn(false) == 7);
}
""";
    assert(write_file(psrc[..], code));
    var sout: u8[>..] = []; var serr: u8[>..] = [];
    let av: (const u8[:])[4] = [gbin[..], psrc[..], "-o", pc[..]];
    let rc = proc::run_args(av[..], sout, serr);
    if rc != 0 { eprint("T4 emit err: ", serr[..]); exit(1); }
    var csrc: u8[>..] = [];
    assert(read_file(pc[..], csrc));
    let cpos = find_bytes(csrc[..], "/* ---- code ---- */");
    assert(cpos >= 0);
    let csec = csrc[cpos..];

    // 4a. `select` emits `GS_SELECT_F32(` and `GS_SELECT_F64(`.
    let sf32_s, sf32_e = slice_c_fn_prefix(csec, "sel_f32_fn_g");
    assert(find_bytes(csec[sf32_s..sf32_e], "GS_SELECT_F32(") >= 0);
    let sf64_s, sf64_e = slice_c_fn_prefix(csec, "sel_f64_fn_g");
    assert(find_bytes(csec[sf64_s..sf64_e], "GS_SELECT_F64(") >= 0);

    // 4b. `if (GS_UNLIKELY(gs_rf)) {` in BOTH catching (`rf_probe_g`) & uncatching (`mid_g`), and ZERO bare `if (gs_rf)` anywhere!
    let rf_s, rf_e = slice_c_fn_prefix(csec, "rf_probe_g");
    assert(find_bytes(csec[rf_s..rf_e], "if (GS_UNLIKELY(gs_rf)) {") >= 0);
    let mid_s, mid_e = slice_c_fn_prefix(csec, "mid_g");
    assert(find_bytes(csec[mid_s..mid_e], "if (GS_UNLIKELY(gs_rf)) {") >= 0);
    assert(find_bytes(csec, "if (gs_rf)") < 0);

    // 4c. Proven-unreachable `B_ABORT` emits `GS_UNREACHABLE(` (NO `gs_abort_msg(`).
    let da_s, da_e = slice_c_fn_prefix(csec, "dead_abort_fn_g");
    assert(find_bytes(csec[da_s..da_e], "GS_UNREACHABLE(") >= 0);
    assert(find_bytes(csec[da_s..da_e], "gs_abort_msg(") < 0);

    // 4d. Reachable `B_ABORT` STILL emits `gs_abort_msg(` (NO `GS_UNREACHABLE(`).
    let la_s, la_e = slice_c_fn_prefix(csec, "live_abort_fn_g");
    assert(find_bytes(csec[la_s..la_e], "gs_abort_msg(") >= 0);
    assert(find_bytes(csec[la_s..la_e], "GS_UNREACHABLE(") < 0);

    // 4e. `--contracts-prop` (`ast.propmode`) MUST keep `gs_abort_msg(` on `dead_abort_fn_g` (NO `GS_UNREACHABLE(`)!
    sout.clear(); serr.clear();
    let pav: (const u8[:])[5] = [gbin[..], "--contracts-prop", psrc[..], "-o", pc_prop[..]];
    if proc::run_args(pav[..], sout, serr) != 0 { eprint("T4 prop err: ", serr[..]); exit(1); }
    var psrc_c: u8[>..] = [];
    assert(read_file(pc_prop[..], psrc_c));
    let ppos = find_bytes(psrc_c[..], "/* ---- code ---- */");
    assert(ppos >= 0);
    let p_csec = psrc_c[ppos..];
    let dp_s, dp_e = slice_c_fn_prefix(p_csec, "dead_abort_fn_g");
    assert(find_bytes(p_csec[dp_s..dp_e], "gs_abort_msg(") >= 0);
    assert(find_bytes(p_csec[dp_s..dp_e], "GS_UNREACHABLE(") < 0);
    print("T4 PASS: GS_SELECT_F32/F64, if (GS_UNLIKELY(gs_rf)) (catching+uncatching), & B_ABORT GS_UNREACHABLE (+ --contracts-prop)");
}

fn main() {
    test_t1_stdlib_located_and_monoid_4x_ilp();
    test_t2_gs_pure_const_and_fail_closed_guards();
    test_t3_bit_exact_select_f32_f64();
    test_t4_gs_rf_unlikely_and_b_abort_unreachable();
    print("54A-CG-SURGICAL-PERF ALL 4/4 PASS!");
}
