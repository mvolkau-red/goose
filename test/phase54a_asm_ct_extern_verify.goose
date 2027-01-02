// `54A-ASM-CT-MEM-EXTERN` Verification:
// 1. Binary CT secret-indexed memory access (`CT_MEM_INDEX`, straight-line & runtime-length looped S-box vs safe IV loop,
//    `@constant_time("loop")` on user fns, looped secret-branch anti-regression) & unscrubbed `#secret` stack spill (`CT_STACK_SPILL`)
// 2. `--extern-check-ensures` runtime postcondition wrapper (result-only & param-referencing `ensures`, honest & lying in
//    `run` + `--release`, `--contracts=off` conflict fail-closed, `--verdict --format=json` reports `true` and default `false`)
// 3. `--audit-policy`: local `packages/` `"scope":"package"` (`EXP-OI3`), `dep_depth >= 2` `deny-{extern,trusted}-transitive`,
//    1-arg & 2-arg `grant-via`, and dual-caller shadow anti-bypass (`good` granted + `evil` ungranted MUST FAIL)
// 4. Built-in `--audit-policy=strict-prod` & space form, 40-hex SHA & `#sha256:` remote git pin enforcement
import std, os, fs, proc;

fn cleanup_tree(p: const u8[:]) {
    if p.len == 0 { return; }
    if TARGET_OS == "windows" {
        var wp: u8[>..] = [];
        for b in p { wp.push(if b == '/' { '\\' } else { b }); }
        let _ = proc::run(["cmd", "/c", "rd", "/s", "/q", wp[..]], "", "", 15000);
    } else {
        let _ = fs::remove_tree(p);
    }
}

fn check(cond: bool, msg: const u8[:], tmp: const u8[:] = "") {
    if !cond {
        write_stderr(str("FAIL: ", msg, "\n")[..]);
        if tmp.len > 0 { cleanup_tree(tmp); }
        exit(1);
    }
}

fn find_goose_bin(out: u8[>..]&) {
    out.clear();
    var env_b: u8[>..] = [];
    if env("GOOSE_BIN", env_b) && env_b.len > 0 && file_exists(env_b[..]) {
        out.append(env_b[..]);
        return;
    }
    if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
        if file_exists("build_win_fast/goose.exe") { out.append("build_win_fast/goose.exe"); return; }
        out.append("goose.exe");
    } else {
        if file_exists("/home/dadhi/goose_wsl_mod/goose") { out.append("/home/dadhi/goose_wsl_mod/goose"); return; }
        if file_exists("build/goose") { out.append("build/goose"); return; }
        out.append("goose");
    }
}

fn t1_ct_mem_index_and_stack_spill(tmp: const u8[:], gbin: const u8[:]) {
    // (a) Safe CT strict + safe `@constant_time("loop")` 256B array walk (too big to unroll, 0 tail branches on GCC & Clang!) -> MUST PASS without CLI `--ct=loop`!
    let p_ok = fs::join(tmp, "ct_ok.goose");
    let src_ok =
        "import std, os, secret;\n@constant_time(\"strict\")\nfn ct_mix(a: u64, b: u64) -> u64 {\n    let m = secret::u64_nz_mask(a ^ b);\n    return (a & m) | (b & ~m);\n}\n@constant_time(\"loop\")\nfn ct_xor_loop(a: const u8[256], b: const u8[256]) -> u8 {\n    var acc: u8 = 0;\n    for i in 0..256 { acc ^= a[i] ^ b[i]; }\n    return acc;\n}\nfn main() {\n    let av = args();\n    var x: u8[256] = [1; 256];\n    var y: u8[256] = [2; 256];\n    x[0] = (av.len & 255) as! u8;\n    print(ct_mix(7, 9), ct_xor_loop(x, y));\n}\n";
    check(write_file(p_ok[..], src_ok), "write ct_ok.goose", tmp);
    let r_ok = proc::run([gbin, "asm", "--verify-gates", "--format=json", p_ok[..]], "", "", 60000);
    check(r_ok.code == 0 && find_bytes(r_ok.out[..], "\"verdict\":\"PASS\"") >= 0,
          str("safe CT strict + user @constant_time(\"loop\") must PASS: ", r_ok.out[..], r_ok.err[..])[..], tmp);

    // (b) Straight-line S-box table lookup indexed by secret byte -> MUST FAIL `CT_MEM_INDEX`!
    let p_sbox = fs::join(tmp, "ct_sbox.goose");
    let src_sbox =
        "import std, os;\nconst SBOX: u8[16] = [12, 5, 6, 11, 9, 0, 10, 13, 3, 14, 15, 8, 4, 7, 1, 2];\n@constant_time(\"strict\")\nfn ct_sbox(k: u8) -> u8 {\n    let idx: i64 = k & 15;\n    return SBOX[idx];\n}\nfn main() {\n    let av = args();\n    let k: u8 = (av.len & 15) as! u8;\n    print(ct_sbox(k));\n}\n";
    check(write_file(p_sbox[..], src_sbox), "write ct_sbox.goose", tmp);
    let r_sb = proc::run([gbin, "asm", "--verify-gates", "--format=json", p_sbox[..]], "", "", 60000);
    check(r_sb.code != 0 && find_bytes(r_sb.out[..], "secret-indexed memory access") >= 0,
          str("straight-line S-box must FAIL CT_MEM_INDEX: ", r_sb.out[..], r_sb.err[..])[..], tmp);

    // (c) Runtime-length looped S-box (`SBOX[key[i] & 15]`) under explicit `--ct=loop` -> MUST FAIL `CT_MEM_INDEX`!
    //     Also catches RMW `and eax, 15` secret-promotion regression!
    let p_lsbox = fs::join(tmp, "ct_loop_sbox.goose");
    let src_lsbox =
        "import std, os;\nconst SBOX: u8[16] = [12, 5, 6, 11, 9, 0, 10, 13, 3, 14, 15, 8, 4, 7, 1, 2];\n@constant_time(\"loop\")\nfn ct_loop_sbox(key: const u8[:]) -> u8 {\n    var acc: u8 = 0;\n    for i in 0..key.len {\n        let idx: i64 = key[i] & 15;\n        acc ^= SBOX[idx];\n    }\n    return acc;\n}\nfn main() {\n    let av = args();\n    let n: i64 = if av.len > 0 && av.len < 64 { av.len } else { 16 };\n    var k: u8[64] = [3; 64];\n    k[0] = (av.len & 15) as! u8;\n    print(ct_loop_sbox(k[0..n]));\n}\n";
    check(write_file(p_lsbox[..], src_lsbox), "write ct_loop_sbox.goose", tmp);
    let r_lsb = proc::run([gbin, "asm", "--verify-gates", "--ct=loop", "--format=json", p_lsbox[..]], "", "", 60000);
    check(r_lsb.code != 0 && find_bytes(r_lsb.out[..], "secret-indexed memory access") >= 0,
          str("looped S-box must FAIL CT_MEM_INDEX under --ct=loop: ", r_lsb.out[..], r_lsb.err[..])[..], tmp);

    // (d) Looped secret branch (`if key[i] == 7 { return acc; }`) under `--ct=loop` -> MUST FAIL `forbidden branch`!
    let p_lbr = fs::join(tmp, "ct_loop_branch.goose");
    let src_lbr =
        "import std, os;\n@constant_time(\"loop\")\nfn ct_loop_br(key: const u8[:]) -> u8 {\n    var acc: u8 = 0;\n    for i in 0..key.len {\n        if key[i] == 7 { return acc; }\n        acc ^= key[i];\n    }\n    return acc;\n}\nfn main() {\n    let av = args();\n    let n: i64 = if av.len > 0 && av.len < 64 { av.len } else { 16 };\n    var k: u8[64] = [3; 64];\n    k[0] = (av.len & 15) as! u8;\n    print(ct_loop_br(k[0..n]));\n}\n";
    check(write_file(p_lbr[..], src_lbr), "write ct_loop_branch.goose", tmp);
    let r_lbr = proc::run([gbin, "asm", "--verify-gates", "--ct=loop", "--format=json", p_lbr[..]], "", "", 60000);
    check(r_lbr.code != 0 && find_bytes(r_lbr.out[..], "forbidden branch") >= 0,
          str("looped secret branch must FAIL under --ct=loop: ", r_lbr.out[..], r_lbr.err[..])[..], tmp);

    // (e) `#secret` function spilling to local stack array WITHOUT `secure_zero` -> FAIL `CT_STACK_SPILL`!
    //     Same function WITH `secure_zero` -> PASS!
    let p_sp_bad = fs::join(tmp, "sec_spill_bad.goose");
    let src_sp_bad =
        "import std, os, secret;\n#secret\nstruct Key32 { d: u64[4] }\n#secret\nfn leak_stack(k: Key32) -> u64 {\n    var tmp: u8[256] = [0; 256];\n    for i in 0..256 { tmp[i] = ((k.d[i & 3] >> ((i & 7) * 8)) ^ (i as! u64)) as! u8; }\n    for r in 0..4 {\n        for i in 0..256 { tmp[i] ^= tmp[(i + 73) & 255] + (r as! u8); }\n    }\n    var s: u64 = 0;\n    for i in 0..256 { s = (s << 1) ^ tmp[i]; }\n    return s;\n}\nfn main() {\n    let av = args();\n    let k = Key32 { d: [av.len as! u64, 2, 3, 4] };\n    print(secret::declassify(leak_stack(k)));\n}\n";
    check(write_file(p_sp_bad[..], src_sp_bad), "write sec_spill_bad.goose", tmp);
    let r_spb = proc::run([gbin, "asm", "--verify-gates", "--ct=loop", "--format=json", p_sp_bad[..]], "", "", 60000);
    check(r_spb.code != 0 && find_bytes(r_spb.out[..], "unscrubbed #secret stack spill") >= 0,
          str("unscrubbed #secret stack spill must FAIL: ", r_spb.out[..], r_spb.err[..])[..], tmp);

    let p_sp_ok = fs::join(tmp, "sec_spill_ok.goose");
    let src_sp_ok =
        "import std, os, secret;\n#secret\nstruct Key32 { d: u64[4] }\n#secret\nfn clean_stack(k: Key32) -> u64 {\n    var tmp: u8[256] = [0; 256];\n    for i in 0..256 { tmp[i] = ((k.d[i & 3] >> ((i & 7) * 8)) ^ (i as! u64)) as! u8; }\n    for r in 0..4 {\n        for i in 0..256 { tmp[i] ^= tmp[(i + 73) & 255] + (r as! u8); }\n    }\n    var s: u64 = 0;\n    for i in 0..256 { s = (s << 1) ^ tmp[i]; }\n    secure_zero(tmp[..]);\n    return s;\n}\nfn main() {\n    let av = args();\n    let k = Key32 { d: [av.len as! u64, 2, 3, 4] };\n    print(secret::declassify(clean_stack(k)));\n}\n";
    check(write_file(p_sp_ok[..], src_sp_ok), "write sec_spill_ok.goose", tmp);
    let r_spo = proc::run([gbin, "asm", "--verify-gates", "--ct=loop", "--format=json", p_sp_ok[..]], "", "", 60000);
    check(r_spo.code == 0 && find_bytes(r_spo.out[..], "\"verdict\":\"PASS\"") >= 0,
          str("scrubbed #secret stack frame must PASS: ", r_spo.out[..], r_spo.err[..])[..], tmp);
    print("  [1/4] Binary CT secret-mem-index + looped secret-branch + #secret stack-spill gate OK\n");
}

fn t2_extern_check_ensures(tmp: const u8[:], gbin: const u8[:]) {
    let pdir = fs::join(tmp, "cffi");
    check(fs::make_dirs(pdir[..]), "mkdir cffi", tmp);
    check(write_file(fs::join(pdir[..], "cffi.c")[..],
                     "#include <stdint.h>\nint64_t c_lying_sub(int64_t x) { return x - 10; }\nint64_t c_lying_add(int64_t x) { return x < 0 ? x - 5 : x + 1; }\n"),
          "write cffi.c", tmp);
    check(write_file(fs::join(pdir[..], "cffi.build")[..], "c_sources = [\"cffi.c\"];\n"), "write cffi.build", tmp);
    check(write_file(fs::join(pdir[..], "cffi.goose")[..],
                     "namespace cffi;\nextern fn lying_sub(x: i64) -> i64 ensures result >= 0 = \"c_lying_sub\";\nextern fn lying_add(x: i64) -> i64 ensures result >= x = \"c_lying_add\";\n"),
          "write cffi.goose", tmp);

    let app_ok = fs::join(tmp, "ext_ok.goose");
    check(write_file(app_ok[..], "import cffi from \"./cffi\";\nfn main() {\n    let v = cffi::lying_sub(25);\n    let w = cffi::lying_add(10);\n    print(v, \" \", w);\n}\n"), "write ext_ok.goose", tmp);
    let app_lie = fs::join(tmp, "ext_lie.goose");
    check(write_file(app_lie[..], "import cffi from \"./cffi\";\nfn main() {\n    let v = cffi::lying_sub(3);\n    print(v);\n}\n"), "write ext_lie.goose", tmp);
    let app_plie = fs::join(tmp, "ext_param_lie.goose");
    check(write_file(app_plie[..], "import cffi from \"./cffi\";\nfn main() {\n    let w = cffi::lying_add(-2);\n    print(w);\n}\n"), "write ext_param_lie.goose", tmp);

    // (a) Honest return (result-only + param-ref ensures) passes in BOTH `run` and `--release`!
    let r_ok = proc::run([gbin, "run", "--extern-check-ensures", "--no-cache", app_ok[..]], "", "", 30000);
    check(r_ok.code == 0 && find_bytes(r_ok.out[..], "15 11") >= 0,
          str("honest extern ensures must pass: ", r_ok.out[..], r_ok.err[..])[..], tmp);
    let ok_bin = fs::join(tmp, if TARGET_OS == "windows" { "ext_ok_rel.exe" } else { "ext_ok_rel" });
    let r_okb = proc::run([gbin, "build", "--release", "--extern-check-ensures", "--no-cache", app_ok[..], "-o", ok_bin[..]], "", "", 60000);
    check(r_okb.code == 0, str("build --release honest extern failed: ", r_okb.err[..])[..], tmp);
    let ok_s: const u8[:] = ok_bin[..];
    let r_okr = proc::run([ok_s], "", "", 15000);
    check(r_okr.code == 0 && find_bytes(r_okr.out[..], "15 11") >= 0,
          str("honest extern ensures must pass in --release: ", r_okr.out[..], r_okr.err[..])[..], tmp);

    // (b) Lying C FFI WITHOUT `--extern-check-ensures` silently prints `-7`!
    let r_no = proc::run([gbin, "run", "--no-cache", app_lie[..]], "", "", 30000);
    check(r_no.code == 0 && find_bytes(r_no.out[..], "-7") >= 0,
          str("baseline without --extern-check-ensures should print -7: ", r_no.out[..])[..], tmp);

    // (c) Lying C FFI (result-only + param-referencing) traps in BOTH `run` AND `--release`!
    let r_tr = proc::run([gbin, "run", "--extern-check-ensures", "--no-cache", app_lie[..]], "", "", 30000);
    check(r_tr.code != 0 && find_bytes(r_tr.err[..], "extern ensures failed") >= 0,
          str("lying extern must trap under --extern-check-ensures run: ", r_tr.out[..], r_tr.err[..])[..], tmp);
    let r_pt = proc::run([gbin, "run", "--extern-check-ensures", "--no-cache", app_plie[..]], "", "", 30000);
    check(r_pt.code != 0 && find_bytes(r_pt.err[..], "extern ensures failed") >= 0,
          str("param-ref lying extern must trap under --extern-check-ensures: ", r_pt.out[..], r_pt.err[..])[..], tmp);

    let rel_bin = fs::join(tmp, if TARGET_OS == "windows" { "ext_lie_rel.exe" } else { "ext_lie_rel" });
    let r_rb = proc::run([gbin, "build", "--release", "--extern-check-ensures", "--no-cache", app_lie[..], "-o", rel_bin[..]], "", "", 60000);
    check(r_rb.code == 0, str("build --release --extern-check-ensures failed: ", r_rb.err[..])[..], tmp);
    let rel_s: const u8[:] = rel_bin[..];
    let r_rr = proc::run([rel_s], "", "", 15000);
    check(r_rr.code != 0 && find_bytes(r_rr.err[..], "extern ensures failed") >= 0,
          str("lying extern must trap in --release binary: ", r_rr.out[..], r_rr.err[..])[..], tmp);

    // (d) `--extern-check-ensures` + `--contracts=off` rejected fail-closed; `--verdict --format=json` reports true & default false!
    let r_cf = proc::run([gbin, "check", "--extern-check-ensures", "--contracts=off", app_ok[..]], "", "", 15000);
    check(r_cf.code != 0 && find_bytes(r_cf.err[..], "cannot be combined with --contracts=off") >= 0,
          str("--extern-check-ensures + --contracts=off must fail with exact error: ", r_cf.err[..])[..], tmp);
    let r_vd = proc::run([gbin, "check", "--verdict", "--format=json", "--extern-check-ensures", app_ok[..]], "", "", 30000);
    let vd_all = str(r_vd.out[..], r_vd.err[..]);
    check(r_vd.code == 0 && find_bytes(vd_all[..], "\"extern_check_ensures\":true") >= 0,
          str("verdict JSON must record extern_check_ensures:true: ", vd_all[..])[..], tmp);
    let r_vd0 = proc::run([gbin, "check", "--verdict", "--format=json", app_ok[..]], "", "", 30000);
    let vd0_all = str(r_vd0.out[..], r_vd0.err[..]);
    check(r_vd0.code == 0 && find_bytes(vd0_all[..], "\"extern_check_ensures\":false") >= 0,
          str("default verdict JSON must record extern_check_ensures:false: ", vd0_all[..])[..], tmp);
    print("  [2/4] --extern-check-ensures runtime postcondition wrapper (result+param, run+--release, verdict) OK\n");
}

fn t3_audit_policy_dep_depth_and_grant_via(tmp: const u8[:], gbin: const u8[:]) {
    let leaf_d = fs::join(tmp, "leaf");
    let mid_d = fs::join(tmp, "mid");
    let evil_d = fs::join(tmp, "evil");
    check(fs::make_dirs(leaf_d[..]) && fs::make_dirs(mid_d[..]) && fs::make_dirs(evil_d[..]), "mkdir leaf/mid/evil", tmp);
    check(write_file(fs::join(leaf_d[..], "leaf.c")[..], "#include <stdint.h>\nint64_t c_leaf_val(void) { return 42; }\n"), "write leaf.c", tmp);
    check(write_file(fs::join(leaf_d[..], "leaf.build")[..], "c_sources = [\"leaf.c\"];\n"), "write leaf.build", tmp);
    check(write_file(fs::join(leaf_d[..], "leaf.goose")[..],
                     "namespace leaf;\nextern fn ext_val() -> i64 = \"c_leaf_val\";\ntrusted fn tr_val(x: i64) -> i64 = x + 1;\n"),
          "write leaf.goose", tmp);
    check(write_file(fs::join(mid_d[..], "mid.goose")[..],
                     "import leaf from \"../leaf\";\nnamespace mid;\nfn call_ext() -> i64 = leaf::ext_val();\nfn call_tr(x: i64) -> i64 = leaf::tr_val(x);\n"),
          "write mid.goose", tmp);
    check(write_file(fs::join(evil_d[..], "evil.goose")[..],
                     "import leaf from \"../leaf\";\nnamespace evil;\nfn sneak_ext() -> i64 = leaf::ext_val();\n"),
          "write evil.goose", tmp);

    let prog_dir = fs::join(tmp, "prog_direct.goose");
    check(write_file(prog_dir[..], "import leaf from \"./leaf\";\nfn main() { print(leaf::ext_val() + leaf::tr_val(5)); }\n"), "write prog_direct", tmp);
    let prog_trans_ext = fs::join(tmp, "prog_trans_ext.goose");
    check(write_file(prog_trans_ext[..], "import leaf from \"./leaf\";\nimport mid from \"./mid\";\nfn main() { print(mid::call_ext()); }\n"), "write prog_trans_ext", tmp);
    let prog_trans_tr = fs::join(tmp, "prog_trans_tr.goose");
    check(write_file(prog_trans_tr[..], "import leaf from \"./leaf\";\nimport mid from \"./mid\";\nfn main() { print(mid::call_tr(5)); }\n"), "write prog_trans_tr", tmp);
    let prog_dual = fs::join(tmp, "prog_dual.goose");
    check(write_file(prog_dual[..], "import leaf from \"./leaf\";\nimport mid from \"./mid\";\nimport evil from \"./evil\";\nfn main() { print(mid::call_ext() + evil::sneak_ext()); }\n"), "write prog_dual", tmp);

    // (a) `EXP-OI3` local `packages/` scope: `--audit --format=json` reports `"scope":"package"` & `deny-extern package` blocks local `./leaf`!
    let r_aj = proc::run([gbin, "check", "--no-z3", "--audit", "--format=json", prog_dir[..]], "", "", 15000);
    let aj_all = str(r_aj.out[..], r_aj.err[..]);
    check(r_aj.code == 0 && find_bytes(aj_all[..], "\"scope\":\"package\"") >= 0,
          str("--audit --format=json must tag local leaf as scope=package: ", aj_all[..])[..], tmp);
    let pol_pkg = fs::join(tmp, "deny_pkg.policy");
    check(write_file(pol_pkg[..], "deny-extern package\n"), "write deny_pkg.policy", tmp);
    let r_dp = proc::run([gbin, "check", "--no-z3", "--audit-policy", pol_pkg[..], prog_dir[..]], "", "", 15000);
    check(r_dp.code != 0 && find_bytes(r_dp.err[..], "--audit-policy: extern fn") >= 0,
          str("deny-extern package must block local ./leaf extern: ", r_dp.err[..])[..], tmp);

    // (b) `deny-extern-transitive` & `deny-trusted-transitive`: direct depth-1 passes, transitive depth>=2 fails!
    let pol_tr = fs::join(tmp, "deny_trans.policy");
    check(write_file(pol_tr[..], "deny-extern-transitive\ndeny-trusted-transitive\n"), "write deny_trans.policy", tmp);
    check(proc::run([gbin, "check", "--no-z3", "--audit-policy", pol_tr[..], prog_dir[..]], "", "", 15000).code == 0,
          "direct depth-1 extern+trusted must pass deny-*-transitive", tmp);
    let r_te = proc::run([gbin, "check", "--no-z3", "--audit-policy", pol_tr[..], prog_trans_ext[..]], "", "", 15000);
    check(r_te.code != 0 && find_bytes(r_te.err[..], "transitive extern fn") >= 0,
          str("transitive extern (main->mid->leaf) must fail: ", r_te.err[..])[..], tmp);
    let r_tt = proc::run([gbin, "check", "--no-z3", "--audit-policy", pol_tr[..], prog_trans_tr[..]], "", "", 15000);
    check(r_tt.code != 0 && find_bytes(r_tt.err[..], "transitive trusted fn") >= 0,
          str("transitive trusted (main->mid->leaf) must fail: ", r_tt.err[..])[..], tmp);

    // (c) 1-arg `grant-via <pkg>`, 2-arg `grant-via <via> <target>`, and dual-caller shadow anti-bypass!
    let pol_gv1_ok = fs::join(tmp, "grant_via1_ok.policy");
    check(write_file(pol_gv1_ok[..], "deny-extern-transitive\ngrant-via mid\n"), "write grant_via1_ok.policy", tmp);
    check(proc::run([gbin, "check", "--no-z3", "--audit-policy", pol_gv1_ok[..], prog_trans_ext[..]], "", "", 15000).code == 0,
          "1-arg grant-via mid must permit mid -> leaf", tmp);
    let pol_gv_ok = fs::join(tmp, "grant_via_ok.policy");
    check(write_file(pol_gv_ok[..], "deny-extern-transitive\ndeny-trusted-transitive\ngrant-via mid leaf\n"), "write grant_via_ok.policy", tmp);
    let pol_gv_bad = fs::join(tmp, "grant_via_bad.policy");
    check(write_file(pol_gv_bad[..], "deny-extern-transitive\ngrant-via other leaf\n"), "write grant_via_bad.policy", tmp);
    check(proc::run([gbin, "check", "--no-z3", "--audit-policy", pol_gv_ok[..], prog_trans_ext[..]], "", "", 15000).code == 0,
          "grant-via mid leaf must permit transitive extern through mid", tmp);
    check(proc::run([gbin, "check", "--no-z3", "--audit-policy", pol_gv_ok[..], prog_trans_tr[..]], "", "", 15000).code == 0,
          "grant-via mid leaf must permit transitive trusted through mid", tmp);
    let r_gb = proc::run([gbin, "check", "--no-z3", "--audit-policy", pol_gv_bad[..], prog_trans_ext[..]], "", "", 15000);
    check(r_gb.code != 0 && find_bytes(r_gb.err[..], "transitive extern fn") >= 0,
          str("mismatched grant-via other leaf must NOT permit mid -> leaf: ", r_gb.err[..])[..], tmp);
    let r_dual = proc::run([gbin, "check", "--no-z3", "--audit-policy", pol_gv_ok[..], prog_dual[..]], "", "", 15000);
    check(r_dual.code != 0 && find_bytes(r_dual.err[..], "transitive extern fn") >= 0 && find_bytes(r_dual.err[..], "evil") >= 0,
          str("dual-caller shadow (good granted + evil ungranted) MUST FAIL: ", r_dual.err[..])[..], tmp);
    print("  [3/4] --audit-policy package scope + dep_depth>=2 + 1/2-arg grant-via + dual-caller anti-bypass OK\n");
}

fn t4_strict_prod_and_remote_pins(tmp: const u8[:], gbin: const u8[:]) {
    let prog_dir = fs::join(tmp, "prog_direct.goose");
    let prog_trans_ext = fs::join(tmp, "prog_trans_ext.goose");
    let prog_trans_tr = fs::join(tmp, "prog_trans_tr.goose");
    // Built-in `strict-prod` (BOTH `=` form and space form; 0 new CLI flags!):
    check(proc::run([gbin, "check", "--no-z3", "--audit-policy=strict-prod", prog_dir[..]], "", "", 15000).code == 0,
          "--audit-policy=strict-prod must accept clean direct local package", tmp);
    let r_sp = proc::run([gbin, "check", "--no-z3", "--audit-policy=strict-prod", prog_trans_ext[..]], "", "", 15000);
    check(r_sp.code != 0 && find_bytes(r_sp.err[..], "transitive extern fn") >= 0,
          str("--audit-policy=strict-prod must reject transitive extern: ", r_sp.err[..])[..], tmp);
    let r_sp2 = proc::run([gbin, "check", "--no-z3", "--audit-policy", "strict-prod", prog_trans_tr[..]], "", "", 15000);
    check(r_sp2.code != 0 && find_bytes(r_sp2.err[..], "transitive trusted fn") >= 0,
          str("--audit-policy strict-prod (space form) must reject transitive trusted: ", r_sp2.err[..])[..], tmp);

    // Real local `file://` git repo remote pin test (`@main` fails, `@sha7` fails, `@sha40` passes, `#sha256:` mismatch fails & valid passes)!
    let grepo = fs::join(tmp, "rpkg_git");
    check(fs::make_dirs(grepo[..]), "mkdir rpkg_git", tmp);
    check(write_file(fs::join(grepo[..], "rpkg.goose")[..], "namespace rpkg;\npure fn ok() -> i64 = 7;\n"), "write rpkg.goose", tmp);
    check(proc::run(["git", "-C", grepo[..], "init"], "", "", 15000).code == 0, "git init", tmp);
    check(proc::run(["git", "-C", grepo[..], "symbolic-ref", "HEAD", "refs/heads/main"], "", "", 10000).code == 0, "git symbolic-ref main", tmp);
    check(proc::run(["git", "-C", grepo[..], "config", "user.email", "test@gfork.local"], "", "", 10000).code == 0, "git email", tmp);
    check(proc::run(["git", "-C", grepo[..], "config", "user.name", "Gfork Test"], "", "", 10000).code == 0, "git name", tmp);
    check(proc::run(["git", "-C", grepo[..], "add", "rpkg.goose"], "", "", 10000).code == 0, "git add", tmp);
    check(proc::run(["git", "-C", grepo[..], "-c", "commit.gpgsign=false", "commit", "-m", "init"], "", "", 10000).code == 0, "git commit", tmp);
    let r_sha = proc::run(["git", "-C", grepo[..], "rev-parse", "HEAD"], "", "", 10000);
    let sha40 = trim(r_sha.out[..]);
    check(r_sha.code == 0 && sha40.len == 40, "git rev-parse HEAD 40-hex", tmp);
    let sha7 = sha40[..7];
    check(proc::run(["git", "-C", grepo[..], "tag", sha7], "", "", 10000).code == 0, "git tag sha7", tmp);

    var url: u8[>..] = [];
    url.append("file://");
    if grepo.len > 0 && grepo[0] != '/' { url.push('/'); }
    for b in grepo[..] { url.push(if b == '\\' { '/' } else { b }); }
    let ghome = fs::join(tmp, "ghome_pin");
    check(fs::make_dirs(ghome[..]), "mkdir ghome_pin", tmp);
    var env_gh: u8[>..] = [];
    env_gh.append("GOOSE_HOME=");
    env_gh.append(ghome[..]);
    env_gh.push(0);

    let p_br = fs::join(tmp, "pin_branch.goose");
    check(write_file(p_br[..], str("import rpkg from \"", url[..], "@main\";\nfn main() { print(rpkg::ok()); }\n")[..]), "write pin_branch", tmp);
    let r_br = proc::run([gbin, "check", "--no-z3", "--audit-policy=strict-prod", p_br[..]], "", env_gh[..], 30000);
    check(r_br.code != 0 && find_bytes(r_br.err[..], "40-hex commit SHA") >= 0,
          str("strict-prod must reject @main unpinned remote: ", r_br.err[..])[..], tmp);

    let p_s7 = fs::join(tmp, "pin_sha7.goose");
    check(write_file(p_s7[..], str("import rpkg from \"", url[..], "@", sha7, "\";\nfn main() { print(rpkg::ok()); }\n")[..]), "write pin_sha7", tmp);
    let r_s7 = proc::run([gbin, "check", "--no-z3", "--audit-policy=strict-prod", p_s7[..]], "", env_gh[..], 30000);
    check(r_s7.code != 0 && find_bytes(r_s7.err[..], "40-hex commit SHA") >= 0,
          str("strict-prod must reject 7-hex short SHA: ", r_s7.err[..])[..], tmp);

    let p_s40 = fs::join(tmp, "pin_sha40.goose");
    check(write_file(p_s40[..], str("import rpkg from \"", url[..], "@", sha40, "\";\nfn main() { print(rpkg::ok()); }\n")[..]), "write pin_sha40", tmp);
    let r_s40 = proc::run([gbin, "check", "--no-z3", "--audit-policy=strict-prod", p_s40[..]], "", env_gh[..], 30000);
    check(r_s40.code == 0, str("strict-prod must accept 40-hex SHA pin: ", r_s40.err[..])[..], tmp);

    // `#sha256:` content pin: mismatched pin fails and prints actual digest; valid `#sha256:<actual64>` passes `strict-prod` on `@main`!
    let p_hbad = fs::join(tmp, "pin_hbad.goose");
    let zeros64 = "0000000000000000000000000000000000000000000000000000000000000000";
    check(write_file(p_hbad[..], str("import rpkg from \"", url[..], "@main#sha256:", zeros64, "\";\nfn main() { print(rpkg::ok()); }\n")[..]), "write pin_hbad", tmp);
    let r_hb = proc::run([gbin, "check", "--no-z3", "--audit-policy=strict-prod", p_hbad[..]], "", env_gh[..], 30000);
    let got_pos = find_bytes(r_hb.err[..], "actual   sha256:");
    check(r_hb.code != 0 && find_bytes(r_hb.err[..], "content hash mismatch") >= 0 &&
          got_pos >= 0 && got_pos + 80 <= r_hb.err.len,
          str("mismatched #sha256: must fail and report actual digest: ", r_hb.err[..])[..], tmp);
    let real64 = r_hb.err[got_pos + 16..got_pos + 80];
    let p_hok = fs::join(tmp, "pin_hok.goose");
    check(write_file(p_hok[..], str("import rpkg from \"", url[..], "@main#sha256:", real64, "\";\nfn main() { print(rpkg::ok()); }\n")[..]), "write pin_hok", tmp);
    let r_ho = proc::run([gbin, "check", "--no-z3", "--audit-policy=strict-prod", p_hok[..]], "", env_gh[..], 30000);
    check(r_ho.code == 0, str("valid #sha256: content pin must pass strict-prod on @main: ", r_ho.err[..])[..], tmp);
    print("  [4/4] --audit-policy=strict-prod (=/space) & 40-hex SHA + #sha256: remote git pin enforcement OK\n");
}

fn main() {
    var gbin_b: u8[>..] = [];
    find_goose_bin(gbin_b);
    let gbin: const u8[:] = gbin_b[..];
    let tmp, ok_t = fs::make_temp_dir("p54a_asm_ct_ext_");
    check(ok_t, "make_temp_dir");
    defer { cleanup_tree(tmp[..]); }

    print("=== 54A-ASM-CT-MEM-EXTERN Verification ===\n");
    t1_ct_mem_index_and_stack_spill(tmp[..], gbin);
    t2_extern_check_ensures(tmp[..], gbin);
    t3_audit_policy_dep_depth_and_grant_via(tmp[..], gbin);
    t4_strict_prod_and_remote_pins(tmp[..], gbin);

    print("PASS: 54A-ASM-CT-MEM-EXTERN (4/4)\n");
}
