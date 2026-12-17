// Stage 38A Wave 2 Verification Suite:
//   1. BCE Dual-Farkas Proof Certificates (`shortest_path` & `neg_cycle`) + `tools/verify_claims.goose`
//   2. Adversarial tampered BCE & Z3 proof certificates REJECTED by `tools/verify_claims.goose`
//   3. Unified `@law` Dispatcher (`idempotent`, `roundtrip`, `equiv`, `conservation`, `commutative`, `associative`, 96-step shrink)
//   4. Z3 `--tla-prove`: `init_unsat_core`, `tautologies`, `TypeOK`-subsumption, `z3_unbounded:true`
//   5. TLA+ O(1) `state_post_fault` post-fault recovery `@sometimes` audit (`fault_actions`, `post_fault_states`, `post_fault_unreached_sometimes`)

import std, os, fs, proc, test;

fn find_goose(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    if env("GOOSE_EXE", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    #if TARGET_OS == "windows" { out.append("build_win/goose.exe"); }
    else { out.append("build/goose"); }
}

fn bin_ext() -> const u8[:] {
    #if TARGET_OS == "windows" { return ".exe"; }
    return "";
}

fn main() {
    var goose: u8[>..] = [];
    find_goose(goose);
    let g_s: const u8[:] = goose[..];

    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var wdir: u8[>..] = [];
    fs::join(wdir, td, str("goose_p38a_w2_", pid()));
    let _ = fs::remove_tree(wdir);
    assert(fs::make_dirs(wdir));
    defer { let _ = fs::remove_tree(wdir); }

    var t = test::begin(20261218);

    // Build `tools/verify_claims.goose` once!
    var vc_bin: u8[>..] = [];
    fs::join(vc_bin, wdir, str("verify_claims", bin_ext()));
    var bo: u8[>..] = []; var be: u8[>..] = [];
    let brc = proc::run_args([g_s, "build", "--fast", "tools/verify_claims.goose", "-o", vc_bin[..]], bo, be);
    test::check(t, "0_build_verify_claims", brc == 0, be[..]);
    if brc != 0 { let _ = fs::remove_tree(wdir); exit(1); }
    let vc_s: const u8[:] = vc_bin[..];

    // ---- 1. Live BCE Dual-Farkas (shortest_path + neg_cycle) + Z3 claims verified by verify_claims ----
    {
        let p = fs::join(wdir, "bce_claims_prog.goose");
        assert(write_file(p[..], """
import std, os;
fn sum_slice(xs: const i64[:], x: i64, y: i64, z: i64) -> i64 {
    var s: i64 = 0;
    for i in 0..xs.len {
        s += xs[i];
    }
    if xs.len >= 4 {
        let sub = xs[1..3];
        s += sub[0];
    }
    // 3-variable transitive cycle `x > y > z > x` reachable from `Zero()` triggers live `neg_cycle` Farkas witness in BCE!
    if x >= 0 {
        if x > y {
            if y > z {
                if z > x {
                    s += xs[x];
                }
            }
        }
    }
    return s;
}
fn add_pos(x: i64) -> i64 requires x > 0 && x < 1000 ensures result > x {
    return x + 1;
}
fn main() {
    var a: i64[>..] = [1, 2, 3, 4, 5];
    let n = args().len;
    if n > 0 && n < 1000 { print(sum_slice(a[..], n, (n * 3) % 7, (n * 5) % 11), add_pos(n)); }
}
"""));
        var vo: u8[>..] = []; var ve: u8[>..] = [];
        let vrc = proc::run_args([g_s, "check", "--verdict=claims", "--format=json", p[..]], vo, ve);
        var manifest: u8[>..] = [];
        manifest.append(vo[..]); manifest.append(ve[..]);
        let mp = fs::join(wdir, "manifest.json");
        assert(write_file(mp[..], manifest[..]));
        var co: u8[>..] = []; var ce: u8[>..] = [];
        let crc = proc::run_args([vc_s, mp[..], "--json"], co, ce);
        let ok1 = vrc == 0 && crc == 0 &&
                  test::contains(manifest[..], "\"shortest_path\"") &&
                  test::contains(manifest[..], "\"neg_cycle\"") &&
                  test::contains(co[..], "\"ok\":true") &&
                  !test::contains(co[..], "\"bce_claims\":0") &&
                  !test::contains(co[..], "\"bce_cycles\":0") &&
                  !test::contains(co[..], "\"z3_claims\":0");
        test::check(t, "1_live_bce_farkas_and_z3_claims_verified", ok1,
                    str("vrc=", vrc, " crc=", crc, " co=", co[..], " ce=", ce[..])[..]);
    }

    // ---- 2. Adversarial tampered certificates MUST FAIL verify_claims ----
    {
        // 2a: shortest_path sum > bound
        let bad1 = fs::join(wdir, "bad_sp.json");
        assert(write_file(bad1[..], "{\"verdict\":\"PASS\",\"claims\":{\"z3\":[],\"bce\":[{\"kind\":\"index\",\"fn\":\"f\",\"file\":\"a.goose\",\"line\":1,\"col\":1,\"subproofs\":[{\"kind\":\"shortest_path\",\"src\":0,\"dst\":1,\"bound\":3,\"edges\":[[0,2,2],[2,1,5]]}]}]}}"));
        var o1: u8[>..] = []; var e1: u8[>..] = [];
        let r1 = proc::run_args([vc_s, bad1[..]], o1, e1);

        // 2b: neg_cycle with non-negative sum (>= 0)
        let bad2 = fs::join(wdir, "bad_nc.json");
        assert(write_file(bad2[..], "{\"verdict\":\"PASS\",\"claims\":{\"z3\":[],\"bce\":[{\"kind\":\"index\",\"fn\":\"f\",\"file\":\"a.goose\",\"line\":1,\"col\":1,\"subproofs\":[{\"kind\":\"neg_cycle\",\"src\":0,\"dst\":1,\"bound\":0,\"edges\":[[0,1,2],[1,0,-2]]}]}]}}"));
        var o2: u8[>..] = []; var e2: u8[>..] = [];
        let r2 = proc::run_args([vc_s, bad2[..]], o2, e2);

        // 2c: "index" with only 1 subproof MUST FAIL arity check (requires >= 2)!
        let good_nc = fs::join(wdir, "good_nc.json");
        assert(write_file(good_nc[..], "{\"verdict\":\"PASS\",\"claims\":{\"z3\":[],\"bce\":[{\"kind\":\"index\",\"fn\":\"f\",\"file\":\"a.goose\",\"line\":1,\"col\":1,\"subproofs\":[{\"kind\":\"neg_cycle\",\"src\":0,\"dst\":1,\"bound\":0,\"edges\":[[0,1,2],[1,0,-3]]}]}]}}"));
        var o3: u8[>..] = []; var e3: u8[>..] = [];
        let r3 = proc::run_args([vc_s, good_nc[..]], o3, e3);

        // 2d: Z3 claim with out-of-range premise index MUST FAIL!
        let bad4 = fs::join(wdir, "bad_z3.json");
        assert(write_file(bad4[..], "{\"verdict\":\"PASS\",\"claims\":{\"z3\":[{\"kind\":\"ensures\",\"file\":\"a.goose\",\"line\":1,\"pc_total\":1,\"smt_hash\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\",\"core\":[-1,5]}],\"bce\":[]}}"));
        var o4: u8[>..] = []; var e4: u8[>..] = [];
        let r4 = proc::run_args([vc_s, bad4[..]], o4, e4);

        // 2e: verdict:"FAIL" MUST FAIL even if claims are valid!
        let bad5 = fs::join(wdir, "bad_verdict.json");
        assert(write_file(bad5[..], "{\"verdict\":\"FAIL\",\"claims\":{\"z3\":[],\"bce\":[]}}"));
        var o5: u8[>..] = []; var e5: u8[>..] = [];
        let r5 = proc::run_args([vc_s, bad5[..]], o5, e5);

        // 2f: cond_proved on "index" claim MUST FAIL!
        let bad6 = fs::join(wdir, "bad_cond.json");
        assert(write_file(bad6[..], "{\"verdict\":\"PASS\",\"claims\":{\"z3\":[],\"bce\":[{\"kind\":\"index\",\"fn\":\"f\",\"file\":\"a.goose\",\"line\":1,\"col\":1,\"subproofs\":[{\"kind\":\"cond_proved\"},{\"kind\":\"cond_proved\"}]}]}}"));
        var o6: u8[>..] = []; var e6: u8[>..] = [];
        let r6 = proc::run_args([vc_s, bad6[..]], o6, e6);

        // 2g: valid neg_cycle requires >=2 subproofs for "index"
        assert(write_file(good_nc[..], "{\"verdict\":\"PASS\",\"claims\":{\"z3\":[],\"bce\":[{\"kind\":\"pop\",\"fn\":\"f\",\"file\":\"a.goose\",\"line\":1,\"col\":1,\"subproofs\":[{\"kind\":\"neg_cycle\",\"src\":0,\"dst\":1,\"bound\":0,\"edges\":[[0,1,2],[1,0,-3]]}]}]}}"));
        o3.clear(); e3.clear();
        let r3b = proc::run_args([vc_s, good_nc[..]], o3, e3);

        test::check(t, "2_adversarial_tampered_claims_rejected_and_valid_neg_cycle_accepted",
                    r1 != 0 && r2 != 0 && r3 != 0 && r3b == 0 && r4 != 0 && r5 != 0 && r6 != 0,
                    str("r1=", r1, " r2=", r2, " r3=", r3, " r3b=", r3b, " r4=", r4, " r5=", r5, " r6=", r6)[..]);
    }

    // ---- 3. Unified `@law` Dispatcher (Z3-proved laws + broken law caught + 96-step shrink) ----
    {
        let p_law = fs::join(wdir, "law_ok.goose");
        assert(write_file(p_law[..], """
import std, law;
#import law;

@law::idempotent
pure fn clamp_u8(x: i64) -> i64 {
    if x < 0 { return 0; }
    if x > 255 { return 255; }
    return x;
}

pure fn dec_xor(x: u64) -> u64 { return x ^ 0x5A5A5A5A; }

@law::roundtrip("dec_xor")
pure fn enc_xor(x: u64) -> u64 { return x ^ 0x5A5A5A5A; }

pure fn slow_dbl(x: u32) -> u32 { return x + x; }

@law::equiv("slow_dbl")
pure fn fast_dbl(x: u32) -> u32 { return x << 1; }

@law::commutative
pure fn bit_mix(a: u32, b: u32) -> u32 { return (a ^ b) + (a & b); }

@law::associative
pure fn bit_xor(a: u32, b: u32) -> u32 { return a ^ b; }

pure fn parity_bit(x: u32) -> u32 { return x & 1; }

@law::conservation("parity_bit")
pure fn add_two(x: u32) -> u32 { return x + 2; }

#insert #run law::emit_proofs();

fn main() {
    assert(LAW_Z3_PROOFS == 6);
    let shrunk1 = law::shrink_i64(1000) { x => x < 350 };
    assert(shrunk1 == 350);
    let shrunk2 = law::shrink_i64(-100000) { x => x > -17 };
    assert(shrunk2 == -17);
    print("LAW_OK:", LAW_Z3_PROOFS, ":", shrunk1, ":", shrunk2);
}
"""));
        var lo: u8[>..] = []; var le: u8[>..] = [];
        let lrc = proc::run_args([g_s, "check", "--verdict", "--format=json", p_law[..]], lo, le);
        var lall: u8[>..] = []; lall.append(lo[..]); lall.append(le[..]);
        var ro: u8[>..] = []; var re: u8[>..] = [];
        let rrc = proc::run_args([g_s, "run", "--no-cache", p_law[..]], ro, re);

        // Broken `@law::idempotent` MUST FAIL `--verdict`!
        let p_bad_law = fs::join(wdir, "law_bad.goose");
        assert(write_file(p_bad_law[..], """
import std, law;
#import law;
@law::idempotent
pure fn not_idem(x: u32) -> u32 { return x + 1; }
#insert #run law::emit_proofs();
fn main() {}
"""));
        var blo: u8[>..] = []; var ble: u8[>..] = [];
        let blrc = proc::run_args([g_s, "check", "--verdict", "--format=json", p_bad_law[..]], blo, ble);

        test::check(t, "3_unified_law_dispatcher_z3_and_shrink",
                    lrc == 0 && test::contains(lall[..], "\"verdict\":\"PASS\"") &&
                    rrc == 0 && test::contains(ro[..], "LAW_OK:6:350:-17") && blrc != 0,
                    str("lrc=", lrc, " rrc=", rrc, " blrc=", blrc, " ro=", ro[..], " lall=", lall[..])[..]);
    }

    // ---- 4. Z3 `--tla-prove` init_unsat_core + tautology + TypeOK-subsumption ----
    {
        // 4a: Tautology & TypeOK subsumption
        let smt_sub = fs::join(wdir, "tla_sub.smt2");
        assert(write_file(smt_sub[..], """
; tla2goose-prove spec=SubTest
; var x Int
; inv 0 TypeOK
; inv 1 Taut
; inv 2 SubByTypeOK
(define-fun __init ((x Int)) Bool (= x 0))
(define-fun __next ((x Int) (x_n Int)) Bool (and (>= x 0) (= x_n (+ x 1))))
(define-fun __inv_0 ((x Int)) Bool (>= x 0))
(define-fun __inv_1 ((x Int)) Bool (or (>= x 0) (< x 0)))
(define-fun __inv_2 ((x Int)) Bool (>= x (- 5)))
"""));
        var to1: u8[>..] = []; var te1: u8[>..] = [];
        let trc1 = proc::run_args([g_s, "--tla-prove", smt_sub[..], "--format=json"], to1, te1);

        // 4b: Unsat Init -> minimal init_unsat_core!
        let smt_uc = fs::join(wdir, "tla_uc.smt2");
        assert(write_file(smt_uc[..], """
; tla2goose-prove spec=UnsatInit
; var x Int
; var y Int
; inv 0 Safe
(define-fun __init ((x Int) (y Int)) Bool (and (= x 1) (= y 5) (= x 2)))
(define-fun __next ((x Int) (y Int) (x_n Int) (y_n Int)) Bool (and (= x_n x) (= y_n y)))
(define-fun __inv_0 ((x Int) (y Int)) Bool (>= x 0))
"""));
        var to2: u8[>..] = []; var te2: u8[>..] = [];
        let trc2 = proc::run_args([g_s, "--tla-prove", smt_uc[..], "--format=json"], to2, te2);

        let ok4 = trc1 == 0 &&
                  test::contains(to1[..], "\"z3_unbounded\":true") &&
                  test::contains(to1[..], "\"tautologies\":[\"Taut\"]") &&
                  test::contains(to1[..], "\"inv\":\"SubByTypeOK\",\"by\":\"TypeOK\"") &&
                  trc2 == 0 &&
                  test::contains(to2[..], "\"init_unsat_core\":[0,2]");
        test::check(t, "4_z3_tla_prove_tautology_subsumption_and_init_unsat_core", ok4,
                    str("to1=", to1[..], " to2=", to2[..])[..]);
    }

    // ---- 5. TLA+ O(1) `state_post_fault` post-fault recovery `@sometimes` ----
    {
        var tlc_bin: u8[>..] = [];
        fs::join(tlc_bin, wdir, str("tlc_38a", bin_ext()));
        var tbo: u8[>..] = []; var tbe: u8[>..] = [];
        let tbrc = proc::run_args([g_s, "build", "--fast", "tools/tla/tlc.goose", "-o", tlc_bin[..]], tbo, tbe);
        test::check(t, "5a_build_tlc_38a", tbrc == 0, tbe[..]);
        if tbrc == 0 {
            let tlc_s: const u8[:] = tlc_bin[..];
            let sp_unrec = fs::join(wdir, "FaultUnrec.tla");
            assert(write_file(sp_unrec[..], """
---- MODULE FaultUnrec ----
VARIABLE s
Init == s = 0
Work == s = 0 /\ s' = 1
FaultCrash == s = 1 /\ s' = 2
Next == Work \/ FaultCrash
\* @sometimes
Healthy == s = 1
====
"""));
            let cfg_unrec = fs::join(wdir, "FaultUnrec.cfg");
            assert(write_file(cfg_unrec[..], "INIT Init\nNEXT Next\nCHECK_DEADLOCK FALSE\n"));
            var ao1: u8[>..] = []; var ae1: u8[>..] = [];
            let arc1 = proc::run_args([tlc_s, "--audit-json", sp_unrec[..], cfg_unrec[..]], ao1, ae1);

            let sp_rec = fs::join(wdir, "FaultRec.tla");
            assert(write_file(sp_rec[..], """
---- MODULE FaultRec ----
VARIABLE s
Init == s = 0
Work == s = 0 /\ s' = 1
FaultCrash == s = 1 /\ s' = 2
Recover == s = 2 /\ s' = 1
Next == Work \/ FaultCrash \/ Recover
\* @sometimes
Healthy == s = 1
====
"""));
            let cfg_rec = fs::join(wdir, "FaultRec.cfg");
            assert(write_file(cfg_rec[..], "INIT Init\nNEXT Next\nCHECK_DEADLOCK FALSE\n"));
            var ao2: u8[>..] = []; var ae2: u8[>..] = [];
            let arc2 = proc::run_args([tlc_s, "--audit-json", sp_rec[..], cfg_rec[..]], ao2, ae2);

            let ok5 = arc1 == 0 &&
                      test::contains(ao1[..], "\"fault_actions\":[\"FaultCrash\"]") &&
                      test::contains(ao1[..], "\"post_fault_unreached_sometimes\":[\"Healthy\"]") &&
                      arc2 == 0 &&
                      test::contains(ao2[..], "\"post_fault_unreached_sometimes\":[]");
            test::check(t, "5b_tla_state_post_fault_recovery_sometimes", ok5,
                        str("ao1=", ao1[..], " ao2=", ao2[..])[..]);
        }
        // 5c: Compile-check `packages/gfork_tla/cli.goose` (exercises `packages/gfork_tla/audit.goose`!)
        var gao: u8[>..] = []; var gae: u8[>..] = [];
        let garc = proc::run_args([g_s, "check", "packages/gfork_tla/cli.goose"], gao, gae);
        test::check(t, "5c_check_gfork_tla_audit_package", garc == 0, gae[..]);
    }

    let rc = test::finish(t, "phase38a_wave2_verify");
    let _ = fs::remove_tree(wdir);
    if rc != 0 { exit(rc); }
}
