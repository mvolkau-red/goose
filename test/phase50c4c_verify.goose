// Stage 50C Wave 50C-4c Verification Suite (`test/phase50c4c_verify.goose`):
// Covers CP-177 (Hillel/Helwer `\EE`, `-+->`, Monotonic/Ordinal, Sym+Liveness, `--lift-sm`),
// CP-187b (Tier-3 Semantic Anti-Slop `U12-U15`, Certified `gfork_sm` dense matrix, `ExactStateSet`
// arbitrary-N `V_n || V_{n+1}` refinement, Neuro-Symbolic `Decision<T>` + `gfork_prism` IMDP),
// CP-181 (pure-Goose `tar_util` ustar), and 15+2 (`17/17`) `goose tla --self-test`.
import std, os, blake3;
import gfork_tla;
import gfork_sm;
import gfork_prism;
import tar_util from "../tools";

fn test_1_tla_17_self_test() -> bool {
    var msg: u8[>..] = [];
    let ok = gfork_tla::run_tla_17_self_test(msg);
    if !ok { print(msg); }
    return ok;
}

fn test_2_certified_gfork_sm_and_imdp() -> bool {
    // 2a. BFS dense transition matrix populator (`<1 ns` L1D legality table, `-1` = dead/illegal)
    let src_ph: i64[3] = [0, 1, 2];
    let cmds:   i64[3] = [0, 1, 2];
    let dst_ph: i64[3] = [1, 2, 0];
    var mat: i16[>..] = [];
    let live = sm::sm_populate_dense_matrix(3, 3, src_ph[..], cmds[..], dst_ph[..], mat);
    if live != 3 || mat[0] != 1 || mat[1] != -1 || mat[4] != 2 || mat[8] != 0 { return false; }

    // 2b. Arbitrary-N `V_n || V_{n+1}` refinement over `spec::ExactStateSet` (`N = 9` > legacy 6 cap!)
    let good_cfg = sm::MixedVerBfsConfig {
        n_replicas: 9,
        has_version_fence: true,
        fence_require_all: true,
        fence_blocks_rollback: true,
        has_irreversible_v2: true,
        has_breaking_wire: false,
    };
    let cert = sm::verify_mixed_version_refinement(good_cfg);
    if !cert.safe || cert.states_visited < 16 || cert.violation_code != sm::MV_VIOL_NONE { return false; }
    var nz = false;
    for b in cert.receipt_blake3 { if b != 0 { nz = true; break; } }
    if !nz { return false; }

    // Planted broken fence (`fence_require_all: false`) MUST fail closed!
    var bad_cfg = good_cfg;
    bad_cfg.fence_require_all = false;
    let bcert = sm::verify_mixed_version_refinement(bad_cfg);
    if bcert.safe || bcert.violation_code != sm::MV_VIOL_PREMATURE_FENCE { return false; }

    // 2c. Neuro-Symbolic `Decision<i64>` paired with Certified Outward-Rounded `gfork_prism` IMDP!
    var m = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m, 3, 1);
    gfork_prism::mdp_begin_state(m);
    let dsts0: u32[2] = [1, 2];
    let plo0:  f64[2] = [0.95, 0.01];
    let phi0:  f64[2] = [0.99, 0.05];
    gfork_prism::mdp_add_choice_imdp(m, 0, dsts0[..], plo0[..], phi0[..]);
    gfork_prism::mdp_begin_state(m);
    let dsts1: u32[1] = [1]; let p1: f64[1] = [1.0];
    gfork_prism::mdp_add_choice_imdp(m, 0, dsts1[..], p1[..], p1[..]);
    gfork_prism::mdp_begin_state(m);
    let dsts2: u32[1] = [2];
    gfork_prism::mdp_add_choice_imdp(m, 0, dsts2[..], p1[..], p1[..]);
    gfork_prism::mdp_finalize(m);
    let tgts: u8[3] = [0, 1, 0];
    let pres = gfork_prism::prism_reach(m, tgts[..], gfork_prism::PrismMode.PminPess);
    if !pres.ovi_certified { return false; }
    let d_ok = sm::decide_certified(42, true, pres.p_lo, pres.p_hi, 0.90);
    let d_lo = sm::decide_certified(42, true, pres.p_lo, pres.p_hi, 0.99);
    let d_sf = sm::decide_certified(42, false, pres.p_lo, pres.p_hi, 0.90);
    if d_ok.kind != sm::DecisionKind.Accept || d_ok.value != 42 { return false; }
    if d_lo.kind != sm::DecisionKind.Abstain || d_lo.reason != 2 { return false; }
    if d_sf.kind != sm::DecisionKind.Abstain || d_sf.reason != 1 { return false; }
    return true;
}

fn test_3_tar_util_ustar() -> bool {
    var arc: u8[>..] = [];
    if !tar_util::tar_append_file(arc, "spec/a.tla", "---- MODULE a ----\n====\n") { return false; }
    if !tar_util::tar_append_file(arc, "spec/b.cfg", "SPECIFICATION Spec\n") { return false; }
    tar_util::tar_finish(arc);
    var ents: tar_util::TarEntry[>..] = [];
    if !tar_util::tar_list_entries(arc[..], ents) || ents.len != 2 { return false; }
    let n0 = arc[ents[0].name_off..ents[0].name_off + ents[0].name_len];
    let d0 = arc[ents[0].data_off..ents[0].data_off + ents[0].data_len];
    let n1 = arc[ents[1].name_off..ents[1].name_off + ents[1].name_len];
    let d1 = arc[ents[1].data_off..ents[1].data_off + ents[1].data_len];
    if n0 != "spec/a.tla" || d0 != "---- MODULE a ----\n====\n" { return false; }
    if n1 != "spec/b.cfg" || d1 != "SPECIFICATION Spec\n" { return false; }
    // Flip 1 header byte -> checksum MUST reject!
    arc[0] ^= 0x01;
    if tar_util::tar_list_entries(arc[..], ents) { return false; }
    return true;
}

fn main() {
    var pass: i64 = 0;
    let r1 = test_1_tla_17_self_test();         print("1. TLA+ 17/17 Self-Test:   ", if r1 { "PASS" } else { "FAIL" }, "\n"); if r1 { pass += 1; }
    let r2 = test_2_certified_gfork_sm_and_imdp(); print("2. Certified SM + IMDP:    ", if r2 { "PASS" } else { "FAIL" }, "\n"); if r2 { pass += 1; }
    let r3 = test_3_tar_util_ustar();           print("3. Pure-Goose tar_util:    ", if r3 { "PASS" } else { "FAIL" }, "\n"); if r3 { pass += 1; }
    print("phase50c4c_verify: ", pass, "/3 PASS\n");
    assert(pass == 3);
}
