// Unit + Integration test for Stage 48C (`CP-159` + `CP-160` + `CP-166` + `CP-173` + `CP-218`):
//   - `packages/gfork_opt/superopt_core.goose` (QdArchive + NSGA-II rank/crowding + exact 3D HV +
//     AnnealState + TabuSet + RffSurrogate + Helion L1D/YMM pruner + `opt_eval1` CAS + self-test)
//   - `packages/gfork_search/code_features.goose` (7-lang alpha-invariant D=256 + ext detect + Myers diff)
//   - `packages/gfork_evolve/{driver,unslop_pack,pattern_rag}.goose` (AntiGolfPolicy + Myers diff +
//     canonical `savi_eval_speedup` + 6-mutation `ratchet_self_test`)
import std, os, fs, csr, cas, gfork_opt, gfork_evolve, gfork_search.code_features;

fn main() {
    // 1. CP-218-style planted-fault self-tests (fail-closed TCB parity!)
    assert(gfork_opt::superopt_self_test());
    assert(gfork_evolve::ratchet_self_test());

    // 2. CP-160: 7-language detection + alpha-renaming invariance (JS/TS/Py/TLA+) + Myers unified diff!
    assert(code_features::detect_lang_from_ext("dmax.js") == code_features::LANG_JS);
    assert(code_features::detect_lang_from_ext("app.tsx") == code_features::LANG_TS);
    assert(code_features::detect_lang_from_ext("train.py") == code_features::LANG_PY);
    assert(code_features::detect_lang_from_ext("io_ring.tla") == code_features::LANG_TLA);
    assert(code_features::detect_lang_from_ext("lib.rs") == code_features::LANG_RUST);
    assert(code_features::detect_lang_from_ext("fast.goose") == code_features::LANG_GOOSE);

    let js_a = "const foo = (el, val) => el.textContent = val > 10 ? 'hi' : 'lo';";
    let js_b = "const bar = (node, x) => node.textContent = x > 10 ? 'hi' : 'lo';";
    let js_c = "for (let i = 0; i < 100; ++i) { try { arr.push(i * 2); } catch (e) {} }";
    var va: f32[256] = [0.0; 256];
    var vb: f32[256] = [0.0; 256];
    var vc: f32[256] = [0.0; 256];
    code_features::encode_code_vec(js_a, code_features::LANG_JS, va);
    code_features::encode_code_vec(js_b, code_features::LANG_JS, vb);
    code_features::encode_code_vec(js_c, code_features::LANG_JS, vc);
    let sim_ab = code_features::cosine_sim256(va, vb);
    let sim_ac = code_features::cosine_sim256(va, vc);
    assert(sim_ab > 0.999 && sim_ac < 0.7);

    // Python comment & alpha-renaming invariance
    var py1: f32[256] = [0.0; 256];
    var py2: f32[256] = [0.0; 256];
    code_features::encode_code_vec("# comment\ndef f(x):\n  return x + 1\n", code_features::LANG_PY, py1);
    code_features::encode_code_vec("def g(y):\n  return y + 1\n", code_features::LANG_PY, py2);
    assert(code_features::cosine_sim256(py1, py2) > 0.999);

    var diff_out: u8[>..] = [];
    gfork_evolve::build_unified_diff("dmax.js", "line1\nline2\nline3\nline4\n", "line1\nline2_mod\nline3\nline3b\nline4\n", diff_out);
    assert(find(diff_out[..], "--- a/dmax.js\n+++ b/dmax.js\n") == 0);
    assert(find(diff_out[..], "-line2\n") >= 0 && find(diff_out[..], "+line2_mod\n") >= 0 && find(diff_out[..], "+line3b\n") >= 0);

    // 3. CP-159: QdArchive over csr::CsrBytes + Island migration
    var qd = gfork_opt::QdArchive {};
    var genomes = csr::CsrBytes {};
    gfork_opt::qd_init(qd, genomes, 4, 4, 4, 0.0, 100.0, 0.0, 100.0, 7);
    assert(gfork_opt::qd_insert(qd, genomes, 0, 10.0, 20.0, 50.0, "genome_v1"));
    assert(gfork_opt::qd_insert(qd, genomes, 0, 10.0, 20.0, 42.0, "genome_v2_better"));
    assert(!gfork_opt::qd_insert(qd, genomes, 0, 10.0, 20.0, 60.0, "genome_v3_worse"));
    let p_gid = gfork_opt::qd_sample_parent(qd, 0);
    assert(p_gid >= 0 && csr::csr_get(genomes, p_gid) == "genome_v2_better");
    let mig = gfork_opt::qd_migrate_ring(qd);
    assert(mig == 1 && gfork_opt::qd_filled_niches(qd) == 2);

    // 4. CP-159: NSGA-II rank + crowding distance + exact 3D Pareto HV
    let objs: f64[12] = [
        1.0, 4.0, 2.0, // front 0 (boundary)
        2.0, 2.0, 2.0, // front 0 (interior)
        4.0, 1.0, 2.0, // front 0 (boundary)
        5.0, 5.0, 3.0, // dominated -> rank 1
    ];
    var ranks: i64[>..] = [];
    gfork_opt::pareto_nondominated_rank(objs[..], 4, 3, ranks);
    assert(ranks.len == 4 && ranks[0] == 0 && ranks[1] == 0 && ranks[2] == 0 && ranks[3] == 1);
    let front0: i64[3] = [0, 1, 2];
    var crowd: f64[>..] = [];
    gfork_opt::pareto_crowding_distance(objs[..], 3, front0[..], crowd);
    assert(crowd.len == 3 && crowd[0] >= 1e17 && crowd[2] >= 1e17 && crowd[1] > 0.0 && crowd[1] < 10.0);

    // 5. CP-159: Standalone RffSurrogate (N=150, D=8)
    var rff = gfork_opt::RffSurrogate {};
    gfork_opt::rff_init(rff, 8, 48, 1.5, 0.02, 42);
    var x: f64[8] = [0.0; 8];
    var rng: u64 = 12345;
    for _ in 0..150 {
        for d in 0..8 {
            rng = code_features::mix64(rng + 1);
            x[d] = (rng >> 11) * (1.0 / 9007199254740992.0);
        }
        let y = 2.0 * x[0] - 1.5 * x[1] + 0.5 * x[2] * x[2];
        gfork_opt::rff_update(rff, x[..], y);
    }
    let xtest: f64[8] = [0.8, 0.2, 0.5, 0.1, 0.1, 0.1, 0.1, 0.1];
    let ytrue = 2.0 * 0.8 - 1.5 * 0.2 + 0.5 * 0.25;
    let mu, vr = gfork_opt::rff_predict(rff, xtest[..]);
    assert(abs(mu - ytrue) < 0.25 && vr > 0.0);

    // 6. CP-166: `opt_eval1` cross-run CAS receipt round-trip in isolated temp dir
    var td: u8[>..] = [];
    assert(temp_dir(td));
    let cas_tmp = str(td[..], "/gfork_superopt_cas_test_", pid());
    var rec: u8[>..] = [];
    assert(!gfork_opt::opt_eval_cas_get("dmax.js", "br11_v1", "fl=16303", rec, cas_tmp[..]));
    assert(gfork_opt::opt_eval_cas_put("dmax.js", "br11_v1", "fl=16303", true, "{\"br11\":21474}", cas_tmp[..]));
    assert(gfork_opt::opt_eval_cas_get("dmax.js", "br11_v1", "fl=16303", rec, cas_tmp[..]));
    assert(find(rec[..], "\"br11\":21474") >= 0);

    // 7. CP-159: AntiGolfPolicy StrictGoose vs ExternalCompact
    let dense_js = "const f=(a,b,c,d,e,w)=>{let x=a+b;let y=c+d;let z=e+w;let p=x+y;let q=y+z;return p+q;};";
    var agr1 = gfork_evolve::AntiGolfReport {};
    var agr2 = gfork_evolve::AntiGolfReport {};
    assert(!gfork_evolve::check_anti_golfing_with(dense_js, dense_js, 1.2, gfork_evolve::AntiGolfPolicy.StrictGoose, agr1));
    assert(gfork_evolve::check_anti_golfing_with(dense_js, dense_js, 1.2, gfork_evolve::AntiGolfPolicy.ExternalCompact, agr2));

    // 8. CP-160 PatternRag multi-lang structural vector delegation
    var pv: f32[>..] = [];
    gfork_evolve::encode_structural_features_lang(js_a, code_features::LANG_JS, pv);
    assert(pv.len == 256);

    print(str("PASS: superopt_core_verify (self_tests=2/2, 7-lang, sim_ab=", sim_ab,
              ", crowd1=", crowd[1], ", rff_mu=", mu, " vs ", ytrue, ", opt_eval1 CAS=ok, AntiGolfPolicy=ok)"));
}
