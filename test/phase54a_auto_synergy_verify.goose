// Phase 54A (`54A-AUTO-SYNERGY-RADAR`) Verification Suite:
//   T1: `sdlc_cone_imports_target` 100%-exact 1-hop `.goose` import edge detector (real repo + multi-line/inline comment + cross-pkg guards!)
//   T2: `sdlc_prim_mask` (24-bit `.rodata` word-boundary mask) + stopword-filtered `SymbolSpillBloom` + irreflexive `sdlc_cone_strict_subset` + `sdlc_fold` hints
//   T3: `DEADLOCK_DEP` fail-closed gate in `sdlc_plan_check` (direct, 2-hop, KILLED, REJECTED, & MERGED-ancestor firewall!) + `sdlc_drop` warning
//   T4: Live `gmem` CLI hooks (`merge` UNBLOCKED/LEVERAGE/REVIVE_CANDIDATES, `drop` warning, `wake` <=3 lines / <=45 tok / non-starved / `--json`)
import std, os, fs, proc, json;
import gfork_mem.sdlc, gfork_mem.sdlc_meta, gfork_mem.sketch;

fn pass(name: const u8[:]) { print("PASS: ", name); }

fn init_temp_ledger(root: const u8[:]) {
    var idir: u8[>..] = []; fs::join(idir, root, ".gfork/mem/inbox");
    let _ = fs::make_dirs(idir[..]);
    var sf: u8[>..] = []; fs::join(sf, root, ".gfork/sdlc.jsonl");
    assert(write_file(sf[..], ""));
    var ch = gfork_mem::SdlcEvent { rev: 1, max_wip: 2, max_vq: 2, auto_cont: true, phase_sync: true };
    ch.kind.append("CHARTER"); ch.id.append("charter:main"); ch.status.append("CONTRACTED");
    ch.actor.append("human"); ch.tier.append("user");
    ch.title.append("Gfork Test Charter");
    ch.summary.append("DX 95/5; 98/2 verified; synergy & generalize");
    ch.has_weights = true;
    ch.weights = gfork_mem::CharterWeights {};
    var h: u8[>..] = [];
    assert(gfork_mem::sdlc_emit_inbox(root, ch, h));
}

fn add_req(root: const u8[:], id: const u8[:], status: const u8[:], cone: const u8[:],
           deps: const u8[:], title: const u8[:], summary: const u8[:]) {
    var ev = gfork_mem::SdlcEvent { rev: 1 };
    ev.kind.append("REQ"); ev.id.append(id); ev.status.append(status);
    ev.stage.append("54A"); ev.cone.append(cone); ev.deps.append(deps);
    ev.actor.append("human"); ev.tier.append("user");
    ev.title.append(title); ev.summary.append(summary);
    var h: u8[>..] = [];
    assert(gfork_mem::sdlc_emit_inbox(root, ev, h));
}

fn t1_cone_imports_exact(tmp: const u8[:]) {
    // 1. Real repo 1-hop exact imports (0 false positives, incl. backslash cones!):
    assert(gfork_mem::sdlc_cone_imports_target(".", "tools\\tla\\engine.goose", "stdlib\\zstd.goose"));
    assert(gfork_mem::sdlc_cone_imports_target(".", "packages/gfork_tla/ee_pac.goose", "packages/gfork_pack/pac.goose"));
    assert(gfork_mem::sdlc_cone_imports_target(".", "tools/tla/wasm_api.goose", "stdlib/linearize.goose"));
    // Cross-package & local bare-name negative guards (MUST NOT false-positive!):
    assert(!gfork_mem::sdlc_cone_imports_target(".", "tools/cli/ggrep.goose", "stdlib/linearize.goose"));
    assert(!gfork_mem::sdlc_cone_imports_target(".", "tools/tla/engine.goose", "packages/gfork_pack/nonexistent_mod.goose"));
    assert(!gfork_mem::sdlc_cone_imports_target(".", "tools/tla/engine.goose", "tools/other/std.goose"));
    assert(!gfork_mem::sdlc_cone_imports_target(".", "tools/tla/audit_ops.goose", "packages/gfork_tla/types.goose"));

    // 2. Multi-line `/* ... */` (mid-line open!), inline `//` trailing comment, and `from` clause!
    var d: u8[>..] = []; fs::join(d, tmp, "t1_imp");
    let _ = fs::make_dirs(d[..]);
    var fc: u8[>..] = []; fs::join(fc, d[..], "fake_imp.goose");
    assert(write_file(fc[..],
        "namespace demo; /*\nimport linearize;\n*/\n// /* fake block open\n/* a */ /* b */ import std // , zstd\nimport mypkg from \"../mypkg\";\nfn main() {}\n"));
    assert(!gfork_mem::sdlc_cone_imports_target(d[..], "fake_imp.goose", "stdlib/zstd.goose"));
    assert(!gfork_mem::sdlc_cone_imports_target(d[..], "fake_imp.goose", "stdlib/linearize.goose"));
    assert(gfork_mem::sdlc_cone_imports_target(d[..], "fake_imp.goose", "stdlib/std.goose"));
    assert(gfork_mem::sdlc_cone_imports_target(d[..], "fake_imp.goose", "packages/mypkg"));

    pass("t1_cone_imports_exact");
}

fn t2_prim_mask_subset_and_fold_hints(tmp: const u8[:]) {
    // 1. 24-bit word-boundary `.rodata` primitive mask (no substring false positives like "space" -> "pac"!)
    let m1 = gfork_mem::sdlc_prim_mask("tools/tla/engine.goose", "ZSTD + PAC", "Uses zstd and pac");
    let m2 = gfork_mem::sdlc_prim_mask("stdlib/zstd.goose", "PAC encoder", "zstd pac");
    let m_false = gfork_mem::sdlc_prim_mask("src/foo.cpp", "space trace", "namespace abce");
    assert(popcount(m1 & m2) >= 2);
    assert(m_false == 0);

    // 2. Irreflexive strict cone subset (incl. dir+file self-equivalence, prefix trap, empty-norm "./"!)
    assert(gfork_mem::sdlc_cone_strict_subset("stdlib/zstd.goose", "stdlib/zstd.goose,stdlib/bits.goose"));
    assert(gfork_mem::sdlc_cone_strict_subset("packages/gfork_mem/sdlc.goose", "packages/gfork_mem"));
    assert(!gfork_mem::sdlc_cone_strict_subset("stdlib/zstd.goose", "stdlib/zstd.goose"));
    assert(!gfork_mem::sdlc_cone_strict_subset("stdlib,stdlib/zstd.goose", "stdlib,stdlib/zstd.goose"));
    assert(!gfork_mem::sdlc_cone_strict_subset("stdlib/zstd.goose", "stdlib/zstd.goose,./"));
    assert(!gfork_mem::sdlc_cone_strict_subset("stdlib/ab", "stdlib/a"));
    assert(!gfork_mem::sdlc_cone_strict_subset("stdlib/zstd.goose,stdlib/bits.goose", "stdlib/zstd.goose"));
    assert(!gfork_mem::sdlc_cone_strict_subset("stdlib/zstd.goose", "stdlib/json.goose"));

    // 3. Stopword-filtered & deduped `SymbolSpillBloom` (unrelated `.goose` cones MUST NOT trigger REVIVE_HINT!)
    var bf_sw = gfork_mem::SymbolSpillBloom {};
    gfork_mem::sdlc_bloom_add_tokens(bf_sw, "stdlib/alpha.goose,packages/gfork_foo/bar.goose");
    assert(gfork_mem::sdlc_bloom_overlap(bf_sw, "stdlib/gamma.goose,packages/gfork_baz/qux.goose") == 0);
    // Saturated bloom returns 0 (never floods false overlaps):
    var bf_sat = gfork_mem::SymbolSpillBloom { inserted: 100, pop_bits: 512, saturated: true };
    assert(gfork_mem::sdlc_bloom_overlap(bf_sat, "alpha_unique_token") == 0);

    // 4. `sdlc_fold` emits non-blocking `SYNERGY_PRIM` + `REVIVE_HINT` + `SUPERSEDE_HINT` ONLY for accepted IDs!
    var root: u8[>..] = []; fs::join(root, tmp, "t2_fold");
    init_temp_ledger(root[..]);
    add_req(root[..], "T_ACT_PRIM", "CONTRACTED", "stdlib/zstd.goose", "", "ZSTD + PAC + CSR", "zstd pac csr fast codec");
    add_req(root[..], "T_DROP_REV", "DROPPED", "tools/tla/engine.goose", "", "Engine ZSTD PAC", "revive when zstd pac ready");
    add_req(root[..], "T_DROP_UNREL", "DROPPED", "stdlib/math.goose", "", "Math trig", "unrelated stdlib goose");
    add_req(root[..], "T_SUB_SMALL", "CONTRACTED", "packages/gfork_pack/pac.goose", "", "Tiny PAC tweak", "small pac tweak");
    add_req(root[..], "T_PROP_NEW", "PROPOSED", "packages/gfork_pack/pac.goose,tools/tla/front.goose", "",
            "General PAC + ZSTD + CSR Engine", "generalizes zstd pac csr across cones");

    var fres = gfork_mem::FoldResult {};
    let ok = gfork_mem::sdlc_fold(root[..], "T_PROP_NEW", "", "", "", "human", true, "", fres, "", true);
    assert(ok && fres.accepted == 1);
    assert(find_bytes(fres.msg[..], "SUPERSEDE_HINT(T_SUB_SMALL subset-of T_PROP_NEW)") >= 0);
    assert(find_bytes(fres.msg[..], "SYNERGY_PRIM(T_PROP_NEW<->T_ACT_PRIM") >= 0);
    assert(find_bytes(fres.msg[..], "REVIVE_HINT(T_DROP_REV)") >= 0);
    assert(find_bytes(fres.msg[..], "T_DROP_UNREL") < 0);

    // Deduped fold emits 0 spurious hints!
    var fres2 = gfork_mem::FoldResult {};
    assert(gfork_mem::sdlc_fold(root[..], "T_PROP_NEW", "", "", "", "human", true, "", fres2, "", true));
    assert(fres2.deduped == 1 && find_bytes(fres2.msg[..], "SYNERGY_") < 0 && find_bytes(fres2.msg[..], "REVIVE_HINT") < 0);

    pass("t2_prim_mask_subset_and_fold_hints");
}

fn t3_deadlock_dep_fail_closed(tmp: const u8[:]) {
    var root: u8[>..] = []; fs::join(root, tmp, "t3_dl");
    init_temp_ledger(root[..]);
    // Historical DROPPED dep behind an already-MERGED stage MUST NOT false-alarm (kills M8!)
    add_req(root[..], "T_HIST_DROP", "DROPPED", "stdlib/old.goose", "", "Old dropped", "absorbed");
    add_req(root[..], "T_CLOSED_STAGE", "CONTRACTED", "stdlib/stage.goose", "T_HIST_DROP", "Closed stage", "done");
    var st0 = gfork_mem::SdlcState {};
    assert(gfork_mem::sdlc_load_state(root[..], st0));
    let ci = gfork_mem::sdlc_find_entity(st0, "T_CLOSED_STAGE");
    assert(ci >= 0);
    var csh_b: u8[>..] = [];
    csh_b.append(gfork_mem::sdlc_str(st0, st0.entities[ci].spec_hash));
    var v_ev = gfork_mem::SdlcEvent { rev: 2, mutants: 0 };
    v_ev.kind.append("VERIFY"); v_ev.id.append("T_CLOSED_STAGE"); v_ev.status.append("VERIFIED");
    v_ev.actor.append("verifier"); v_ev.tier.append("verifier"); v_ev.spec_hash.append(csh_b[..]);
    v_ev.prev.append(gfork_mem::sdlc_str(st0, st0.entities[ci].head_hashes));
    var vh: u8[>..] = [];
    assert(gfork_mem::sdlc_emit_inbox(root[..], v_ev, vh));
    assert(gfork_mem::sdlc_load_state(root[..], st0));
    var m_ev = gfork_mem::SdlcEvent { rev: 3, mutants: 0 };
    m_ev.kind.append("REQ"); m_ev.id.append("T_CLOSED_STAGE"); m_ev.status.append("MERGED");
    m_ev.actor.append("human"); m_ev.tier.append("user"); m_ev.spec_hash.append(csh_b[..]);
    m_ev.prev.append(vh[..]);
    var mh: u8[>..] = [];
    assert(gfork_mem::sdlc_emit_inbox(root[..], m_ev, mh));
    add_req(root[..], "T_AFTER_STAGE", "CONTRACTED", "stdlib/after.goose", "T_CLOSED_STAGE", "After stage", "clean");

    add_req(root[..], "T_UP", "CONTRACTED", "stdlib/a.goose", "", "Upstream", "base");
    add_req(root[..], "T_MID", "CONTRACTED", "stdlib/b.goose", "T_UP", "Middle", "mid");
    add_req(root[..], "T_LEAF", "REJECTED", "stdlib/c.goose", "T_MID", "Leaf rework", "leaf");

    // Healthy DAG + MERGED firewall passes `sdlc_plan_check` (`n_dl == 0`)!
    var st = gfork_mem::SdlcState {};
    assert(gfork_mem::sdlc_load_state(root[..], st));
    var perr: u8[>..] = [];
    assert(gfork_mem::sdlc_plan_check(root[..], st, "", perr));

    // Dropping `T_UP` warns of DEADLOCK_DEP for BOTH direct `T_MID` (CONTRACTED) and transitive `T_LEAF` (REJECTED)!
    var dh: u8[>..] = []; var dwarn: u8[>..] = [];
    assert(gfork_mem::sdlc_drop(root[..], "T_UP", "absorbed into another ticket", "human", true, dh, dwarn));
    assert(find_bytes(dwarn[..], "DEADLOCK_DEP_WARNING") >= 0);
    assert(find_bytes(dwarn[..], "T_MID") >= 0 && find_bytes(dwarn[..], "T_LEAF") >= 0);

    // `sdlc_plan_check` MUST now FAIL CLOSED with `DEADLOCK_DEP count=2`!
    var st2 = gfork_mem::SdlcState {};
    assert(gfork_mem::sdlc_load_state(root[..], st2));
    var perr2: u8[>..] = [];
    assert(!gfork_mem::sdlc_plan_check(root[..], st2, "", perr2));
    assert(find_bytes(perr2[..], "DEADLOCK_DEP count=2") >= 0);

    // Reviving `T_UP` clears the deadlock and `sdlc_plan_check` passes again!
    var rh: u8[>..] = []; var rerr: u8[>..] = [];
    assert(gfork_mem::sdlc_revive(root[..], "T_UP", "re-enabled to unblock T_MID/T_LEAF", "human", true, rh, rerr));
    var st3 = gfork_mem::SdlcState {};
    assert(gfork_mem::sdlc_load_state(root[..], st3));
    var perr3: u8[>..] = [];
    assert(gfork_mem::sdlc_plan_check(root[..], st3, "", perr3));

    // `KILLED` upstream also triggers `DEADLOCK_DEP` fail-closed!
    add_req(root[..], "T_DEAD_K", "KILLED", "stdlib/k.goose", "", "Killed", "killed");
    add_req(root[..], "T_WAIT_K", "CONTRACTED", "stdlib/wk.goose", "T_DEAD_K", "Waiting", "wait");
    var st4 = gfork_mem::SdlcState {};
    assert(gfork_mem::sdlc_load_state(root[..], st4));
    var perr4: u8[>..] = [];
    assert(!gfork_mem::sdlc_plan_check(root[..], st4, "", perr4));
    assert(find_bytes(perr4[..], "DEADLOCK_DEP count=1") >= 0 && find_bytes(perr4[..], "T_WAIT_K<-T_DEAD_K") >= 0);

    pass("t3_deadlock_dep_fail_closed");
}

fn t4_merge_and_wake_radar_hooks(tmp: const u8[:]) {
    var root: u8[>..] = []; fs::join(root, tmp, "t4_hooks");
    init_temp_ledger(root[..]);
    add_req(root[..], "T_BASE", "MERGED", "stdlib/zstd.goose", "", "ZSTD + PAC Base", "zstd pac");
    add_req(root[..], "T_OTHER", "CONTRACTED", "stdlib/other.goose", "", "Still open dep", "open");
    add_req(root[..], "T_NEXT", "CONTRACTED", "tools/tla/engine.goose", "T_BASE", "TLA Engine ZSTD", "engine zstd pac");
    add_req(root[..], "T_STILL_BLK", "CONTRACTED", "stdlib/blk.goose", "T_BASE,T_OTHER", "Still blocked", "needs other");
    add_req(root[..], "T_DOWN", "CONTRACTED", "packages/gfork_pack/pac.goose", "", "PAC + ZSTD Consumer", "zstd pac consumer");
    add_req(root[..], "T_PARKED", "DROPPED", "stdlib/zstd.goose", "", "Parked ZSTD Booster", "zstd pac unlock");

    var st = gfork_mem::SdlcState {};
    assert(gfork_mem::sdlc_load_state(root[..], st));
    let bi = gfork_mem::sdlc_find_entity(st, "T_BASE");
    let ni = gfork_mem::sdlc_find_entity(st, "T_NEXT");
    assert(bi >= 0 && ni >= 0);

    // 1. Merge radar prints UNBLOCKED: T_NEXT (NOT T_STILL_BLK!), LEVERAGE:, and REVIVE_CANDIDATES:!
    var mrad: u8[>..] = [];
    gfork_mem::sdlc_format_merge_radar(root[..], st, bi, mrad);
    assert(find_bytes(mrad[..], "UNBLOCKED: T_NEXT") >= 0 && find_bytes(mrad[..], "T_STILL_BLK") < 0);
    assert(find_bytes(mrad[..], "LEVERAGE:") >= 0 && find_bytes(mrad[..], "T_DOWN") >= 0);
    assert(find_bytes(mrad[..], "REVIVE_CANDIDATES: T_PARKED") >= 0);

    // 2. Wake radar stays <= 3 lines & <= 45 tokens & valid UTF-8!
    var wr_impl: u8[>..] = [];
    let tok_i = gfork_mem::sdlc_format_wake_radar(root[..], st, "implementor", ni, wr_impl);
    assert(tok_i <= 45 && wr_impl.len <= 180 && find_bytes(wr_impl[..], "LEVERAGE:") >= 0);
    var wr_res: u8[>..] = [];
    let tok_r = gfork_mem::sdlc_format_wake_radar(root[..], st, "researcher", -1, wr_res);
    assert(tok_r <= 45 && wr_res.len <= 180 && find_bytes(wr_res[..], "SYNERGY:") >= 0);
    var nlines: i64 = 0;
    for b in wr_res { if b == '\n' { nlines += 1; } }
    assert(nlines <= 3);

    // 3. Real `gmem` binary E2E (text + `--json` valid JSON!):
    var gmem_bin: u8[>..] = [];
    #if TARGET_OS == "windows" {
        if file_exists("build_win/gmem.exe") { gmem_bin.append("build_win/gmem.exe"); }
    } else {
        if file_exists("/home/dadhi/goose_wsl_mod/gmem") { gmem_bin.append("/home/dadhi/goose_wsl_mod/gmem"); }
        else if file_exists("build/gmem") { gmem_bin.append("build/gmem"); }
    }
    if gmem_bin.len > 0 {
        let gb_s: const u8[:] = gmem_bin[..];
        let rw = proc::run([gb_s, "wake", "--dir", root[..], "--role=implementor", "--next"], "", "", 15000);
        assert(rw.code == 0 && find_bytes(rw.out[..], "LEVERAGE:") >= 0);
        let rwj = proc::run([gb_s, "wake", "--dir", root[..], "--role=implementor", "--next", "--json"], "", "", 15000);
        assert(rwj.code == 0 && find_bytes(rwj.out[..], "\"radar\":") >= 0);
        var jr = json::reader(rwj.out[..]);
        json::skip(jr);
        assert(json::finish(jr));
    }

    pass("t4_merge_and_wake_radar_hooks");
}

fn main() {
    var tmp: u8[>..] = [];
    format(tmp, temp_dir(), "/gfork_p54a_synergy_", pid(), "_", clock_ns());
    let _ = fs::make_dirs(tmp[..]);
    defer { let _ = fs::remove_tree(tmp[..]); }

    t1_cone_imports_exact(tmp[..]);
    t2_prim_mask_subset_and_fold_hints(tmp[..]);
    t3_deadlock_dep_fail_closed(tmp[..]);
    t4_merge_and_wake_radar_hooks(tmp[..]);
    print("ALL 4/4 54A-AUTO-SYNERGY-RADAR CHECKS PASSED!");
}
