// Stage 53A Wave 5E Verification Suite (`53A-DROP-REVIVE` + `53A-NN-ALIGN` + `53A-KOLMO-FEATS` + `53A-WAKE-HOOK`):
import std, os, fs, proc;
import gfork_mem;

fn pass(name: const u8[:]) { print("  PASS: ", name); }

fn test_1_kolmo_feats_and_nn_align() {
    // 1a. `53A-KOLMO-FEATS`: Exact 16 B blind-OOD E-MDL winner (`w_bpl, w_cnb, w_churn, bias`) + `supersession_yield`!
    let k = gfork_mem::KolmoUnslop16B {};
    let p_base = gfork_mem::kolmo_predict(k, 1.0, 0.8, 0.5, 0.0);
    let p_sup = gfork_mem::kolmo_predict(k, 1.0, 0.8, 0.5, 2.0);
    assert(p_base > 0.0 && p_base < 1.0 && p_sup < p_base); // higher supersession_yield lowers risk!

    // 1b. `53A-NN-ALIGN`: `silicon_crown_predict` bench-tricking penalty & `meta_it_predict` DX 95/5 + revival signals!
    let sc = gfork_mem::SiliconCrown68B {};
    let f8: f64[8] = [0.5, 0.5, 0.5, 0.5, 0.2, 0.2, 0.1, 0.1];
    let s_clean = gfork_mem::silicon_crown_predict(sc, f8, 0.0);
    let s_trick = gfork_mem::silicon_crown_predict(sc, f8, 1.0);
    assert(s_trick < s_clean); // bench-tricking strictly penalized!

    let mi = gfork_mem::MetaIt8B {};
    let m_base = gfork_mem::meta_it_predict(mi, 0.5, 0.5, 0.0, 0.0);
    let m_dx = gfork_mem::meta_it_predict(mi, 0.5, 0.5, 1.0, 1.0);
    assert(m_dx > m_base); // DX 95/5 + revival signals lift score!

    // 1c. Regime-scoped DROPPED revival scan (`sdlc_regime_revival_candidates`)!
    let dir = ".work/w5e_regime";
    let _ = fs::remove_tree(dir);
    assert(fs::make_dirs(dir));
    var dh: u8[>..] = []; var derr: u8[>..] = [];
    assert(gfork_mem::sdlc_drop(dir, "IDEA-1", "regime=1:100:42 parked until AVX-512", "human", true, dh, derr));
    var st = gfork_mem::SdlcState {};
    assert(gfork_mem::sdlc_load_state(dir, st));
    var cands: i64[>..] = [];
    gfork_mem::sdlc_regime_revival_candidates(st, gfork_mem::RegimeSig { hw_caps: 1, n_scale: 100, primitives_hash: 42 }, cands);
    assert(cands.len == 0); // same regime -> stays parked!
    // Prefix-collision guard: `regime=1:100:42` MUST NOT match `regime=1:100:420`!
    assert(gfork_mem::sdlc_drop(dir, "IDEA-2", "regime=1:100:420 parked on different hash", "human", true, dh, derr));
    assert(gfork_mem::sdlc_load_state(dir, st));
    gfork_mem::sdlc_regime_revival_candidates(st, gfork_mem::RegimeSig { hw_caps: 1, n_scale: 100, primitives_hash: 42 }, cands);
    assert(cands.len == 1); // IDEA-2 (420 != 42) surfaced, IDEA-1 (42 == 42) stays parked!
    gfork_mem::sdlc_regime_revival_candidates(st, gfork_mem::RegimeSig { hw_caps: 2, n_scale: 100, primitives_hash: 42 }, cands);
    assert(cands.len == 2); // silicon changed -> both surfaced for revival!
    // Ad-hoc `sdlc_drop` -> `sdlc_revive` MUST promote `kind` from `KILL` -> `REQ`!
    var rh0: u8[>..] = []; var re0: u8[>..] = [];
    assert(gfork_mem::sdlc_revive(dir, "IDEA-1", "AVX-512 now available", "human", true, rh0, re0));
    assert(gfork_mem::sdlc_load_state(dir, st));
    let i_ad = gfork_mem::sdlc_find_entity(st, "IDEA-1");
    assert(i_ad >= 0 && gfork_mem::sdlc_str(st, st.entities[i_ad].kind) == "REQ" && st.killed_revival == 0);
    let _ = fs::remove_tree(dir);

    pass("1_kolmo_feats_and_nn_align");
}

fn test_2_drop_revive_and_researcher_wake() {
    let dir = ".work/w5e_drop_revive";
    let _ = fs::remove_tree(dir);
    assert(fs::make_dirs(dir));
    var eh: u8[>..] = [];
    var e1 = gfork_mem::SdlcEvent { rev: 1, .. };
    e1.kind.append("REQ"); e1.id.append("PARK-1"); e1.status.append("PROPOSED"); e1.stage.append("53A");
    e1.cone.append("stdlib/foo.goose"); e1.actor.append("agent"); e1.tier.append("draft");
    e1.title.append("Parked Idea"); e1.summary.append("Initial prototype");
    assert(gfork_mem::sdlc_emit_inbox(dir, e1, eh));

    // 2a. `sdlc_drop` rejects `charter:main` (non-REQ) and short reasons, parks `PARK-1` as `DROPPED`!
    var ce = gfork_mem::SdlcEvent { rev: 1, max_wip: 2, max_vq: 2, has_weights: true, .. };
    ce.kind.append("CHARTER"); ce.id.append("charter:main"); ce.status.append("CONTRACTED");
    ce.actor.append("human"); ce.tier.append("user"); ce.title.append("Charter"); ce.summary.append("DX 95/5");
    assert(gfork_mem::sdlc_emit_inbox(dir, ce, eh));
    var dh: u8[>..] = []; var derr: u8[>..] = [];
    assert(!gfork_mem::sdlc_drop(dir, "charter:main", "try dropping charter", "agent", false, dh, derr));
    assert(!gfork_mem::sdlc_drop(dir, "PARK-1", "no", "human", true, dh, derr));
    assert(gfork_mem::sdlc_drop(dir, "PARK-1", "unlock when GPU Q32 lands", "human", true, dh, derr));
    var st = gfork_mem::SdlcState {};
    assert(gfork_mem::sdlc_load_state(dir, st));
    let idx = gfork_mem::sdlc_find_entity(st, "PARK-1");
    assert(idx >= 0 && gfork_mem::sdlc_str(st, st.entities[idx].status) == "DROPPED");

    // 2b. Blind `sdlc_fold` accept AND spoofed empty `teach="revive:"` MUST fail / trip `killed_revival`!
    var fres = gfork_mem::FoldResult {};
    assert(!gfork_mem::sdlc_fold(dir, "PARK-1", "", "", "blind", "human", true, "", fres));
    assert(fres.revival_err == 1);
    var sp_st = gfork_mem::SdlcState {};
    assert(gfork_mem::sdlc_load_state(dir, sp_st));
    var spoof = gfork_mem::SdlcEvent { rev: 3, .. };
    spoof.kind.append("REQ"); spoof.id.append("PARK-1"); spoof.status.append("CONTRACTED");
    spoof.actor.append("agent"); spoof.tier.append("draft"); spoof.teach.append("revive:valid reason");
    spoof.prev.append(gfork_mem::sdlc_str(sp_st, sp_st.entities[idx].head_hashes));
    gfork_mem::sdlc_apply_event(sp_st, spoof);
    assert(sp_st.killed_revival == 1); // draft-tier escalation to CONTRACTED rejected!

    var sp_st2 = gfork_mem::SdlcState {};
    assert(gfork_mem::sdlc_load_state(dir, sp_st2));
    var spoof2 = gfork_mem::SdlcEvent { rev: 3, .. };
    spoof2.kind.append("REQ"); spoof2.id.append("PARK-1"); spoof2.status.append("PROPOSED");
    spoof2.actor.append("agent"); spoof2.tier.append("draft"); spoof2.teach.append("revive:   ");
    spoof2.prev.append(gfork_mem::sdlc_str(sp_st2, sp_st2.entities[idx].head_hashes));
    gfork_mem::sdlc_apply_event(sp_st2, spoof2);
    assert(sp_st2.killed_revival == 1); // empty/whitespace revive reason rejected!

    // 2c. Reason-gated `sdlc_revive` rejects empty reason, succeeds with real reason & keeps `killed_revival == 0`!
    var rh: u8[>..] = []; var rerr: u8[>..] = [];
    assert(!gfork_mem::sdlc_revive(dir, "PARK-1", "", "human", true, rh, rerr));
    assert(gfork_mem::sdlc_revive(dir, "PARK-1", "GPU Q32 landed in 53B", "human", true, rh, rerr));
    assert(gfork_mem::sdlc_load_state(dir, st));
    assert(st.killed_revival == 0);
    let idx2 = gfork_mem::sdlc_find_entity(st, "PARK-1");
    assert(idx2 >= 0 && gfork_mem::sdlc_str(st, st.entities[idx2].status) == "CONTRACTED");
    assert(find(gfork_mem::sdlc_str(st, st.entities[idx2].summary), "[revived: GPU Q32 landed in 53B]") >= 0);

    let _ = fs::remove_tree(dir);
    pass("2_drop_revive_and_researcher_wake");
}

fn run_hook_stdin(gmem_bin: const u8[:], data: const u8[:]) -> proc::Out {
    var argv: u8[>..] = [];
    proc::pack_argv([gmem_bin, "sdlc", "hook"], argv);
    return proc::run(proc::Cmd { argv: argv[..], stdin_buf: data, has_stdin: true, .. });
}

fn test_3_wake_hook_and_init_agentic() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    let g: const u8[:] = gbin[..];
    let gmem_bin: const u8[:] = if TARGET_OS == "windows" { "build_win/gmem.exe" } else { "build_wsl/gmem" };

    // 3a. `goose init --agentic` installs `.agents/hooks.json`; `--ide claude` installs `.claude/settings.json`!
    let d_ag = ".work/w5e_init_ag";
    let d_cl = ".work/w5e_init_cl";
    let _ = fs::remove_tree(d_ag);
    let _ = fs::remove_tree(d_cl);
    let r_ag = proc::run([g, "run", "tools/init.goose", "--", d_ag, "--agentic"]);
    assert(r_ag.code == 0);
    var hj: u8[>..] = [];
    assert(read_file(".work/w5e_init_ag/.agents/hooks.json", hj));
    assert(find(hj[..], "gmem sdlc hook") >= 0);

    let r_cl = proc::run([g, "run", "tools/init.goose", "--", d_cl, "--agentic", "--ide", "claude"]);
    assert(r_cl.code == 0);
    var cj: u8[>..] = [];
    assert(read_file(".work/w5e_init_cl/.claude/settings.json", cj));
    assert(find(cj[..], "PostCompact") >= 0 && find(cj[..], "gmem sdlc hook") >= 0);

    // 3b. Pure-Goose `gmem sdlc hook` stdio JSON handler (when gmem binary is present):
    //     SessionStart -> injects wake; PreInvocation invocationNum=1 -> `{}` fast skip; bad JSON -> `{}` fail-open!
    if file_exists(gmem_bin) {
        let r_start = run_hook_stdin(gmem_bin, "{\"hookEventName\":\"SessionStart\",\"cwd\":\".work/w5e_init_ag\",\"lastUserInput\":null,\"invocationNum\":null,\"artifactDirectoryPath\":\".work/w5e_init_ag\",\"conversationId\":\"../../escape\"}");
        assert(r_start.code == 0 && find(r_start.out[..], "injectSteps") >= 0 && find(r_start.out[..], "role=implementor") >= 0);
        // Path traversal neutralized: file MUST stay inside `.work/w5e_init_ag/scratch/`!
        assert(!file_exists(".work/escape.json") && file_exists(".work/w5e_init_ag/scratch/.gmem_wake_escape.json"));

        let r_skip = run_hook_stdin(gmem_bin, "{\"hookEventName\":\"PreInvocation\",\"invocationNum\":1,\"cwd\":\".work/w5e_init_ag\"}");
        assert(r_skip.code == 0 && trim(r_skip.out[..]) == "{}");

        let r_res = run_hook_stdin(gmem_bin, "{\"hookEventName\":\"PostCompact\",\"cwd\":\".work/w5e_init_ag\",\"lastUserInput\":\"BTW research xyz\"}");
        assert(r_res.code == 0 && find(r_res.out[..], "hookSpecificOutput") >= 0 && find(r_res.out[..], "role=researcher") >= 0);

        let r_bad = run_hook_stdin(gmem_bin, "not-json");
        assert(r_bad.code == 0 && trim(r_bad.out[..]) == "{}");
    }

    let _ = fs::remove_tree(d_ag);
    let _ = fs::remove_tree(d_cl);
    pass("3_wake_hook_and_init_agentic");
}

fn main() {
    print("=== Stage 53A Wave 5E Verification (`53A-DROP-REVIVE` + `53A-NN-ALIGN` + `53A-KOLMO-FEATS` + `53A-WAKE-HOOK`) ===");
    test_1_kolmo_feats_and_nn_align();
    test_2_drop_revive_and_researcher_wake();
    test_3_wake_hook_and_init_agentic();
    print("=== Stage 53A Wave 5E Verify: 3/3 PASS ===");
}
