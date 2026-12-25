// Stage 53A Wave 5B Verification Suite (`CP-210b` + `CP-211` + `53A-ZEDC-HARDEN` `#2/#4/#5` +
// `53A-VERIF-SOUNDNESS` + `53A-VERIF-COORDINATOR` + `53A-VERIF-FLOW-PERF` + `53A-CHECKS-HYGIENE`):
// Lean <= 10 imports for fast <20s compile+run cycles!
import std, os, fs, proc, cas, blake3;
import gfork_ml, gfork_mem.sdlc_sm, gfork_mem.sdlc_meta, gfork_mem.mem_store;
#import checks;

#check #run checks::suite();

fn pass(name: const u8[:]) { print("  PASS: ", name); }

fn test_1_verif_soundness_and_zedc_unslop_cpp() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    let g: const u8[:] = gbin[..];

    // 1a. Library-mode `goose check` passes cleanly on all 4 previously failing stdlib modules!
    let mods: (const u8[:])[4] = [
        "stdlib/gfork_columns.goose", "stdlib/vsimd.goose",
        "stdlib/json.goose", "stdlib/os.goose",
    ];
    for m in mods {
        let r = proc::run([g, "check", m]);
        assert(r.code == 0);
    }

    // 1b. `53A-ZEDC-HARDEN` #4 C++: `U2-Fallible` multi-return discard (`let v, _ = f()`),
    //     `U2-Sentinel`, and line-independent `fix_id` invariance across line-shifts!
    let _ = fs::make_dirs(".work/w5b_us");
    let p1 = ".work/w5b_us/a.goose";
    let p2 = ".work/w5b_us/b.goose";
    let body = "import std;\nvar g_sink: i64 = 0;\nfn fallible_op(x: i64) -> i64, bool { return x + 1, x >= 0; }\nfn write_fd_raw(x: i64) -> i64 { g_sink += x; return x - 1; }\nfn read_pure_val(x: i64) -> i64 { return x + 1; }\nfn main() {\n    var unused_mut: i64 = 7;\n    let v, _ = fallible_op(unused_mut);\n    let _ = write_fd_raw(v);\n    let _ = read_pure_val(v);\n}\n";
    let shifted = str("\n\n\n// prepended comment shifting line numbers\n", body);
    assert(write_file(p1, body));
    assert(write_file(p2, shifted[..]));
    let r1 = proc::run([g, "query", "unslop", "--level=advisory", "--format=json", p1]);
    let r2 = proc::run([g, "query", "unslop", "--level=advisory", "--format=json", p2]);
    assert(r1.code == 0 && r2.code == 0);
    assert(find(r1.out[..], "\"U2-Fallible\"") >= 0);
    assert(find(r1.out[..], "\"U2-Sentinel\"") >= 0);
    assert(find(r1.out[..], "\"safety\":\"advisory\"") >= 0);
    // Extract U1 `fix_id` from `p1` (same relative file path rewrite) -> verify line-independence!
    assert(write_file(p1, shifted[..]));
    let r1_shift = proc::run([g, "query", "unslop", "--level=proven", "--format=json", p1]);
    let r1_orig = proc::run([g, "query", "unslop", "--level=proven", "--format=json", p2]);
    assert(r1_shift.code == 0 && r1_orig.code == 0);
    let fid_p1 = find(r1.out[..], "\"fix_id\":\"us_");
    let fid_s1 = find(r1_shift.out[..], "\"fix_id\":\"us_");
    assert(fid_p1 >= 0 && fid_s1 >= 0 && r1.out[fid_p1..fid_p1 + 22] == r1_shift.out[fid_s1..fid_s1 + 22]);
    let _ = delete_file(p1);
    let _ = delete_file(p2);

    pass("1_verif_soundness_and_zedc_unslop_cpp");
}

fn test_2_sdlc_sm_meta_and_inverse_metal_oracle() {
    // 2a. `#sm::machine SdlcTicket` BFS + 200-seed VOPR (0 invariant violations, 4/4 bypass attacks blocked!)
    let n_st, ok_bfs = gfork_mem::sdlc_sm_verify_bfs();
    assert(ok_bfs && n_st >= 5);
    let n_mg, ok_vopr = gfork_mem::sdlc_sm_vopr_check(200);
    assert(ok_vopr && n_mg > 0);

    // Direct positive + negative `sealed SdlcTicket` / `sealed MergeCert` / `linear MergeToken` test:
    var tk = gfork_mem::sdlc_sm_new(42);
    assert(gfork_mem::sdlc_sm_contract(tk, 0xCAFE));
    assert(gfork_mem::sdlc_sm_claim(tk, 1));
    assert(gfork_mem::sdlc_sm_submit(tk, 1));
    assert(!gfork_mem::sdlc_sm_verify_pass(tk, 1, 0xCAFE, 0, 0)); // self-verify blocked!
    assert(!gfork_mem::sdlc_sm_verify_pass(tk, 2, 0xBEEF, 0, 0)); // spec-drift blocked!
    assert(!gfork_mem::sdlc_sm_verify_pass(tk, 2, 0xCAFE, 1, 0)); // surviving mutant blocked!
    assert(!gfork_mem::sdlc_sm_verify_pass(tk, 2, 0xCAFE, 0, 1)); // unwired island blocked!
    assert(!gfork_mem::sdlc_sm_can_merge(tk));
    assert(gfork_mem::sdlc_sm_verify_pass(tk, 2, 0xCAFE, 0, 0));
    assert(gfork_mem::sdlc_sm_can_merge(tk));
    let cert, tok = gfork_mem::sdlc_sm_issue_merge_cert(tk);
    assert(cert.ticket_id == 42 && cert.verifier_id == 2);
    assert(gfork_mem::sdlc_sm_merge(tk, cert, tok) && tk.phase == gfork_mem::SdlcPhase.Merged);

    // 2b. Shadow-Mode 3-Variant MDL Consultants + CROWN `teach:` anchor + 4-action Harness + 3-Bar RSI:
    let km = gfork_mem::KolmoUnslop16B {};
    let pk = gfork_mem::kolmo_predict(km, 2.0, 1.0, 3.0);
    assert(pk > 0.5 && pk < 1.0);
    var sc = gfork_mem::SiliconCrown68B { tau_f: 0.25, .. };
    let f8: f64[8] = [1.0, 0.5, 0.2, 0.0, 0.0, 0.0, 0.0, 0.0];
    for _ in 0..20 { gfork_mem::silicon_crown_apply_teach(sc, f8, 0.0, 0.5); }
    assert(sc.teach_count == 20);
    let pc = gfork_mem::silicon_crown_predict(sc, f8);
    assert(pc >= 0.0 && pc <= 1.0);
    let mi = gfork_mem::MetaIt8B {};
    let pm = gfork_mem::meta_it_predict(mi, 0.8, 0.4);
    assert(pm > 0.5 && pm < 1.0);

    assert(gfork_mem::sdlc_eval_harness_action(25, -1.0, 1.0, 1.0, 0) == gfork_mem::HarnessAction.Kill);
    assert(gfork_mem::sdlc_eval_harness_action(12, 1.0, 5.0, -0.1, 0) == gfork_mem::HarnessAction.LooPrune);
    assert(gfork_mem::sdlc_eval_harness_action(20, 3.0, 25.0, 1.0, 2) == gfork_mem::HarnessAction.Ratchet);
    assert(gfork_mem::sdlc_eval_harness_action(120, 12.0, 150.0, 2.0, 12) == gfork_mem::HarnessAction.Graduate);

    // 3-Bar RSI: blocks <3 tickets or Layer-0 edit; promotes valid Layer-1 lesson!
    let _ = fs::remove_tree(".work/w5b_meta");
    var st = gfork_mem::MemStore { .. };
    gfork_mem::mem_store_init(st, ".work/w5b_meta");
    let _, ok_b1 = gfork_mem::sdlc_promote_lesson_3bar(st, 1, gfork_mem::BLAME_METAL, 2, 1, false, "too_few", "s", 100);
    let _, ok_b2 = gfork_mem::sdlc_promote_lesson_3bar(st, 1, gfork_mem::BLAME_METAL, 4, 2, true, "layer0", "s", 101);
    let lid, ok_ok = gfork_mem::sdlc_promote_lesson_3bar(st, 1, gfork_mem::BLAME_METAL, 3, 1, false, "stlf_stagger", "add +64B", 102);
    assert(!ok_b1 && !ok_b2 && ok_ok && st.spans[lid].trust == 3);

    // Two-phase `PRE`/`POST` `CompactMmr` episode seal + leaderboard:
    let _ = fs::make_dirs(".work/w5b_meta/.gfork");
    var s_pre: u8[>..] = [];
    var s_post: u8[>..] = [];
    assert(gfork_mem::append_episode_root_seal(".work/w5b_meta", "PRE", "53A-W5B", pk, pc, pm, -1, 0, "", s_pre));
    assert(gfork_mem::append_episode_root_seal(".work/w5b_meta", "POST", "53A-W5B", pk, pc, pm, 1, 0, s_pre[..], s_post));
    assert(s_pre.len == 64 && s_post.len == 64 && s_pre[..] != s_post[..]);
    var lb_out: u8[>..] = [];
    assert(gfork_mem::sdlc_leaderboard_report(".work/w5b_meta", "", true, lb_out) == 0);
    assert(find(lb_out[..], "\"post_seals\":1") >= 0 && find(lb_out[..], "SILICON-CROWN") >= 0);

    // 2c. Comptime Inverse Metal Oracle (`emit_metal_plan`, `emit_static_dispatch`, `bake_v2_auto`):
    let mjs = "{\"pext_fast\":false,\"l1_kib\":32,\"l2_kib\":512}";
    let mplan = gfork_ml::emit_metal_plan(mjs);
    assert(find(mplan[..], "const HOST_ALLOW_PEXT: bool = false;") >= 0);
    assert(find(mplan[..], "const HOST_NT_THRESH_BYTES: i64 = 262144;") >= 0);
    let sdisp = gfork_ml::emit_static_dispatch("FastCol", false, 32, 1024);
    assert(find(sdisp[..], "FastCol_NT_MIN_BYTES: i64 = 262144;") >= 0);

    pass("2_sdlc_sm_meta_and_inverse_metal_oracle");
}

fn test_3_sdlc_verify_coordinator_and_store_verify() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    let g: const u8[:] = gbin[..];

    // 3a. `goose sdlc verify --self-test` & `--audit-matrix`!
    let r_st = proc::run([g, "sdlc", "verify", "--self-test", "--format=json"]);
    assert(r_st.code == 0 && find(r_st.out[..], "\"ok\":true") >= 0);
    let r_mx = proc::run([g, "sdlc", "verify", "--audit-matrix", "--format=json"]);
    assert(r_mx.code == 0 && find(r_mx.out[..], "\"receipt_v1_verifiers\":11") >= 0 &&
           find(r_mx.out[..], "\"stdlib_specs_in_ci\":8") >= 0);

    // 3b. `goose sdlc verify` catches a planted `Bidi_Control` Trojan-Source file (fail-closed!)
    let _ = fs::make_dirs(".work/w5b_bidi");
    let bad_p = ".work/w5b_bidi/trojan.goose";
    var bad_src: u8[>..] = [];
    bad_src.append("fn main() {\n    // ");
    bad_src.push(0xE2); bad_src.push(0x80); bad_src.push(0xAE);
    bad_src.append(" hidden\n}\n");
    assert(write_file(bad_p, bad_src[..]));
    let r_bd = proc::run([g, "sdlc", "verify", "--tier=0", "--format=json", bad_p]);
    assert(r_bd.code != 0 && find(r_bd.out[..], "\"bidi_hits\":1") >= 0);
    let _ = delete_file(bad_p);

    // 3c. `goose store verify` catches a 1-byte tampered receipt digest!
    let cas_d = ".work/w5b_cas_v";
    let _ = fs::remove_tree(cas_d);
    let _ = fs::make_dirs(cas_d);
    let k_hex = "3333333333333333333333333333333333333333333333333333333333333333";
    assert(cas::put_receipt(k_hex, "test_tool", true, "{\"x\":1}", cas_d));
    let r_sv1 = proc::run([g, "store", "verify", "--dir", cas_d, "--format=json"]);
    assert(r_sv1.code == 0 && find(r_sv1.out[..], "\"corrupt\":0") >= 0);
    let r_path = str(cas_d, "/33/", k_hex, ".receipt.json");
    var r_raw: u8[>..] = [];
    assert(read_file(r_path[..], r_raw));
    let px = find(r_raw[..], "\"x\":1");
    assert(px >= 0);
    r_raw[px + 4] = '9';
    assert(write_file(r_path[..], r_raw[..]));
    let r_sv2 = proc::run([g, "store", "verify", "--dir", cas_d, "--format=json"]);
    assert(r_sv2.code != 0 && find(r_sv2.out[..], "\"corrupt\":1") >= 0);

    pass("3_sdlc_verify_coordinator_and_store_verify");
}

fn test_4_gmem_wave5b_cp211_and_init_agentic() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    let g: const u8[:] = gbin[..];

    // 4a. `gmem help --agent` embeds `docs/agents.md` cleanly!
    let r_ha = proc::run([g, "run", "--cache", "tools/cli/gmem.goose", "--", "help", "--agent"]);
    assert(r_ha.code == 0 && r_ha.out.len > 200);

    // 4b. `gmem find --sig`, `gmem sdlc leaderboard`, `gmem sdlc ask`:
    let r_fs = proc::run([g, "run", "--cache", "tools/cli/gmem.goose", "--", "find", "--sig", "pure ", "--dir", "packages/gfork_mem", "--top", "5", "--json"]);
    assert(r_fs.code == 0 && find(r_fs.out[..], "\"mode\":\"sig\"") >= 0);
    let r_lb = proc::run([g, "run", "--cache", "tools/cli/gmem.goose", "--", "sdlc", "leaderboard", "--json", "--dir", "."]);
    assert(r_lb.code == 0 && find(r_lb.out[..], "KOLMO-UNSLOP") >= 0);
    let r_ak = proc::run([g, "run", "--cache", "tools/cli/gmem.goose", "--", "sdlc", "ask", "--json", "--dir", "."]);
    assert(r_ak.code == 0 && find(r_ak.out[..], "\"sub\":\"ask\"") >= 0);

    // 4c. Minimalist 3-root-entry `goose init --agentic` + structural `.mcp.json` / `AGENTS.md` merge!
    let adir = ".work/w5b_agentic_proj";
    let _ = fs::remove_tree(adir);
    let _ = fs::make_dirs(adir);
    assert(write_file(".work/w5b_agentic_proj/.mcp.json", "{\"mcpServers\":{\"other\":{\"command\":\"echo\"}}}\n"));
    let r_in = proc::run([g, "init", adir, "--agentic", "--skills"]);
    assert(r_in.code == 0);
    assert(file_exists(".work/w5b_agentic_proj/AGENTS.md"));
    assert(file_exists(".work/w5b_agentic_proj/.mcp.json"));
    assert(file_exists(".work/w5b_agentic_proj/.gfork/store.v1"));
    assert(file_exists(".work/w5b_agentic_proj/.gfork/.gitignore"));
    assert(file_exists(".work/w5b_agentic_proj/.gfork/.gitattributes"));
    assert(file_exists(".work/w5b_agentic_proj/.agents/skills/gfork-cli/SKILL.md"));
    assert(file_exists(".work/w5b_agentic_proj/.agents/skills/tla-review/SKILL.md"));
    var mcp_raw: u8[>..] = [];
    assert(read_file(".work/w5b_agentic_proj/.mcp.json", mcp_raw));
    assert(find(mcp_raw[..], "\"other\"") >= 0 && find(mcp_raw[..], "\"gmem\"") >= 0);
    let _ = fs::remove_tree(adir);

    pass("4_gmem_wave5b_cp211_and_init_agentic");
}

fn main() {
    print("=== Stage 53A Wave 5B Verification (CP-210b + CP-211 + ZEDC + VERIF) ===");
    test_1_verif_soundness_and_zedc_unslop_cpp();
    test_2_sdlc_sm_meta_and_inverse_metal_oracle();
    test_3_sdlc_verify_coordinator_and_store_verify();
    test_4_gmem_wave5b_cp211_and_init_agentic();
    print("=== Stage 53A Wave 5B Verify: 4/4 PASS ===");
}
