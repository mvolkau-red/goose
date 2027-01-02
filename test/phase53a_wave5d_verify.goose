// Stage 53A Wave 5D Verification Suite (`53A-SEC-TAINT` field-sensitive `#record`, `53A-STATS`, `53A-FOLD-OVERLAP`):
import std, os, fs, proc;
import gfork_records;
import gfork_mem;
#import gfork_records;

#record #policy(read = "owner", write = "owner", shared_view = false)
struct SecretNoteRec {
    #pk id:    i64,
    owner_id:  i64,
    #secret note: u8[],
}

#insert #run gfork_records::emit_records();
#insert #run gfork_records::emit_policies_and_migrations();

fn pass(name: const u8[:]) { print("  PASS: ", name); }

fn test_1_field_sensitive_record_secret_arena() {
    // 1a. Inserting a `#secret` string field into `SecretNoteRecTable` MUST NOT poison `t` or public `id`/`owner_id`!
    var tbl = SecretNoteRecTable {};
    let row = SecretNoteRec_insert(tbl, 10, 42, "classified-payload");
    assert(row == 0);
    assert(SecretNoteRec_by_pk(tbl, 10) == 0);
    assert(tbl.hot[0].id == 10 && tbl.hot[0].owner_id == 42);

    // 1b. Reading the `#secret` field via `_view_note` MUST remain `#secret`-tainted and fail `goose check` on `print`!
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    let g: const u8[:] = gbin[..];
    let _ = fs::make_dirs(".work/w5d_taint");
    let bad_p = ".work/w5d_taint/leak_rec.goose";
    assert(write_file(bad_p, "import std, gfork_records;\n#import gfork_records;\n#record\nstruct SecRec { #pk id: i64, #secret body: u8[] }\n#insert #run gfork_records::emit_records();\nfn main() {\n    var t = SecRecTable {};\n    let r = SecRec_insert(t, 1, \"topsecret\");\n    print(SecRec_view_body(t, r));\n}\n"));
    let rr = proc::run([g, "check", bad_p]);
    assert(rr.code != 0 && find(rr.err[..], "#secret taint violation") >= 0);

    // 1c. Soundness regression: writing `#secret` into a non-secret struct field via mutable ref MUST still be caught!
    let bad_ref = ".work/w5d_taint/leak_mutref.goose";
    assert(write_file(bad_ref, "import std, secret;\nstruct PubBox { a: u64 = 0 }\nfn stash(dst: PubBox&, k: u64) { dst.a = k; }\nfn main() {\n    let s = secret::u64_wrap(99);\n    var b = PubBox {};\n    stash(b, s.val);\n    print(b.a);\n}\n"));
    let rr2 = proc::run([g, "check", bad_ref]);
    assert(rr2.code != 0 && find(rr2.err[..], "#secret taint violation") >= 0);
    let _ = fs::remove_tree(".work/w5d_taint");
    pass("1_field_sensitive_record_secret_arena");
}

fn test_2_sdlc_stats_and_researcher_wake_polish() {
    let dir = ".work/w5d_stats";
    let _ = fs::remove_tree(dir);
    assert(fs::make_dirs(dir));
    var st = gfork_mem::SdlcState {};
    var ev = gfork_mem::SdlcEvent { rev: 1, max_wip: 2, max_vq: 2, has_weights: true, .. };
    ev.kind.append("CHARTER"); ev.id.append("charter:main"); ev.status.append("CONTRACTED");
    ev.actor.append("human"); ev.tier.append("user"); ev.title.append("Charter");
    // 365-byte ethos (>300B old cap, <=400B new cap!) must NOT truncate at 300B!
    ev.summary.append("DX 95/5 singularity (best sensible default + clean 5% custom unblock); 98/2 verified by default; maximal cross-pillar synergy, emergent free features, idea fusion and superseding ad-hoc code; perf=enabler (never bench-tricking); remote_exp=auto-for-metal; 0 kw/4-sigil/0 new stdlib; Trio->apply/drop (revivable); 3-rd /ponytails+Gen+Mutants; END_MARKER_360B_VISIBLE_NOW");
    assert(ev.summary.len > 320 && ev.summary.len <= 400);
    var eh: u8[>..] = [];
    assert(gfork_mem::sdlc_emit_inbox(dir, ev, eh));
    assert(gfork_mem::sdlc_load_state(dir, st));

    var ch: u8[>..] = [];
    let ctok = gfork_mem::sdlc_format_charter_slice(st, "researcher", "0123456789abcdef", ch);
    assert(ctok <= 195);
    assert(find(ch[..], "END_MARKER_360B_VISIBLE_NOW") >= 0);
    assert(find(ch[..], "synergy/fusion/emergent-features") >= 0);
    assert(find(ch[..], "remote_exp=auto-for-metal") >= 0);

    // Log 2 episodes (1 steer_tier=3 teach, 1 steer_tier=0) and verify `sdlc_format_stats` (text + JSON)!
    assert(gfork_mem::sdlc_append_episode(dir, "fold", "T1", "53A", "PASS", 3, "fusion:combine", 1, st.mmr_root));
    assert(gfork_mem::sdlc_append_episode(dir, "merge", "T1", "53A", "MERGED", 0, "", 1, st.mmr_root));
    var out_t: u8[>..] = [];
    var out_j: u8[>..] = [];
    gfork_mem::sdlc_format_stats(dir, st, false, out_t);
    gfork_mem::sdlc_format_stats(dir, st, true, out_j);
    assert(find(out_t[..], "live=2") >= 0 && find(out_t[..], "steer_tier3_teach=1") >= 0);
    assert(find(out_j[..], "\"episodes\":2") >= 0 && find(out_j[..], "\"teach_tier3\":1") >= 0);
    assert(find(out_j[..], "\"max_savi_wealth\":") >= 0 && find(out_j[..], "\"best_mdl_gain\":") >= 0);

    let _ = fs::remove_tree(dir);
    pass("2_sdlc_stats_and_researcher_wake_polish");
}

fn test_3_fold_overlap_cone_and_sketch256_supersession() {
    let dir = ".work/w5d_overlap";
    let _ = fs::remove_tree(dir);
    assert(fs::make_dirs(dir));
    var eh: u8[>..] = [];

    // Seed an active CONTRACTED ticket `OLD-1` on cone `stdlib/http.goose,stdlib/web_rt.goose`.
    var e1 = gfork_mem::SdlcEvent { rev: 1, .. };
    e1.kind.append("REQ"); e1.id.append("OLD-1"); e1.status.append("CONTRACTED"); e1.stage.append("53A");
    e1.cone.append("stdlib/http.goose,stdlib/web_rt.goose"); e1.actor.append("human"); e1.tier.append("user");
    e1.title.append("Ad-hoc HTTP header check");
    e1.summary.append("Add ad-hoc duplicate HTTP request header parsing validation inside web runtime proactor loop");
    assert(gfork_mem::sdlc_emit_inbox(dir, e1, eh));

    // Seed a PROPOSED ticket `NEW-CONE` overlapping `stdlib/http.goose`.
    var e2 = gfork_mem::SdlcEvent { rev: 1, .. };
    e2.kind.append("REQ"); e2.id.append("NEW-CONE"); e2.status.append("PROPOSED"); e2.stage.append("53A");
    e2.cone.append("stdlib/http.goose"); e2.actor.append("agent"); e2.tier.append("draft");
    e2.title.append("Unified HTTP framing");
    e2.summary.append("Completely different wording about RFC 9113 HPACK cookie coalescing and stream caps");
    assert(gfork_mem::sdlc_emit_inbox(dir, e2, eh));

    // Seed a PROPOSED ticket `NEW-SIM` with disjoint cone but near-identical summary (`Sketch256 >= 0.80`)!
    var e3 = gfork_mem::SdlcEvent { rev: 1, .. };
    e3.kind.append("REQ"); e3.id.append("NEW-SIM"); e3.status.append("PROPOSED"); e3.stage.append("53A");
    e3.cone.append("stdlib/other_file.goose"); e3.actor.append("agent"); e3.tier.append("draft");
    e3.title.append("Similar summary check");
    e3.summary.append("Add ad-hoc duplicate HTTP request header parsing validation inside web runtime proactor loop!");
    assert(gfork_mem::sdlc_emit_inbox(dir, e3, eh));

    // 3a. Cross-platform normalized cone overlap (`\` vs `./` vs `/`) MUST block by default with `OVERLAP_WARNING`!
    assert(gfork_mem::sdlc_cones_overlap("stdlib\\http.goose", "./stdlib/http.goose"));
    assert(gfork_mem::sdlc_cones_overlap("stdlib//", "stdlib/http.goose"));
    var res = gfork_mem::FoldResult {};
    let ok_block = gfork_mem::sdlc_fold(dir, "NEW-CONE", "", "", "test:ov", "human", true, "", res);
    assert(!ok_block && res.overlap_warnings >= 1 && res.overlap_blocked == 1 && res.revival_err == 0 &&
           find(res.msg[..], "OVERLAP_WARNING") >= 0);

    // 3a2. Invalid `--supersede` (unknown ID) MUST fail closed BEFORE mutating disk!
    let ok_bad_sup = gfork_mem::sdlc_fold(dir, "NEW-CONE", "", "", "test:badsup", "human", true, "", res, "DOES-NOT-EXIST", false);
    assert(!ok_bad_sup && res.superseded == 0 && find(res.msg[..], "invalid --supersede") >= 0);

    // 3b. Sketch256 summary similarity overlap MUST also block by default with `OVERLAP_WARNING`!
    let ok_sim = gfork_mem::sdlc_fold(dir, "NEW-SIM", "", "", "test:sim", "human", true, "", res);
    assert(!ok_sim && res.overlap_warnings >= 1 && find(res.msg[..], "OVERLAP_WARNING") >= 0);

    // 3c. `--force-overlap` allows `NEW-SIM` while still recording `overlap_warnings >= 1`!
    let ok_force = gfork_mem::sdlc_fold(dir, "NEW-SIM", "", "", "test:force", "human", true, "", res, "", true);
    assert(ok_force && res.accepted == 1 && res.overlap_warnings >= 1);

    // 3d. `--supersede OLD-1` buries `OLD-1` (`KILLED`) and accepts `NEW-CONE` cleanly (`0` overlap warnings)!
    let ok_sup = gfork_mem::sdlc_fold(dir, "NEW-CONE", "", "", "test:sup", "human", true, "", res, "OLD-1", false);
    assert(ok_sup && res.superseded == 1 && res.accepted == 1 && res.overlap_warnings == 0);
    var st = gfork_mem::SdlcState {};
    assert(gfork_mem::sdlc_load_state(dir, st));
    let i_old = gfork_mem::sdlc_find_entity(st, "OLD-1");
    let i_new = gfork_mem::sdlc_find_entity(st, "NEW-CONE");
    assert(i_old >= 0 && gfork_mem::sdlc_str(st, st.entities[i_old].status) == "KILLED");
    assert(i_new >= 0 && gfork_mem::sdlc_str(st, st.entities[i_new].status) == "CONTRACTED");

    let _ = fs::remove_tree(dir);
    pass("3_fold_overlap_cone_and_sketch256_supersession");
}

fn main() {
    print("=== Stage 53A Wave 5D Verification (`53A-SEC-TAINT` + `53A-STATS` + `53A-FOLD-OVERLAP`) ===");
    test_1_field_sensitive_record_secret_arena();
    test_2_sdlc_stats_and_researcher_wake_polish();
    test_3_fold_overlap_cone_and_sketch256_supersession();
    print("=== Stage 53A Wave 5D Verify: 3/3 PASS ===");
}
