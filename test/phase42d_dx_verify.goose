// Phase 42 Stage 42D Verification Suite:
//   1. Fusion 1: Shared `comptime::PtrHash` kit (`web_routes` & `gfork_sm` parity, bijection, edge cases).
//   2. Fusion 2: CALM Theorem Concern #8 (`prune_vsr_consensus` + `commit_step_calm` local WAL + `0x03` delta + fail-closed).
//   3. Fusion 3: Static Z3 `#migrate` invariant proofs (`__z3_migrate_*` PASS on valid, REFUTED on broken).
//   4. Fusion 4: Cross-boundary `#policy` anti-slop (`[dead-policy]`, `[redundant-policy-recheck]`, clean pass, `#secret` exempt).
//   5. Shape 3: `tla::emit_skeleton` on real `docs/design/gpu_stream.tla` (`\E`, indexed `state[s]`, primed-RHS non-pollution,
//               `@spec::refines` completeness gate PASS & negative missing-action compile-fail).
//   6. `tla_prove1` persistent CAS cache in `tools/tla/auto.goose` (positive + negative cold/warm parity).
//   7. Flagships: `examples/live_auction.goose` (formatted <=260 LOC, `--unslop`, `--release --split 4` 0B strip)
//                 & `bench/fourneau/conduit_dx.goose` (formatted <=500 LOC, `--unslop`, `--selftest`, live HTTP Conduit+Dragrace parity).

import std, os, fs, proc, time, comptime, sim, storage_sim, gfork_core, gfork_kv, gfork_stream, flow, web_routes, http_client;
import gfork_sm from "../packages/gfork_sm";

var g_pass: i64 = 0;
var g_fail: i64 = 0;

fn check(cond: bool, label: const u8[:], detail: const u8[:] = "") {
    if cond {
        print("PASS: ", label);
        g_pass += 1;
    } else {
        print("FAIL: ", label);
        if detail.len > 0 { print("  ", detail); }
        g_fail += 1;
    }
}

fn find_goose_bin() -> u8[>..] {
    #if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { return str("build_win/goose.exe"); }
    } else {
        if file_exists("/home/dadhi/goose_wsl_mod/goose") { return str("/home/dadhi/goose_wsl_mod/goose"); }
        if file_exists("build/goose") { return str("build/goose"); }
    }
    return str("goose");
}

fn find_auto_bin() -> u8[>..] {
    #if TARGET_OS == "windows" {
        if file_exists("build_win/tla_auto.exe") { return str("build_win/tla_auto.exe"); }
    } else {
        if file_exists("build/tla_auto") { return str("build/tla_auto"); }
    }
    return str("");
}

fn run_cmd(argv: (const u8[:])[:], env_nul: const u8[:] = "") -> i64, u8[>..] {
    let res = proc::run(argv, "", env_nul);
    var combined: u8[>..] = [];
    combined.append(res.out[..]);
    if res.err.len > 0 {
        if combined.len > 0 { combined.push('\n'); }
        combined.append(res.err[..]);
    }
    return res.code, combined;
}

fn run_auto(abin: const u8[:], gbin: const u8[:], extra: (const u8[:])[:], env_nul: const u8[:]) -> i64, u8[>..] {
    var av: (const u8[:])[>..] = [];
    if abin.len > 0 {
        av.push(abin);
    } else {
        av.push(gbin);
        av.push("run");
        av.push("tools/tla/auto.goose");
        av.push("--");
    }
    av.push("--goose");
    av.push(gbin);
    for a in extra { av.push(a); }
    return run_cmd(av[..], env_nul);
}

fn find_file_with_ext(dir: const u8[:], ext: const u8[:], out_path: u8[>..]&) -> bool {
    out_path.clear();
    var buf: u8[>..] = [];
    if !fs::walk_dir(dir, buf) { return false; }
    var pos: i64 = 0;
    while pos < buf.len {
        var end = pos;
        while end < buf.len && buf[end] != 0 && buf[end] != '\n' { end += 1; }
        let p = buf[pos..end];
        if p.len >= ext.len && p[p.len - ext.len..] == ext {
            out_path.append(p);
            return true;
        }
        pos = end + 1;
    }
    return false;
}

fn count_lines(path: const u8[:]) -> i64 {
    let data, ok = read_file(path);
    if !ok || data.len == 0 { return -1; }
    var lines: i64 = 1;
    for i in 0..data.len {
        if data[i] == '\n' && i + 1 < data.len { lines += 1; }
    }
    return lines;
}

fn norm_slash(s: const u8[:], out: u8[>..]&) {
    out.clear();
    for c in s { out.push(if c == '\\' { '/' } else { c }); }
}

struct CalmCounter {
    id:    i64 = 1,
    total: i64 = 0,
}

fn main() {
    let gbin_b = find_goose_bin();
    let gbin: const u8[:] = gbin_b[..];
    var td: u8[>..] = []; let ok_td = temp_dir(td);
    assert(ok_td);
    var tmp_dir: u8[>..] = [];
    fs::join(tmp_dir, td[..], str("gfork_p42d_", pid())[..]);
    let _ = fs::remove_tree(tmp_dir[..]);
    assert(fs::make_dirs(tmp_dir[..]));
    defer { let _ = fs::remove_tree(tmp_dir[..]); };

    var root_norm: u8[>..] = [];
    norm_slash(cwd()[..], root_norm);

    // =========================================================================
    // 1. Fusion 1: Shared `comptime::PtrHash` Kit & Cross-Module Parity
    // =========================================================================
    let keys: (const u8[:])[12] = [
        "alpha", "beta", "gamma", "delta", "epsilon", "zeta",
        "eta", "theta", "iota", "kappa", "lambda", "mu",
    ];
    var hashes: u64[>..] = [];
    var parity_ok = true;
    for k in keys {
        let h_ct = ptrhash_fnv1a(k);
        let h_w  = web::ptr_fnv1a(k);
        let h_s  = sm::ptr_fnv1a(k);
        if h_ct != h_w || h_ct != h_s { parity_ok = false; }
        hashes.push(h_ct);
    }
    var pilots: u8[>..] = [];
    var slot_map: i64[>..] = [];
    var nb: i64 = 0;
    var cap: i64 = 0;
    let solved = ptrhash_solve(hashes[..], nb, cap, pilots, slot_map);
    var bij_ok = solved && nb > 0 && cap >= keys.len && (cap & (cap - 1)) == 0 && pilots.len == nb && slot_map.len == cap;
    if bij_ok {
        let bmask = (nb - 1) as! u64;
        let smask = (cap - 1) as! u64;
        for i in 0..keys.len {
            let h = hashes[i];
            let b = (h & bmask) as i64;
            let sl = ptrhash_slot(h, pilots[b], smask);
            let sl_w = web::ptr_slot(h, pilots[b], smask);
            let sl_s = sm::ptr_slot(h, pilots[b], smask);
            if sl < 0 || sl >= cap || sl != sl_w || sl != sl_s || slot_map[sl] != i {
                bij_ok = false;
                break;
            }
        }
    }
    let np2_ok = ptrhash_next_pow2(0) == 1 && ptrhash_next_pow2(1) == 1 &&
                 ptrhash_next_pow2(15) == 16 && ptrhash_next_pow2(16) == 16 && ptrhash_next_pow2(17) == 32;
    let h2_a = ptrhash_fnv1a2("GET", "/api/articles");
    let h2_b = ptrhash_fnv1a2("POST", "/api/articles");
    // Pilot-mixing proof: synthetic hashes with identical low 16 bits `(k << 20) | 7` MUST solve cleanly via pilots
    // AND produce distinct slots across pilots (unsolvable if `ptrhash_slot` ignores `pilot`!).
    let syn_h: u64[8] = [
        (1 as u64 << 20) | 7, (2 as u64 << 20) | 7, (3 as u64 << 20) | 7, (4 as u64 << 20) | 7,
        (5 as u64 << 20) | 7, (6 as u64 << 20) | 7, (7 as u64 << 20) | 7, (8 as u64 << 20) | 7,
    ];
    var syn_p: u8[>..] = [];
    var syn_s: i64[>..] = [];
    var syn_nb: i64 = 0;
    var syn_cap: i64 = 0;
    let syn_ok = ptrhash_solve(syn_h[..], syn_nb, syn_cap, syn_p, syn_s) &&
                 syn_cap <= 64 && cap <= 2 * ptrhash_next_pow2(keys.len) &&
                 (ptrhash_slot(hashes[0], 0, 15) != ptrhash_slot(hashes[0], 1, 15) ||
                  ptrhash_slot(hashes[0], 0, 15) != ptrhash_slot(hashes[0], 2, 15));
    check(parity_ok && bij_ok && np2_ok && h2_a != h2_b && syn_ok,
          "1a: shared comptime::PtrHash kit bijection + pilot mixing + web_routes/gfork_sm exact parity + next_pow2");

    // =========================================================================
    // 2. Fusion 2: CALM Theorem Concern #8 (`prune_vsr_consensus` + `commit_step_calm`)
    // =========================================================================
    let p_def = flow::compute_prune_plan(flow::StepMeta {});
    let p_ok = flow::compute_prune_plan(flow::StepMeta {
        n_ev: 1, n_fx: 0, has_comm_law: true, has_assoc_law: true, has_idem_law: true,
        has_infl_law: true, has_non_monotone_guard: false, topology: "service", ..
    });
    let p_no_infl = flow::compute_prune_plan(flow::StepMeta {
        n_ev: 1, n_fx: 0, has_comm_law: true, has_assoc_law: true, has_idem_law: true,
        has_infl_law: false, has_non_monotone_guard: false, topology: "service", ..
    });
    let p_non_mono = flow::compute_prune_plan(flow::StepMeta {
        n_ev: 1, n_fx: 0, has_comm_law: true, has_assoc_law: true, has_idem_law: true,
        has_infl_law: true, has_non_monotone_guard: true, topology: "service", ..
    });
    let p_has_fx = flow::compute_prune_plan(flow::StepMeta {
        n_ev: 1, n_fx: 1, has_comm_law: true, has_assoc_law: true, has_idem_law: true,
        has_infl_law: true, has_non_monotone_guard: false, topology: "service", ..
    });
    let p_no_semi = flow::compute_prune_plan(flow::StepMeta {
        n_ev: 1, n_fx: 0, has_comm_law: true, has_assoc_law: false, has_idem_law: true,
        has_infl_law: true, has_non_monotone_guard: false, topology: "service", ..
    });
    check(!p_def.prune_vsr_consensus && p_ok.prune_vsr_consensus &&
          !p_no_infl.prune_vsr_consensus && !p_non_mono.prune_vsr_consensus &&
          !p_has_fx.prune_vsr_consensus && !p_no_semi.prune_vsr_consensus,
          "2a: CALM Concern #8 prune_vsr_consensus true ONLY for monotone join-semilattice with 0 Fx & 0 non-monotone guards");

    var s = sim::Sim {}; sim::init_seed(s, 4242, 20000);
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig { n_shards: 2, wal_zone_bytes: 131072, disk_cap_bytes: 524288 }));
    var part = gfork_stream::StreamPartition {};
    assert(gfork_stream::partition_init(part, "calm_gossip", 3));
    let no_fx: i64 = 0;
    let lsn0 = kv.global_lsn;
    let off0 = part.next_offset;
    let l_calm, _, app_calm, elided_calm, ok_calm = flow::commit_step_calm(
        kv, core, dev, s, part, "cnt/1", "", CalmCounter { id: 1, total: 42 }, true, false, no_fx, p_ok, "service"
    );
    let off_after_calm = part.next_offset;
    var idem_tmp: u8[>..] = [];
    let calm_idem_found, calm_idem_ok = gfork_kv::kv_get(kv, core, dev, s, "_flow_idem/5:cnt/1:", idem_tmp);
    var cm = gfork_stream::ClaimedMsg {};
    let claimed = gfork_stream::claim_wal(part, core, dev, s, time::MonoNs { ns: 1 }, 1, 1000, cm);
    let delta_tag_ok = claimed && cm.payload.len > 5 && cm.payload[0] == 3 && find_bytes(cm.payload[..], "cnt/1") >= 0;
    var loaded_cnt = CalmCounter {};
    let lf, lok = flow::load_state_typed(kv, core, dev, s, "cnt/1", loaded_cnt);
    // Even if caller passes `p_ok`, setting `has_fx = true` MUST fail closed to strict VSR (`elided == false`) & keep `_idem`!
    let l_fx, _, app_fx, elided_fx, ok_fx = flow::commit_step_calm(
        kv, core, dev, s, part, "cnt/2", "fx-idem-1", CalmCounter { id: 2, total: 99 }, true, true, no_fx, p_ok, "service"
    );
    idem_tmp.clear();
    let fx_idem_found, fx_idem_ok = gfork_kv::kv_get(kv, core, dev, s, "_flow_idem/5:cnt/2:fx-idem-1", idem_tmp);
    // Empty `obj_id`, invalid topology, and `prune_vsr_consensus && !prune_idem && idem_id == ""` MUST fail closed!
    let _, _, _, _, bad_id = flow::commit_step_calm(kv, core, dev, s, part, "", "", CalmCounter {}, true, false, no_fx, p_ok, "service");
    let _, _, _, _, bad_tp = flow::commit_step_calm(kv, core, dev, s, part, "cnt/3", "", CalmCounter {}, true, false, no_fx, p_ok, "bogus");
    let _, _, app_ro, elid_ro, ok_ro = flow::commit_step_calm(kv, core, dev, s, part, "cnt/ro", "", CalmCounter {}, false, false, no_fx, p_ok, "service");
    let _, _, app_nm, elid_nm, ok_nm = flow::commit_step_calm(kv, core, dev, s, part, "cnt/nm", "nm-1", CalmCounter { id: 3, total: 5 }, true, false, no_fx, p_non_mono, "service");
    let p_no_idem_prune = flow::StepPrunePlan { prune_vsr_consensus: true, prune_idem: false, .. };
    let _, _, _, _, bad_noidem = flow::commit_step_calm(kv, core, dev, s, part, "cnt/ni", "", CalmCounter {}, true, false, no_fx, p_no_idem_prune, "service");
    var d2b: u8[>..] = [];
    let ok_2b = ok_calm && app_calm && elided_calm && l_calm > lsn0 && off_after_calm == off0 + 1 && part.next_offset == off0 + 2 &&
                calm_idem_ok && !calm_idem_found && delta_tag_ok && lf && lok && loaded_cnt.total == 42 &&
                ok_fx && app_fx && !elided_fx && l_fx > l_calm && fx_idem_ok && fx_idem_found &&
                !bad_id && !bad_tp && ok_ro && !app_ro && !elid_ro && ok_nm && app_nm && !elid_nm && !bad_noidem;
    if !ok_2b {
        format(d2b, "ok_c=", ok_calm, " app_c=", app_calm, " elid_c=", elided_calm, " l=", l_calm, "/", lsn0,
               " off=", part.next_offset, "/", off0, " ci=", calm_idem_ok, "/", calm_idem_found,
               " dt=", claimed, "/", delta_tag_ok, " lf=", lf, "/", lok, "/", loaded_cnt.total,
               " fx=", ok_fx, "/", app_fx, "/", elided_fx, "/", l_fx, " fxi=", fx_idem_ok, "/", fx_idem_found,
               " bad=", bad_id, "/", bad_tp);
    }
    check(ok_2b,
          "2b: commit_step_calm local WAL (0 _idem + 0x03 CRDT delta) + fail-closed on has_fx (keeps _idem)/bad_id/bad_topo", d2b[..]);

    // =========================================================================
    // 3. Fusion 3: Static Z3 `#migrate` Invariant Proofs (`gfork_records.goose`)
    // =========================================================================
    let f_mig_ok = str(tmp_dir[..], "/t_mig_ok.goose");
    let mig_ok_src = str(
        "import std, app, gfork_records;\n",
        "#insert #run app::wire([gfork_records::p()], BUILD_MODE);\n",
        "#record sealed struct UserV1 invariant self.age >= 18 && ('\"' != 'a') { #pk id: i64, age: i64 }\n",
        "#record sealed struct UserV2 invariant self.age >= 18 && self.tier >= 1 && ('\"' != 'a') { #pk id: i64, age: i64, tier: i64 }\n",
        "#migrate(from = \"UserV1\", to = \"UserV2\")\n",
        "pure fn mig_user_ok(old: UserV1) -> UserV2 {\n",
        "    return UserV2 { id: old.id, age: old.age, tier: 1 };\n",
        "}\n",
        "fn main() { let u = __z3_migrate_mig_user_ok(UserV1 { id: 1, age: 21 }); assert(u.age == 21 && u.tier == 1); print(\"MIG_OK\"); }\n"
    );
    assert(write_file(f_mig_ok[..], mig_ok_src[..]));
    let rc_mok, o_mok = run_cmd([gbin, "check", f_mig_ok[..], "--contracts-report"]);
    let rc_mrun, o_mrun = run_cmd([gbin, "run", f_mig_ok[..]]);
    check(rc_mok == 0 && find_bytes(o_mok[..], "requires proved") >= 0 &&
          find_bytes(o_mok[..], "ensures proved") >= 0 && rc_mrun == 0 && find_bytes(o_mrun[..], "MIG_OK") >= 0,
          "3a: valid #migrate emits __z3_migrate_* (char-quote safe) and Z3 proves target invariant preservation", o_mok[..]);

    let f_mig_bad = str(tmp_dir[..], "/t_mig_bad.goose");
    let mig_bad_src = str(
        "import std, app, gfork_records;\n",
        "#insert #run app::wire([gfork_records::p()], BUILD_MODE);\n",
        "#record sealed struct UserV1 invariant self.age >= 18 { #pk id: i64, age: i64 }\n",
        "#record sealed struct UserV2 invariant self.age >= 18 && self.tier >= 1 { #pk id: i64, age: i64, tier: i64 }\n",
        "#migrate(from = \"UserV1\", to = \"UserV2\")\n",
        "pure fn mig_user_bad(old: UserV1) -> UserV2 {\n",
        "    return UserV2 { id: old.id, age: old.age - 5, tier: 1 };\n",
        "}\n",
        "fn main() { let _ = __z3_migrate_mig_user_bad(UserV1 { id: 1, age: 25 }); }\n"
    );
    assert(write_file(f_mig_bad[..], mig_bad_src[..]));
    let rc_mbad, o_mbad = run_cmd([gbin, "check", f_mig_bad[..], "--verdict=claims"]);
    let _, o_mrep = run_cmd([gbin, "check", f_mig_bad[..], "--contracts-report"]);
    check((rc_mbad != 0 || find_bytes(o_mbad[..], "verdict: FAIL") >= 0) &&
          find_bytes(o_mrep[..], "t_mig_bad.run1.run2.goose") >= 0 && find_bytes(o_mrep[..], "kept") >= 0,
          "3b-neg: broken #migrate violating target invariant is specifically refuted on __z3_migrate_* by Z3", o_mrep[..]);

    // =========================================================================
    // 4. Fusion 4: Cross-Boundary `#policy` Anti-Slop (`checks.goose` Check 5)
    // =========================================================================
    let f_slop_dead = str(tmp_dir[..], "/t_slop_dead.goose");
    let slop_dead_src = str(
        "import std, app, gfork_records, checks;\n",
        "#import checks;\n",
        "#insert #run app::wire([gfork_records::p()], BUILD_MODE);\n",
        "#check #run checks::anti_slop(120, true);\n",
        "#record #policy(read = \"owner\", write = \"owner\")\n",
        "struct DeadRec { #pk id: i64, owner_id: i64 }\n",
        "fn main() { var t = DeadRecTable { .. }; let _ = DeadRec_insert(t, 1, 7); }\n"
    );
    assert(write_file(f_slop_dead[..], slop_dead_src[..]));
    let rc_sd, o_sd = run_cmd([gbin, "check", f_slop_dead[..]]);
    check(rc_sd != 0 && find_bytes(o_sd[..], "[dead-policy]") >= 0 && find_bytes(o_sd[..], "DeadRec") >= 0,
          "4a-neg: checks::anti_slop(true) catches [dead-policy] when DeadRec_can_* is uncalled (ignoring __z3_policy_*)", o_sd[..]);

    let f_slop_red = str(tmp_dir[..], "/t_slop_red.goose");
    let slop_red_src = str(
        "import std, app, gfork_records, oidc, checks;\n",
        "#import checks;\n",
        "#insert #run app::wire([gfork_records::p()], BUILD_MODE);\n",
        "#check #run checks::anti_slop(120, true);\n",
        "#record #policy(read = \"owner\", write = \"owner\")\n",
        "struct DocRec { #pk id: i64, owner_id: i64 }\n",
        "pure fn inner_load(owner_id: i64, uid: i64) -> bool {\n",
        "    return DocRec_can_read(owner_id, uid, false);\n",
        "}\n",
        "pure fn route_doc(v: oidc::VerifiedViewer) -> bool {\n",
        "    let uid: i64 = if oidc::viewer_sub(v).len > 0 { 7 } else { 0 };\n",
        "    if !DocRec_can_read(7, uid, false) { return false; }\n",
        "    return inner_load(7, uid);\n",
        "}\n",
        "fn main() { let _ = route_doc(oidc::empty_viewer()); let _ = DocRec_can_write(7, 7, false); }\n"
    );
    assert(write_file(f_slop_red[..], slop_red_src[..]));
    let rc_sr, o_sr = run_cmd([gbin, "check", f_slop_red[..]]);
    check(rc_sr != 0 && find_bytes(o_sr[..], "[redundant-policy-recheck]") >= 0 && find_bytes(o_sr[..], "DocRec_can_read") >= 0,
          "4b-neg: checks::anti_slop(true) catches [redundant-policy-recheck] across VerifiedViewer route -> callee", o_sr[..]);

    let f_slop_ok = str(tmp_dir[..], "/t_slop_ok.goose");
    let slop_ok_src = str(
        "import std, app, gfork_records, oidc, checks;\n",
        "#import checks;\n",
        "#insert #run app::wire([gfork_records::p()], BUILD_MODE);\n",
        "#check #run checks::anti_slop();\n",
        "struct KeyBox { #secret k: i64 = 0 }\n",
        "#record #policy(read = \"owner\", write = \"owner\")\n",
        "struct CleanRec { #pk id: i64, owner_id: i64 }\n",
        "#record #policy(read = \"owner\", write = \"owner\")\n",
        "struct SecretRec { #pk id: i64, owner_id: i64, #secret key_val: i64 }\n",
        "#record #policy(read = \"owner\", write = \"owner\")\n",
        "struct TransSecRec { #pk id: i64, owner_id: i64, kb: KeyBox }\n",
        "pure fn inner_secret(owner_id: i64, uid: i64) -> bool {\n",
        "    return SecretRec_can_read(owner_id, uid, false) && TransSecRec_can_read(owner_id, uid, false);\n",
        "}\n",
        "pure recursive fn route_ok(v: oidc::VerifiedViewer, depth: i64) -> bool {\n",
        "    let uid: i64 = if oidc::viewer_sub(v).len > 0 { 7 } else { 0 };\n",
        "    if !CleanRec_can_read(7, uid, false) || !CleanRec_can_write(7, uid, false) { return false; }\n",
        "    if depth > 0 { return route_ok(v, depth - 1); }\n",
        "    if !SecretRec_can_read(7, uid, false) || !SecretRec_can_write(7, uid, false) { return false; }\n",
        "    if !TransSecRec_can_read(7, uid, false) || !TransSecRec_can_write(7, uid, false) { return false; }\n",
        "    return inner_secret(7, uid);\n",
        "}\n",
        "fn main() { let _ = route_ok(oidc::empty_viewer(), 1); }\n"
    );
    assert(write_file(f_slop_ok[..], slop_ok_src[..]));
    let rc_sok, o_sok = run_cmd([gbin, "check", f_slop_ok[..]]);
    check(rc_sok == 0 && find_bytes(o_sok[..], "[dead-policy]") < 0 && find_bytes(o_sok[..], "[redundant-policy-recheck]") < 0,
          "4c: checks::anti_slop passes clean enforced policy, self-recursive route, & direct/transitive #secret exemption", o_sok[..]);

    // =========================================================================
    // 5. Shape 3: `tla::emit_skeleton` on Real `docs/design/gpu_stream.tla`
    // =========================================================================
    let f_sk_ok = str(tmp_dir[..], "/t_gpu_skeleton_ok.goose");
    var sk_ok: u8[>..] = [];
    sk_ok.append("import std, spec, tla;\n#import tla;\n");
    format(sk_ok, "#insert #run { let src, ok = read_file(\"", root_norm[..], "/docs/design/gpu_stream.tla\"); assert(ok); tla::emit_skeleton(src[..], \"GpuStream\"); };\n");
    sk_ok.append("@spec::refines(\"GpuStream::AllocSlot\") fn r_alloc() -> bool { return GpuStream_guard(GpuStream_Phase.FREE, GpuStream_Action.AllocSlot); }\n");
    sk_ok.append("@spec::refines(\"GpuStream::StartH2D\") fn r_sh2d() -> bool { return GpuStream_guard(GpuStream_Phase.HOST, GpuStream_Action.StartH2D); }\n");
    sk_ok.append("@spec::refines(\"GpuStream::CompleteH2D\") fn r_ch2d() -> bool { return GpuStream_guard(GpuStream_Phase.H2D, GpuStream_Action.CompleteH2D); }\n");
    sk_ok.append("@spec::refines(\"GpuStream::StartCompute\") fn r_scmp() -> bool { return GpuStream_guard(GpuStream_Phase.DEV_READY, GpuStream_Action.StartCompute); }\n");
    sk_ok.append("@spec::refines(\"GpuStream::CompleteCompute\") fn r_ccmp() -> bool { return GpuStream_guard(GpuStream_Phase.COMPUTE, GpuStream_Action.CompleteCompute); }\n");
    sk_ok.append("@spec::refines(\"GpuStream::GpuTimeout\") fn r_tout() -> bool { return GpuStream_guard(GpuStream_Phase.COMPUTE, GpuStream_Action.GpuTimeout); }\n");
    sk_ok.append("@spec::refines(\"GpuStream::RetireTimedOut\") fn r_ret() -> bool { return GpuStream_guard(GpuStream_Phase.COMPUTE, GpuStream_Action.RetireTimedOut); }\n");
    sk_ok.append("@spec::refines(\"GpuStream::StartD2H\") fn r_sd2h() -> bool { return GpuStream_guard(GpuStream_Phase.DEV_READY, GpuStream_Action.StartD2H); }\n");
    sk_ok.append("@spec::refines(\"GpuStream::CompleteD2H\") fn r_cd2h() -> bool { return GpuStream_guard(GpuStream_Phase.D2H, GpuStream_Action.CompleteD2H); }\n");
    sk_ok.append("@spec::refines(\"GpuStream::FreeSlot\") fn r_free() -> bool { return GpuStream_guard(GpuStream_Phase.HOST, GpuStream_Action.FreeSlot); }\n");
    sk_ok.append("@spec::refines(\"GpuStream::DropStaleFence\") fn r_drop() -> bool { return GpuStream_guard(GpuStream_Phase.FREE, GpuStream_Action.DropStaleFence); }\n");
    sk_ok.append("@spec::refines(\"GpuStream::IdleDone\") fn r_idle() -> bool { return GpuStream_guard(GpuStream_Phase.FREE, GpuStream_Action.IdleDone); }\n");
    sk_ok.append("fn main() {\n");
    sk_ok.append("    assert(GpuStream_guard(GpuStream_Phase.FREE, GpuStream_Action.AllocSlot));\n");
    sk_ok.append("    assert(!GpuStream_guard(GpuStream_Phase.HOST, GpuStream_Action.AllocSlot));\n");
    sk_ok.append("    // StartH2D guard is state[s] = \"HOST\"; primed RHS `overlap_seen' = (... state[t] = \"COMPUTE\")` MUST NOT pollute it!\n");
    sk_ok.append("    assert(GpuStream_guard(GpuStream_Phase.HOST, GpuStream_Action.StartH2D));\n");
    sk_ok.append("    assert(!GpuStream_guard(GpuStream_Phase.COMPUTE, GpuStream_Action.StartH2D));\n");
    sk_ok.append("    // FreeSlot guard is `state[s] \\in {\"HOST\", \"DEV_READY\"}`!\n");
    sk_ok.append("    assert(GpuStream_guard(GpuStream_Phase.HOST, GpuStream_Action.FreeSlot));\n");
    sk_ok.append("    assert(GpuStream_guard(GpuStream_Phase.DEV_READY, GpuStream_Action.FreeSlot));\n");
    sk_ok.append("    assert(!GpuStream_guard(GpuStream_Phase.COMPUTE, GpuStream_Action.FreeSlot));\n");
    sk_ok.append("    var m = GpuStream_TraceMonitor {};\n");
    sk_ok.append("    assert(GpuStream_monitor_step(m, GpuStream_Action.AllocSlot, GpuStream_Phase.HOST));\n");
    sk_ok.append("    assert(GpuStream_monitor_step(m, GpuStream_Action.StartH2D, GpuStream_Phase.H2D));\n");
    sk_ok.append("    assert(!GpuStream_monitor_step(m, GpuStream_Action.AllocSlot, GpuStream_Phase.HOST) && !m.ok);\n");
    sk_ok.append("    print(\"GPU_SKEL_OK\");\n}\n");
    assert(write_file(f_sk_ok[..], sk_ok[..]));
    let rc_sko, o_sko = run_cmd([gbin, "run", f_sk_ok[..]]);
    check(rc_sko == 0 && find_bytes(o_sko[..], "GPU_SKEL_OK") >= 0,
          "5a: tla::emit_skeleton on real docs/design/gpu_stream.tla (12 \\E actions, indexed guards, primed-RHS clean, @spec::refines PASS)", o_sko[..]);

    // 5b-neg: Missing `@spec::refines("GpuStream::IdleDone")` MUST compile-fail Stage-2 completeness gate!
    let f_sk_bad = str(tmp_dir[..], "/t_gpu_skeleton_bad.goose");
    var sk_bad: u8[>..] = [];
    sk_bad.append("import std, spec, tla;\n#import tla;\n");
    format(sk_bad, "#insert #run { let src, ok = read_file(\"", root_norm[..], "/docs/design/gpu_stream.tla\"); assert(ok); tla::emit_skeleton(src[..], \"GpuStream\"); };\n");
    sk_bad.append("@spec::refines(\"GpuStream::AllocSlot\") fn r_alloc() {}\n");
    sk_bad.append("fn main() {}\n");
    assert(write_file(f_sk_bad[..], sk_bad[..]));
    let rc_skb, o_skb = run_cmd([gbin, "check", f_sk_bad[..]]);
    check(rc_skb != 0 && find_bytes(o_skb[..], "IdleDone") >= 0,
          "5b-neg: tla::emit_skeleton @spec::refines completeness gate compile-fails on missing action", o_skb[..]);

    // 5c: Block comments `(* ... *)` (including immediately after action name!) + single-line `\/` disjuncts +
    //     `TypeOK` quoted `"state"` string MUST all parse cleanly without phantom actions or swallowed guards!
    let f_sk_cmt = str(tmp_dir[..], "/t_skel_block_cmt.goose");
    let sk_cmt_src = str(
        "import std, spec, tla;\n#import tla;\n",
        "#insert #run tla::emit_skeleton(\"---- MODULE CmtProto ----\\n",
        "TypeOK == /\\\\ kind \\\\in {\\\"state\\\", \\\"meta\\\"} /\\\\ phase \\\\in {\\\"Idle\\\", \\\"Mid\\\", \\\"Done\\\"}\\n",
        "Step == (phase = \\\"Idle\\\" /\\\\ phase' = \\\"Mid\\\") \\\\/ (phase = \\\"Mid\\\" /\\\\ phase' = \\\"Done\\\")\\n",
        "Next == (* PhantomWord *) \\\\/ Step (* 1) \\\\/ FakeAction *)\\n====\\n\", \"CmtProto\");\n",
        "@spec::refines(\"CmtProto::Step\") fn r_step() -> bool { return CmtProto_guard(CmtProto_Phase.Idle, CmtProto_Action.Step); }\n",
        "fn main() {\n",
        "    assert(CmtProto_guard(CmtProto_Phase.Idle, CmtProto_Action.Step));\n",
        "    assert(CmtProto_guard(CmtProto_Phase.Mid, CmtProto_Action.Step));\n",
        "    assert(!CmtProto_guard(CmtProto_Phase.Done, CmtProto_Action.Step));\n",
        "    print(\"CMT_OK\");\n}\n"
    );
    assert(write_file(f_sk_cmt[..], sk_cmt_src[..]));
    let rc_skc, o_skc = run_cmd([gbin, "run", f_sk_cmt[..]]);
    check(rc_skc == 0 && find_bytes(o_skc[..], "CMT_OK") >= 0,
          "5c: tla::emit_skeleton skips (* block comments *) after actions, handles single-line \\/ guards & TypeOK \"state\" strings", o_skc[..]);

    // =========================================================================
    // 6. `tla_prove1` Persistent CAS Cache (`tools/tla/auto.goose`)
    // =========================================================================
    let abin_b = find_auto_bin();
    let abin: const u8[:] = abin_b[..];
    let cas_dir = str(tmp_dir[..], "/tla_cas");
    assert(fs::make_dirs(cas_dir[..]));
    let f_p_ok = str(tmp_dir[..], "/SmallOk.tla");
    let f_p_cfg = str(tmp_dir[..], "/SmallOk.cfg");
    assert(write_file(f_p_ok[..],
        "---- MODULE SmallOk ----\nEXTENDS Naturals\nVARIABLE x\nInit == x = 0\nNext == (x < 3 /\\ x' = x + 1) \\/ (x = 3 /\\ x' = x)\nInv == x >= 0 /\\ x <= 3\n====\n"));
    assert(write_file(f_p_cfg[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n"));
    let f_p_dl = str(tmp_dir[..], "/SmallDl.tla");
    let f_p_dlcfg = str(tmp_dir[..], "/SmallDl.cfg");
    assert(write_file(f_p_dl[..],
        "---- MODULE SmallDl ----\nEXTENDS Naturals\nVARIABLE x\nInit == x = 0\nNext == x < 3 /\\ x' = x + 1\nInv == x >= 0 /\\ x <= 3\n====\n"));
    assert(write_file(f_p_dlcfg[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n"));
    let f_p_bad = str(tmp_dir[..], "/SmallBad.tla");
    let f_p_bcfg = str(tmp_dir[..], "/SmallBad.cfg");
    assert(write_file(f_p_bad[..],
        "---- MODULE SmallBad ----\nEXTENDS Naturals\nVARIABLE x\nInit == x = 0\nNext == x' = x + 1\nInv == x < 2\n====\n"));
    assert(write_file(f_p_bcfg[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n"));
    var cas_env: u8[>..] = [];
    cas_env.append("GOOSE_CAS_DIR=");
    cas_env.append(cas_dir[..]);
    cas_env.push(0);
    var auto_detail: u8[>..] = [];
    let rc_c1, o_c1 = run_auto(abin, gbin, ["--spacer", "--no-deadlock", f_p_ok[..], f_p_cfg[..]], cas_env[..]);
    var prove_file: u8[>..] = [];
    let has_prove_file = find_file_with_ext(cas_dir[..], ".prove", prove_file);
    let pdata, ok_pd = read_file(prove_file[..]);
    let prove_content_ok = has_prove_file && ok_pd && find_bytes(pdata[..], "mask=1") >= 0 && find_bytes(pdata[..], "safe=1") >= 0 && find_bytes(pdata[..], "rc=0") >= 0;
    // Changing `--format=json` misses `tla_inv1` while keeping `env_hex` identical, hitting `tla_prove1` CAS directly!
    let rc_c2, o_c2 = run_auto(abin, gbin, ["--spacer", "--no-deadlock", "--format=json", f_p_ok[..], f_p_cfg[..]], cas_env[..]);
    // Deadlocking spec: `--no-deadlock` passes via Z3 prove, toggling `--no-deadlock` off MUST still catch deadlock!
    let rc_dl1, _ = run_auto(abin, gbin, ["--spacer", "--no-deadlock", f_p_dl[..], f_p_dlcfg[..]], cas_env[..]);
    let rc_dl2, _ = run_auto(abin, gbin, ["--spacer", f_p_dl[..], f_p_dlcfg[..]], cas_env[..]);
    let rc_b1, _ = run_auto(abin, gbin, ["--spacer", f_p_bad[..], f_p_bcfg[..]], cas_env[..]);
    let rc_b2, _ = run_auto(abin, gbin, ["--spacer", f_p_bad[..], f_p_bcfg[..]], cas_env[..]);
    let auto_ok = prove_content_ok && rc_c1 == 0 && rc_c2 == 0 && rc_dl1 == 0 && rc_dl2 != 0 && rc_b1 != 0 && rc_b2 != 0 &&
                  find_bytes(o_c1[..], "Z3 prove") >= 0 && find_bytes(o_c2[..], "\"method\":\"z3-prove\"") >= 0;
    if !auto_ok {
        format(auto_detail, "pf=", has_prove_file, " pc=", prove_content_ok, " rc=", rc_c1, "/", rc_c2, "/", rc_dl1, "/", rc_dl2, "/", rc_b1, "/", rc_b2, " o2=", o_c2[..]);
    }
    check(auto_ok, "6a: tla_prove1 persistent CAS writes verified *.prove, serves warm hit, preserves deadlock & negative verdicts", auto_detail[..]);

    // =========================================================================
    // 7. Flagships: `examples/live_auction.goose` & `bench/fourneau/conduit_dx.goose`
    // =========================================================================
    let la_loc = count_lines("examples/live_auction.goose");
    let cdx_loc = count_lines("bench/fourneau/conduit_dx.goose");
    check(la_loc > 0 && la_loc <= 260, str("7a: examples/live_auction.goose formatted LOC=", la_loc, " <= 260 (vs 375 LOC baseline)")[..]);
    check(cdx_loc > 0 && cdx_loc <= 500, str("7b: bench/fourneau/conduit_dx.goose formatted LOC=", cdx_loc, " <= 500 (vs 849 LOC conduit_gfork + 95 LOC server)")[..]);

    let rc_lau, o_lau = run_cmd([gbin, "check", "examples/live_auction.goose", "--unslop", "--fail-on-proven"]);
    check(rc_lau == 0 && find_bytes(o_lau[..], "unslop: 0 finding(s)") >= 0,
          "7c: examples/live_auction.goose passes --unslop --fail-on-proven (0 findings)", o_lau[..]);

    let rc_cdxu, o_cdxu = run_cmd([gbin, "check", "bench/fourneau/conduit_dx.goose", "--unslop", "--fail-on-proven"]);
    check(rc_cdxu == 0 && find_bytes(o_cdxu[..], "unslop: 0 finding(s)") >= 0,
          "7d: bench/fourneau/conduit_dx.goose passes --unslop --fail-on-proven (0 findings)", o_cdxu[..]);

    // Build `conduit_dx` binary and verify live HTTP Dragrace + RealWorld Conduit endpoints end-to-end!
    let cdx_exe_b = str(tmp_dir[..], "/conduit_dx_bin");
    let cdx_exe: const u8[:] = cdx_exe_b[..];
    let rc_cdxb, o_cdxb = run_cmd([gbin, "build", "bench/fourneau/conduit_dx.goose", "-o", cdx_exe]);
    check(rc_cdxb == 0, "7e: bench/fourneau/conduit_dx.goose builds cleanly", o_cdxb[..]);

    if rc_cdxb == 0 {
        let rc_st, o_st = run_cmd([cdx_exe, "--selftest"]);
        check(rc_st == 0 && find_bytes(o_st[..], "conduit_dx selftest: PASS") >= 0,
              "7f: conduit_dx --selftest PASS", o_st[..]);

        let port: i64 = 18942 + (pid() % 1000);
        let pstr = str(port);
        let srv, ok_sp = proc::spawn([cdx_exe, "--port", pstr[..]]);
        var http_ok = false;
        if ok_sp {
            let base_url = str("http://127.0.0.1:", port);
            let opts = http_client::RequestOpts { allow_local: true, timeout_ms: 2000, .. };
            var dcache = http_client::DnsCache {};
            let empty_hdrs: http_client::Header[0] = [];
            let auth_hdrs: http_client::Header[1] = [http_client::Header { name: "Authorization", value: "Token demo-token" }];
            var ready = false;
            for _ in 0..40 {
                var r = http_client::Response {};
                http_client::request("GET", str(base_url[..], "/health")[..], empty_hdrs[..], "", opts, dcache, r);
                if r.ok && r.status == 200 && r.body[..] == "ok" { ready = true; break; }
                sleep_ms(50);
            }
            if ready {
                var r_pt  = http_client::Response {}; http_client::request("GET",  str(base_url[..], "/plaintext")[..], empty_hdrs[..], "", opts, dcache, r_pt);
                var r_cat = http_client::Response {}; http_client::request("GET",  str(base_url[..], "/catalog")[..], empty_hdrs[..], "", opts, dcache, r_cat);
                var r_lst = http_client::Response {}; http_client::request("GET",  str(base_url[..], "/api/articles?limit=5&offset=0")[..], empty_hdrs[..], "", opts, dcache, r_lst);
                var r_one = http_client::Response {}; http_client::request("GET",  str(base_url[..], "/api/articles/article-1")[..], empty_hdrs[..], "", opts, dcache, r_one);
                var r_ssr = http_client::Response {}; http_client::request("GET",  str(base_url[..], "/articles")[..], empty_hdrs[..], "", opts, dcache, r_ssr);
                var r_crt = http_client::Response {}; http_client::request("POST", str(base_url[..], "/api/articles")[..], empty_hdrs[..], "{}", opts, dcache, r_crt);
                var r_reg = http_client::Response {}; http_client::request("POST", str(base_url[..], "/api/users")[..], empty_hdrs[..], "{}", opts, dcache, r_reg);
                var r_fav = http_client::Response {}; http_client::request("POST", str(base_url[..], "/api/articles/article-1/favorite")[..], auth_hdrs[..], "", opts, dcache, r_fav);
                var r_cmt = http_client::Response {}; http_client::request("POST", str(base_url[..], "/api/articles/article-1/comments")[..], auth_hdrs[..], "Great post!", opts, dcache, r_cmt);
                http_ok = r_pt.ok && r_pt.status == 200 && r_pt.body[..] == "Hello, World!" &&
                          r_cat.ok && r_cat.status == 200 && r_cat.body.len == 8700 &&
                          r_lst.ok && r_lst.status == 200 && find_bytes(r_lst.body[..], "\"articlesCount\":20") >= 0 &&
                          r_one.ok && r_one.status == 200 && find_bytes(r_one.body[..], "\"body\":") >= 0 &&
                          r_ssr.ok && r_ssr.status == 200 && find_bytes(r_ssr.body[..], "<section id=\"articles\">") >= 0 &&
                          r_crt.ok && r_crt.status == 201 && find_bytes(r_crt.body[..], "\"slug\":\"post-21\"") >= 0 &&
                          r_reg.ok && r_reg.status == 201 && find_bytes(r_reg.body[..], "\"token\":\"") >= 0 &&
                          r_fav.ok && r_fav.status == 200 && find_bytes(r_fav.body[..], "\"favoritesCount\":1") >= 0 &&
                          r_cmt.ok && r_cmt.status == 200 && find_bytes(r_cmt.body[..], "Great post!") >= 0;
            }
        }
        let _ = proc::kill(srv);
        check(http_ok, "7g: conduit_dx live HTTP server passes all 9 Dragrace + RealWorld Conduit endpoints");
    }

    // Build `examples/live_auction.goose --release --split 4` and verify `0 B` strip of BFS/TLA+ harness!
    var la_rel_b: u8[>..] = [];
    #if TARGET_OS == "windows" {
        la_rel_b = str(tmp_dir[..], "/live_auction_rel.exe");
    } else {
        la_rel_b = str(tmp_dir[..], "/live_auction_rel");
    }
    let la_rel: const u8[:] = la_rel_b[..];
    let rc_lar, o_lar = run_cmd([gbin, "build", "examples/live_auction.goose", "--release", "--split", "4", "-o", la_rel]);
    var lar_ok = false;
    if rc_lar == 0 {
        let rc_lrs, o_lrs = run_cmd([la_rel, "--selftest"]);
        let bin_bytes, ok_bb = read_file(la_rel);
        let stripped = ok_bb && find_bytes(bin_bytes[..], "MODULE AuctionLot") < 0;
        lar_ok = rc_lrs == 0 && find_bytes(o_lrs[..], "live_auction selftest: PASS") >= 0 && stripped;
    }
    check(lar_ok, "7h: examples/live_auction.goose --release --split 4 builds, passes --selftest, and strips BFS/TLA+ to 0 B", o_lar[..]);

    print("\n=== Phase 42 Stage 42D Summary: ", g_pass, " passed, ", g_fail, " failed ===");
    if g_fail > 0 { exit(1); }
}
