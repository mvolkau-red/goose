// Stage 53C (`53C-RELATIONAL-TVAL` absorbed `53C-SAND-ISSUEMUT-DBSP`):
//   T1: SAND (ICSE '25) Decoupled Sanitization (`compiler_laws_fuzz.goose --sand` novelty sieve + failure escalation)
//   T2: IssueMut (MSR '26) `.gfork/sdlc.jsonl` + `test/spmd_fuzz_issues/README.md` mining -> `Exp3Hedge` prior seeding
//   T3: DBSP Differential Parity (`Δ(Q(D)) == Q(D + ΔD)`) on `GforkViews` (`Scalar`, `Group`, `Join`, `TopK`) + negative mutant
//   T4: DBSP / SQLancer Parity on `ShredColDir` (`I64 -> F64 -> JSONB` drift + `null` vs `missing`) vs full `jsonb_get_path` scan
//   T5: DBSP Differential Parity on `Dual-CSR` `ArchInvariantView` (`+1`/`-1` edge deltas & stale fanout) vs `arch_view_rebuild`
//   T6: DBSP Differential Parity on `LexicalIndex` (`lex_add_posting` / `lex_release_slot` / `search_bmw_u16` / `search_bmp_u16`) vs brute-force
import std, os, fs, proc, sim, json, gfork_views, gfork_columns, gfork_opt, gfork_mem.ppr_graph, gfork_search;

fn resolve_gbin(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    if env("GOOSE_EXE", out) && out.len > 0 && file_exists(out[..]) { return; }
    #if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
        if file_exists("build/goose.exe") { out.append("build/goose.exe"); return; }
    } else {
        if file_exists("build/goose") { out.append("build/goose"); return; }
    }
    out.append("goose");
}

fn parse_kv_after(hay: const u8[:], key: const u8[:]) -> i64, bool {
    let p = find_bytes(hay, key);
    if p < 0 { return 0, false; }
    let s = p + key.len;
    var e = s;
    while e < hay.len && hay[e] >= '0' && hay[e] <= '9' { e += 1; }
    if e == s { return 0, false; }
    return parse_int(hay[s..e]);
}

// T1: SAND Decoupled Sanitization (`--sand` filters redundant signatures while escalating every novel/failing seed!)
fn t1_sand_decoupled_sanitization(gbin: const u8[:]) {
    let r = proc::run([gbin, "run", "--no-z3", "test/compiler_laws_fuzz.goose", "--", gbin, "12", "--sand"], "", "", 120000);
    assert(r.code == 0 && find_bytes(r.out[..], "SAND: total=12") >= 0);
    let fast_n, ok_f = parse_kv_after(r.out[..], "fast_only=");
    let esc_n, ok_e  = parse_kv_after(r.out[..], "escalated=");
    assert(ok_f && ok_e && esc_n > 0 && esc_n < 12 && fast_n > 0 && fast_n + esc_n == 12);

    // Also verify Family 6 (IssueMut) & Family 7 (EMI++) pass full multi-oracle differential check!
    let r6 = proc::run([gbin, "run", "--no-z3", "test/compiler_laws_fuzz.goose", "--", gbin, "1", "--family", "6", "--seed", "5306"], "", "", 90000);
    assert(r6.code == 0);
    let r7 = proc::run([gbin, "run", "--no-z3", "test/compiler_laws_fuzz.goose", "--", gbin, "1", "--family", "7", "--seed", "5307"], "", "", 90000);
    assert(r7.code == 0);
}

// T2: IssueMut `.gfork/sdlc.jsonl` + `test/spmd_fuzz_issues/README.md` mining -> `Exp3Hedge` prior seeding
fn t2_issuemut_mining_and_exp3hedge_priors() {
    var bank = gfork_opt::IssueMutBank {};
    var sdlc_raw: u8[>..] = [];
    assert(read_file(".gfork/sdlc.jsonl", sdlc_raw) && sdlc_raw.len > 100);
    let mined = gfork_opt::issue_mut_mine_jsonl(sdlc_raw[..], bank);
    assert(mined > 0 && bank.mined_kills > 0 && bank.mined_lessons > 0);
    var spmd_raw: u8[>..] = [];
    if read_file("test/spmd_fuzz_issues/README.md", spmd_raw) {
        gfork_opt::issue_mut_mine_spmd_text(spmd_raw[..], bank);
        assert(bank.mined_spmd_docs == 1);
    }

    // Verify weights sum to 1.0 and are non-uniform, and shift Exp3Hedge initial arm_probs!
    var wsum: f64 = 0.0;
    var wmin: f64 = 1.0;
    var wmax: f64 = 0.0;
    var best_i: i64 = 0;
    var worst_i: i64 = 0;
    for i in 0..gfork_opt::ISSUE_MOTIF_COUNT {
        let w = bank.motif_weights[i];
        wsum += w;
        if w < wmin { wmin = w; worst_i = i; }
        if w > wmax { wmax = w; best_i = i; }
    }
    assert(abs(wsum - 1.0) < 1e-6 && wmax > wmin);

    var camp = gfork_opt::FalsifyCampaign {};
    gfork_opt::falsify_campaign_init(camp, 8, 2, 2, 8, 99);
    gfork_opt::falsify_campaign_seed_priors(camp, bank.motif_weights[..], 1.0);
    assert(camp.arm_probs[best_i] > camp.arm_probs[worst_i]);

    // Fail-safe on empty/corrupt JSONL -> uniform 1/8 Laplace priors!
    var empty_b = gfork_opt::IssueMutBank {};
    assert(gfork_opt::issue_mut_mine_jsonl("not-json\n{}\n", empty_b) == 0);
    assert(abs(empty_b.motif_weights[0] - 0.125) < 1e-6);
}

// T3: DBSP Differential Parity (`Δ(Q(D)) == Q(D + ΔD)`) on `GforkViews` (`Scalar`, `Group`, `Join`, `TopK`) + negative mutant!
fn t3_dbsp_gfork_views_parity() {
    var prng = sim::Sim {};
    sim::init_seed(prng, 5303, 50000);

    // 3a. Scalar + GroupViewState randomized insert (+1) & retract (-1) deltas vs full multiset rebuild!
    var sc_inc = gfork_views::ScalarViewState {};
    var gr_inc = gfork_views::GroupViewState {};
    var row_k: i64[>..] = [];
    var row_v: i64[>..] = [];
    var row_alive: u8[>..] = [];

    for step in 0..80 {
        let do_del = row_k.len > 4 && (sim::next_range(prng, 0, 3) == 0);
        if do_del {
            let ri = sim::next_range(prng, 0, row_k.len);
            if row_alive[ri] != 0 {
                row_alive[ri] = 0;
                gfork_views::scalar_apply_delta(sc_inc, -1, -row_v[ri], (step + 1) as! u64);
                gfork_views::group_apply_delta(gr_inc, row_k[ri], -1, -row_v[ri], (step + 1) as! u64);
            }
        } else {
            let k = sim::next_range(prng, 0, 8);
            let v = sim::next_range(prng, -50, 150);
            row_k.push(k); row_v.push(v); row_alive.push(1);
            gfork_views::scalar_apply_delta(sc_inc, 1, v, (step + 1) as! u64);
            gfork_views::group_apply_delta(gr_inc, k, 1, v, (step + 1) as! u64);
        }
    }

    // Full rebuild from surviving multiset `D + ΔD`
    var sc_full = gfork_views::ScalarViewState {};
    var gr_full = gfork_views::GroupViewState {};
    for i in 0..row_k.len {
        if row_alive[i] != 0 {
            gfork_views::scalar_apply_delta(sc_full, 1, row_v[i], 0);
            gfork_views::group_apply_delta(gr_full, row_k[i], 1, row_v[i], 0);
        }
    }
    assert(sc_inc.count == sc_full.count && sc_inc.total == sc_full.total);
    for k in 0..8 {
        assert(gfork_views::group_get_count(gr_inc, k) == gfork_views::group_get_count(gr_full, k));
        assert(gfork_views::group_get_sum(gr_inc, k) == gfork_views::group_get_sum(gr_full, k));
    }

    // Negative mutant: dropping a single retraction delta MUST break DBSP parity!
    var gr_mut = gfork_views::GroupViewState {};
    for i in 0..row_k.len { gfork_views::group_apply_delta(gr_mut, row_k[i], 1, row_v[i], 0); } // forgot all `-1` retracts!
    var mut_diff = false;
    for k in 0..8 {
        if gfork_views::group_get_count(gr_mut, k) != gfork_views::group_get_count(gr_full, k) { mut_diff = true; }
    }
    assert(mut_diff);

    // 3b. Bilinear JoinViewState `Δ(R ⋈ S)` incremental vs full cross-join count!
    var jv = gfork_views::JoinViewState {};
    var jdeltas: gfork_views::JoinDelta[>..] = [];
    var inc_join_pairs: i64 = 0;
    let l_keys: i64[4] = [1, 1, 2, 3];
    let r_keys: i64[4] = [1, 2, 2, 4];
    for i in 0..4 {
        jdeltas.clear();
        gfork_views::join_apply_left(jv, l_keys[i], i + 1, (i + 1) * 10, 1, (i + 1) as! u64, jdeltas);
        for d in jdeltas { inc_join_pairs += d.weight; }
        jdeltas.clear();
        gfork_views::join_apply_right(jv, r_keys[i], i + 101, (i + 1) * 5, 1, (i + 10) as! u64, jdeltas);
        for d in jdeltas { inc_join_pairs += d.weight; }
    }
    // Retract left row 0 (key=1) and right row 1 (key=2)
    jdeltas.clear();
    gfork_views::join_apply_left(jv, 1, 1, 10, -1, 20, jdeltas);
    for d in jdeltas { inc_join_pairs += d.weight; }
    jdeltas.clear();
    gfork_views::join_apply_right(jv, 2, 102, 10, -1, 21, jdeltas);
    for d in jdeltas { inc_join_pairs += d.weight; }
    // Surviving L={1,2,3}, R={1,2,4} -> exact join count = 1*1 + 1*1 = 2!
    assert(inc_join_pairs == 2);

    // 3c. TopKState incremental upsert + delete refill vs sorted ground truth!
    var tk = gfork_views::TopKState {};
    gfork_views::topk_init(tk, 3);
    gfork_views::topk_upsert(tk, 10, 50, 1);
    gfork_views::topk_upsert(tk, 20, 90, 2);
    gfork_views::topk_upsert(tk, 30, 70, 3);
    gfork_views::topk_upsert(tk, 40, 80, 4);
    assert(gfork_views::topk_delete(tk, 20, 5)); // deletes top-1 (90) -> must refill {40:80, 30:70, 10:50}!
    assert(tk.top.len == 3 && tk.top[0].key == 40 && tk.top[1].key == 30 && tk.top[2].key == 10);
}

// T4: ShredColDir multi-RG type-drift (`I64 -> F64 -> JSONB` + `null`/`missing`) vs brute-force JSONB scan!
fn t4_shred_col_dir_differential_parity() {
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "payload", gfork_columns::ColType.Jsonb, false);
    let sp: (const u8[:])[1] = ["price"];

    var j0: u8[>..] = []; assert(json::jsonb_encode("{\"price\":50}", j0));
    var j1: u8[>..] = []; assert(json::jsonb_encode("{\"price\":null}", j1));
    var j2: u8[>..] = []; assert(json::jsonb_encode("{\"other\":99}", j2));
    var j3: u8[>..] = []; assert(json::jsonb_encode("{\"price\":75.5}", j3));
    var j4: u8[>..] = []; assert(json::jsonb_encode("{\"price\":12.5}", j4));
    var j5: u8[>..] = []; assert(json::jsonb_encode("{\"price\":\"N/A\"}", j5));
    var j6: u8[>..] = []; assert(json::jsonb_encode("{\"price\":120}", j6));

    let rg0: (const u8[:])[3] = [j0[..], j1[..], j2[..]];
    let rg1: (const u8[:])[2] = [j3[..], j4[..]];
    let rg2: (const u8[:])[2] = [j5[..], j6[..]];
    gfork_columns::push_rg_header(tbl, 3); gfork_columns::append_jsonb_chunk(tbl, 0, 0, rg0[..], sp[..]);
    gfork_columns::push_rg_header(tbl, 2); gfork_columns::append_jsonb_chunk(tbl, 1, 0, rg1[..], sp[..]);
    gfork_columns::push_rg_header(tbl, 2); gfork_columns::append_jsonb_chunk(tbl, 2, 0, rg2[..], sp[..]);

    var got: i64[>..] = [];
    let n_hit = gfork_columns::shred_filter_f64_gt(tbl, 0, "price", 40.0, got);
    // Brute-force differential oracle over all 7 encoded JSONB docs via `json::jsonb_get_path` + `jsonb_val_f64`!
    let all_docs: (const u8[:])[7] = [j0[..], j1[..], j2[..], j3[..], j4[..], j5[..], j6[..]];
    var exp: i64[>..] = [];
    for ri in 0..7 {
        let bv, ok_p = json::jsonb_get_path(all_docs[ri], "price");
        if ok_p {
            let fv, ok_f = json::jsonb_val_f64(bv);
            if ok_f && fv > 40.0 { exp.push(ri); }
        }
    }
    assert(n_hit == exp.len && got.len == exp.len && exp.len == 3);
    for i in 0..exp.len { assert(got[i] == exp[i]); }
}

// T5: Dual-CSR `ArchInvariantView` incremental `+1`/`-1` edge deltas & stale fanout vs `arch_view_rebuild`!
fn t5_dual_csr_arch_view_dbsp_parity() {
    var g = gfork_mem::MemGraph {};
    gfork_mem::graph_init(g, 6);
    gfork_mem::graph_set_node_meta(g, 0, gfork_mem::TrustTier.UserAuthored, 0, gfork_mem::EFF_PURE);
    gfork_mem::graph_set_node_meta(g, 1, gfork_mem::TrustTier.UserAuthored, 1, gfork_mem::EFF_ALLOC);
    gfork_mem::graph_set_node_meta(g, 2, gfork_mem::TrustTier.UserAuthored, 1, gfork_mem::EFF_PURE);
    gfork_mem::graph_set_node_meta(g, 3, gfork_mem::TrustTier.UserAuthored, 0, gfork_mem::EFF_IO);
    gfork_mem::graph_set_node_meta(g, 4, gfork_mem::TrustTier.UserAuthored, 2, gfork_mem::EFF_SECRET);
    gfork_mem::graph_set_node_meta(g, 5, gfork_mem::TrustTier.UserAuthored, 2, gfork_mem::EFF_PURE);

    var v_inc = gfork_mem::ArchInvariantView {};
    // Insert 4 edges incrementally, then retract 1 violating edge (0 -> 1)!
    gfork_mem::arch_view_apply_edge_delta(v_inc, g, 0, 1, gfork_mem::EDGE_CALL, 1, 1);   // cross-cone + pure->alloc
    gfork_mem::arch_view_apply_edge_delta(v_inc, g, 3, 4, gfork_mem::EDGE_CALL, 1, 2);   // cross-cone + io->secret
    gfork_mem::arch_view_apply_edge_delta(v_inc, g, 2, 5, gfork_mem::EDGE_CALL, 1, 3);   // clean pkg->pkg pure
    gfork_mem::arch_view_apply_edge_delta(v_inc, g, 0, 1, gfork_mem::EDGE_CALL, -1, 4);  // retract 0->1!

    // Full rebuild over the surviving 2 edges `{3->4, 2->5}`
    gfork_mem::graph_add_edge(g, 3, 4, 1.0, gfork_mem::EDGE_CALL);
    gfork_mem::graph_add_edge(g, 2, 5, 1.0, gfork_mem::EDGE_CALL);
    gfork_mem::graph_build_csr(g);
    var v_full = gfork_mem::ArchInvariantView {};
    gfork_mem::arch_view_rebuild(v_full, g);

    assert(v_inc.cross_cone.count == v_full.cross_cone.count && v_full.cross_cone.count == 1);
    assert(v_inc.effect_leaks.count == v_full.effect_leaks.count && v_full.effect_leaks.count == 1);
    // Stale fanout +1 then -1 returns cleanly to 0!
    assert(gfork_mem::arch_view_apply_stale_delta(v_inc, g, 4, 1, 5) == 1 && v_inc.stale_fanout.count == 1);
    assert(gfork_mem::arch_view_apply_stale_delta(v_inc, g, 4, -1, 6) == 1 && v_inc.stale_fanout.count == 0);
}

// T6: `LexicalIndex` incremental upsert/re-upsert/delete parity (`search_bmw_u16` & `search_bmp_u16` vs brute-force)!
fn t6_lexical_index_dbsp_parity() {
    var lex = gfork_search::LexicalIndex {};
    let ti = gfork_search::lex_find_tenant(lex, 1);
    lex.tenant_stats[ti].doc_count = 16;
    lex.tenant_stats[ti].total_len = 800;

    for d in 0..16 {
        gfork_search::lex_add_posting(lex, 1, d as! u32, 1, ((d + 1) * 100) as! u16);
        gfork_search::lex_add_posting(lex, 1, d as! u32, 2, ((16 - d) * 80) as! u16);
    }
    // Re-upsert doc 3 with boosted impact + delete doc 15 via `lex_release_slot` (clearing mask bit!)
    gfork_search::lex_add_posting(lex, 1, 3, 1, 9000);
    let _ = gfork_search::lex_release_slot(lex, 15);
    var mask_live = [gfork_search::morsel_empty(256)];
    for d in 0..15 { gfork_search::morsel_set(mask_live[0], d); }

    let qt: u32[2] = [1, 2];
    let qw: u16[2] = [3, 2];
    var gt:  gfork_search::LexHit[>..] = [];
    var bmw: gfork_search::LexHit[>..] = [];
    var bmp: gfork_search::LexHit[>..] = [];
    gfork_search::search_lexical_bruteforce_u16(lex, 1, qt[..], qw[..], mask_live[..], 5, gt);
    let _, _ = gfork_search::search_bmw_u16(lex, 1, qt[..], qw[..], mask_live[..], 5, bmw);
    let _, _ = gfork_search::search_bmp_u16(lex, 1, qt[..], qw[..], mask_live[..], 5, bmp);
    assert(gt.len == 5 && bmw.len == 5 && bmp.len == 5 && gt[0].doc_id == 3);
    for i in 0..5 {
        assert(gt[i].doc_id != 15);
        assert(bmw[i].doc_id == gt[i].doc_id && bmw[i].score_u64 == gt[i].score_u64);
        assert(bmp[i].doc_id == gt[i].doc_id && bmp[i].score_u64 == gt[i].score_u64);
    }
}

fn main() {
    var gbin: u8[>..] = [];
    resolve_gbin(gbin);
    t1_sand_decoupled_sanitization(gbin[..]);
    t2_issuemut_mining_and_exp3hedge_priors();
    t3_dbsp_gfork_views_parity();
    t4_shred_col_dir_differential_parity();
    t5_dual_csr_arch_view_dbsp_parity();
    t6_lexical_index_dbsp_parity();
    print("PHASE53C_SAND_DBSP_VERIFY: 6/6 PASS\n");
}
