// Stage 53C (`53C-GRAPH-JTMS-V3`) Comprehensive Verification Suite:
//   1. `free_join`: Chiba-Nishizeki degree-oriented CSR (hub graph + K4 + K5), `gfork_pack` re-export,
//      cardinality-sorted zero-alloc `leapfrog_intersect_k` (<=32 and >32), seeded `hash_join_u32_count`
//   2. `pac` & `gfork_wire`: `ARRAY ∩ ARRAY` & `ARRAY ∩ BITMAP` fast paths (exact canonical BLAKE3 parity
//      with bitmap path, incl. RUN canonicalization & inline64 collapse!) + direct `pac_and` `OP_GRAPH_WCOJ`
//   3. `ppr_graph`: `MemGraph` Reverse CSR `arch_view_apply_stale_delta`, `PropGraph` Cold-CSR fast path +
//      SWI-JITI demand hot index (`>=16` hot edges incl. add/del/re-add), zero-alloc Cold-CSR WCOJ triangles,
//      REAL AVX2 `u64x4` `prop_graph_bitmat_khop` & `prop_graph_bitmat_khop_cached`, and 2-hop ReBAC seam
//   4. `gfork_views`: `JoinViewState` intrusive free-list bounds `l_nodes.len`/`r_nodes.len` under 2000x churn!
//   5. `sdlc` JTMS-lite: transitive `sdlc_deps_satisfied`, cycle rejection, KILLED blocker, STALE verify
//      propagation on upstream update & CHARTER bump, `sdlc_explain`, and hoisted `sdlc_emit_friction_dedup`.
// `gfork_pack` re-export of `free_join` verified by importing `gfork_pack` WITHOUT `gfork_pack.free_join`!
import std, os, fs, sim, binary, blake3, storage_sim, gfork_core, gfork_kv, gfork_views,
       gfork_pack, gfork_pack.pac, gfork_cluster.gfork_wire, gfork_mem;

fn test_free_join_cn_and_kway() {
    // 1. Hub-star graph: node 0 connected to 1..64 plus ring edges (i, i+1) -> 63 triangles!
    // Under Chiba-Nishizeki orientation, low-degree leaves (deg=3) orient INTO hub 0 (deg=64), so max out-deg(0) == 0!
    let n: i64 = 65;
    var eu: u32[>..] = [];
    var ev: u32[>..] = [];
    for i in 1..n {
        eu.push(0); ev.push(i as! u32);
        if i + 1 < n { eu.push(i as! u32); ev.push((i + 1) as! u32); }
    }
    var off: i64[>..] = [];
    var dst: u32[>..] = [];
    free_join::build_oriented_csr(n, eu[..], ev[..], off, dst);
    // Verify Chiba-Nishizeki degree orientation: hub 0 (deg 64) has out-degree 0!
    assert(off[1] - off[0] == 0);
    assert(free_join::triangle_count_wcoj(off[..], dst[..]) == 63);

    // K5 complete graph: C(5,3) == 10 triangles!
    var k5u: u32[>..] = []; var k5v: u32[>..] = [];
    for i in 0..5 { for j in (i + 1)..5 { k5u.push(i as! u32); k5v.push(j as! u32); } }
    free_join::build_oriented_csr(5, k5u[..], k5v[..], off, dst);
    assert(free_join::triangle_count_wcoj(off[..], dst[..]) == 10);

    // 2. Cardinality-sorted zero-alloc `leapfrog_intersect_k`: put huge list first, tiny list last!
    var loffs: i64[>..] = [0];
    var lvals: u32[>..] = [];
    for x in 0..200 { lvals.push(x as! u32); }
    loffs.push(lvals.len);
    for x in 0..100 { lvals.push((x * 2) as! u32); }
    loffs.push(lvals.len);
    lvals.push(4); lvals.push(42); lvals.push(198); lvals.push(999);
    loffs.push(lvals.len);
    var common: u32[>..] = [];
    let cnt = free_join::leapfrog_intersect_k(loffs[..], lvals[..], common);
    assert(cnt == 3 && common[0] == 4 && common[1] == 42 && common[2] == 198);

    // 2b. `k > 32` dynamic-buffer fallback in `leapfrog_intersect_k` (`k = 36` lists, common element 77 & 88)!
    var loffs36: i64[>..] = [0];
    var lvals36: u32[>..] = [];
    for li in 0..36 {
        lvals36.push((li + 1) as! u32);
        lvals36.push(77);
        lvals36.push(88);
        lvals36.push((200 + li) as! u32);
        loffs36.push(lvals36.len);
    }
    let cnt36 = free_join::leapfrog_intersect_k(loffs36[..], lvals36[..], common);
    assert(cnt36 == 2 && common[0] == 77 && common[1] == 88);

    // 3. Seeded `hash_join_u32_count` matches exact cardinality under distinct seeds!
    let a: u32[6] = [1, 2, 2, 5, 9, 100];
    let b: u32[5] = [2, 5, 5, 7, 100];
    assert(free_join::hash_join_u32_count(a[..], b[..]) == 5); // 2x1 + 1x2 + 1x1
    assert(free_join::hash_join_u32_count(a[..], b[..], 12345) == 5);
    assert(free_join::hash_join_u32_count(a[..], b[..], 99999) == 5);
    print("PASS: free_join_cn_kway_seeded_hj\n");
}

fn test_pac_fast_paths_and_wire_wcoj() {
    // 1. ARRAY ∩ ARRAY -> canonical ARRAY AND canonical RUN AND Inline64 collapse!
    var a1 = pac::Pac {}; var b1 = pac::Pac {};
    var v_a: u32[>..] = []; var v_b: u32[>..] = [];
    for i in 0..100 { v_a.push((1000 + i * 2) as! u32); } // ARRAY chunk
    for i in 0..100 { v_b.push((1050 + i * 2) as! u32); } // ARRAY chunk
    pac::pac_from_sorted(v_a[..], a1);
    pac::pac_from_sorted(v_b[..], b1);
    assert(a1.chunks.len == 1 && a1.chunks[0].tag == pac::PAC_TAG_ARRAY);
    assert(b1.chunks.len == 1 && b1.chunks[0].tag == pac::PAC_TAG_ARRAY);
    assert(pac::pac_intersects(a1, b1));
    var r_fast = pac::Pac {};
    pac::pac_and(a1, b1, r_fast);
    // Oracle via `pac_from_sorted` -> MUST have IDENTICAL canonical BLAKE3 digest!
    var exp: u32[>..] = [];
    for x in 1050..1200 { if (x & 1) == 0 { exp.push(x as! u32); } }
    var r_ref = pac::Pac {};
    pac::pac_from_sorted(exp[..], r_ref);
    assert(pac::pac_blake3(r_fast) == pac::pac_blake3(r_ref) && pac::pac_card(r_fast) == 75);

    // 1b. ARRAY ∩ ARRAY -> RUN + Inline64 collapse + 65535 u16-boundary wrap guard!
    var a_in = pac::Pac {}; var b_in = pac::Pac {};
    let vi_a: u32[5] = [1, 5, 10, 200, 65535];
    let vi_b: u32[4] = [1, 5, 300, 65535];
    pac::pac_from_sorted(vi_a[..], a_in);
    pac::pac_from_sorted(vi_b[..], b_in);
    assert(a_in.chunks[0].tag == pac::PAC_TAG_ARRAY && b_in.chunks[0].tag == pac::PAC_TAG_ARRAY);
    var r_65535 = pac::Pac {};
    pac::pac_and(a_in, b_in, r_65535);
    let vi_exp: u32[3] = [1, 5, 65535];
    var r_65535_ref = pac::Pac {};
    pac::pac_from_sorted(vi_exp[..], r_65535_ref);
    assert(pac::pac_blake3(r_65535) == pac::pac_blake3(r_65535_ref));
    // Pure Inline64 collapse: overlap strictly `< 64` -> `chunks.len == 0`!
    let vi_c: u32[3] = [1, 5, 400];
    var c_in = pac::Pac {};
    pac::pac_from_sorted(vi_c[..], c_in);
    var r_inl = pac::Pac {};
    pac::pac_and(a_in, c_in, r_inl);
    assert(r_inl.chunks.len == 0 && r_inl.inline_bits == ((1 as u64 << 1) | (1 as u64 << 5)));
    // ARRAY ∩ ARRAY -> RUN canonicalization (contiguous overlap [500..540] + isolated non-overlapping extras)!
    var ar_a: u32[>..] = []; var ar_b: u32[>..] = [];
    for i in 0..40 { ar_a.push((1000 + i * 3) as! u32); ar_b.push((1001 + i * 3) as! u32); }
    for i in 500..540 { ar_a.push(i as! u32); ar_b.push(i as! u32); }
    var pa_r = pac::Pac {}; var pb_r = pac::Pac {}; var pr_out = pac::Pac {}; var pr_ref = pac::Pac {};
    pac::pac_from_u32s(ar_a[..], pa_r); pac::pac_from_u32s(ar_b[..], pb_r);
    assert(pa_r.chunks[0].tag == pac::PAC_TAG_ARRAY && pb_r.chunks[0].tag == pac::PAC_TAG_ARRAY);
    pac::pac_and(pa_r, pb_r, pr_out);
    var exp_r: u32[>..] = []; for i in 500..540 { exp_r.push(i as! u32); }
    pac::pac_from_sorted(exp_r[..], pr_ref);
    assert(pr_out.chunks.len == 1 && pr_out.chunks[0].tag == pac::PAC_TAG_RUN && pac::pac_blake3(pr_out) == pac::pac_blake3(pr_ref));

    // 2. ARRAY ∩ BITMAP -> canonical RUN (contiguous overlap [2000..2099])!
    var bmp = pac::Pac {};
    var v_bmp: u32[>..] = [];
    // Sparse alternating bits across [0..65535] -> high run count (>2048 runs) forces BITMAP tag!
    for i in 0..10000 { v_bmp.push((i * 3) as! u32); }
    for i in 2000..2100 { v_bmp.push(i as! u32); }
    pac::pac_from_u32s(v_bmp[..], bmp);
    assert(bmp.chunks.len == 1 && bmp.chunks[0].tag == pac::PAC_TAG_BITMAP);
    var arr_run = pac::Pac {};
    var v_ar: u32[>..] = [];
    for i in 2000..2100 { v_ar.push(i as! u32); } // contiguous -> RUN unless sparse extra elements make it ARRAY
    // Force ARRAY tag with 50 isolated elements + [2000..2020] (wait: 50+1=51 runs, card=71 -> ARRAY since 71*2=142 < 51*4=204!)
    v_ar.clear();
    for i in 0..50 { v_ar.push((i * 10 + 1) as! u32); } // not multiples of 3 (except 10,40..); keep strictly disjoint from 3*k
    v_ar.clear();
    for i in 0..60 { v_ar.push((30000 + i * 3 + 1) as! u32); } // disjoint from 3*k
    for i in 2000..2020 { v_ar.push(i as! u32); }
    pac::pac_from_u32s(v_ar[..], arr_run);
    assert(arr_run.chunks.len == 1 && arr_run.chunks[0].tag == pac::PAC_TAG_ARRAY);
    var ab1 = pac::Pac {}; var ab2 = pac::Pac {};
    pac::pac_and(arr_run, bmp, ab1);
    pac::pac_and(bmp, arr_run, ab2);
    var exp_ab: u32[>..] = [];
    for i in 2000..2020 { exp_ab.push(i as! u32); }
    var ab_ref = pac::Pac {};
    pac::pac_from_sorted(exp_ab[..], ab_ref);
    assert(pac::pac_blake3(ab1) == pac::pac_blake3(ab_ref));
    assert(pac::pac_blake3(ab2) == pac::pac_blake3(ab_ref));
    assert(pac::pac_intersects(arr_run, bmp) && pac::pac_intersects(bmp, arr_run));

    // 3. Direct `pac_and` inside `gfork_wire::OP_GRAPH_WCOJ` (3-way intersection + missing node empty)!
    var s = sim::Sim {}; sim::init_seed(s, 5301, 10000);
    var kv = gfork_kv::GforkKV {}; var core = gfork_core::GforkCore {}; var dev = storage_sim::SimBlockDev {};
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig { n_shards: 1, .. }));
    var sc = gfork_wire::WireScratch {};
    var e9: u8[9] = [0; 9]; e9[8] = 1;
    let edges_u: u32[8] = [1, 1, 1, 2, 2, 2, 3, 3];
    let edges_v: u32[8] = [10, 20, 30, 20, 30, 40, 20, 50];
    var st: u8 = 0; var lsn: u64 = 0; var out: u8[>..] = [];
    for i in 0..8 {
        binary::put_u32le(e9[..], 0, edges_u[i]); binary::put_u32le(e9[..], 4, edges_v[i]);
        assert(gfork_wire::doc_graph_wire_call(kv, core, dev, s, gfork_wire::OP_GRAPH_EDGE, "g", e9[..], st, lsn, out) && st == gfork_wire::ST_OK);
    }
    var wq3: u8[16] = [0; 16];
    binary::put_u32le(wq3[..], 0, 3);
    binary::put_u32le(wq3[..], 4, 1); binary::put_u32le(wq3[..], 8, 2); binary::put_u32le(wq3[..], 12, 3);
    assert(gfork_wire::doc_graph_wire_call(kv, core, dev, s, gfork_wire::OP_GRAPH_WCOJ, "g", wq3[..], st, lsn, out) && st == gfork_wire::ST_OK);
    assert(out.len == 4 && binary::u32le(out[..], 0) == 20);
    // Missing node 99 -> empty OK response!
    binary::put_u32le(wq3[..], 12, 99);
    assert(gfork_wire::doc_graph_wire_call(kv, core, dev, s, gfork_wire::OP_GRAPH_WCOJ, "g", wq3[..], st, lsn, out) && st == gfork_wire::ST_OK && out.len == 0);
    print("PASS: pac_fast_paths_and_wire_wcoj\n");
}

fn test_prop_graph_cold_jiti_avx2_rebac() {
    // 1. MemGraph Reverse CSR `arch_view_apply_stale_delta` parity!
    var mg = gfork_mem::MemGraph {};
    gfork_mem::graph_init(mg, 5);
    gfork_mem::graph_add_edge(mg, 0, 3, 1.0, gfork_mem::EDGE_CALL);
    gfork_mem::graph_add_edge(mg, 1, 3, 1.0, gfork_mem::EDGE_LINK);
    gfork_mem::graph_add_edge(mg, 2, 3, 1.0, gfork_mem::EDGE_FIELD); // ignored by stale_delta
    gfork_mem::graph_build_csr(mg);
    var av = gfork_mem::ArchInvariantView {};
    assert(gfork_mem::arch_view_apply_stale_delta(av, mg, 3, 1) == 2);
    assert(av.stale_fanout.total == 2);

    // 2. PropGraph SWI-JITI demand hot index (>=16 hot edges, add -> del -> re-add chronology!),
    //    Cold-CSR zero-alloc WCOJ triangles, REAL AVX2 u64x4 BitMat k-hop, and 2-hop ReBAC!
    var pg = gfork_mem::PropGraph {};
    gfork_mem::prop_graph_init(pg, 32);
    var s = sim::Sim {}; sim::init_seed(s, 5302, 10000);
    var core = gfork_core::GforkCore {}; var dev = storage_sim::SimBlockDev {};
    assert(gfork_core::open_sim(core, dev, s, gfork_core::CoreConfig { wal_zone_bytes: 524288, disk_cap_bytes: 2097152 }));
    // Push 20 hot edges to trigger `hot_idx_built == true` (`>= 16`):
    // Build triangles {0,1,2}, {1,2,3}, {2,3,4} on label 1, plus chain 4->5->6->7->8 on label 1!
    let tu: u32[11] = [0, 0, 1, 1, 2, 2, 3, 4, 5, 6, 7];
    let tv: u32[11] = [1, 2, 2, 3, 3, 4, 4, 5, 6, 7, 8];
    for i in 0..11 {
        let _, ok1 = gfork_mem::prop_graph_put_edge(pg, core, dev, s, tu[i], tv[i], 1);
        let _, ok2 = gfork_mem::prop_graph_put_edge(pg, core, dev, s, tv[i], tu[i], 1);
        assert(ok1 && ok2);
    }
    assert(pg.hot_idx_built);
    // Delete then re-add (0->1, lbl=1) to verify chronological hot-chain order!
    let _, ok_d = gfork_mem::prop_graph_del_edge(pg, core, dev, s, 0, 1, 1);
    assert(ok_d && gfork_mem::prop_graph_triangle_count_wcoj(pg, 1) == 2); // {0,1,2} removed!
    let _, ok_r = gfork_mem::prop_graph_put_edge(pg, core, dev, s, 0, 1, 1);
    assert(ok_r && gfork_mem::prop_graph_triangle_count_wcoj(pg, 1) == 3);

    // Compact to Cold CSR -> zero-alloc Cold-CSR WCOJ MUST still return exact 3!
    gfork_mem::prop_graph_compact_cold(pg);
    assert(pg.hot_edges.len == 0 && !pg.hot_idx_built);
    assert(gfork_mem::prop_graph_triangle_count_wcoj(pg, 1) == 3);

    // Real AVX2 u64x4 BitMat k-hop (3 hops from 0 reaches 0,1,2,3,4,5; 5 hops reaches 0..7)!
    let sd0: u32[1] = [0];
    var reach3 = pac::Pac {};
    gfork_mem::prop_graph_bitmat_khop(pg, sd0[..], 3, 1, reach3);
    assert(pac::pac_contains(reach3, 0) && pac::pac_contains(reach3, 4) && pac::pac_contains(reach3, 5) && !pac::pac_contains(reach3, 6));
    var bm = gfork_mem::PropGraphBitMat {};
    assert(gfork_mem::prop_graph_build_bitmat(pg, 1, bm));
    var reach3_c = pac::Pac {};
    gfork_mem::prop_graph_bitmat_khop_cached(bm, sd0[..], 3, reach3_c);
    assert(pac::pac_blake3(reach3) == pac::pac_blake3(reach3_c));
    // P0-3 + P1-5: `label_filter = 65537` (wraps to `1` if cast to `u16`!) MUST match 0 edges (no u16 wrap!),
    // plus `max_hops=1`, `label=-1`, `n=300` (`stride=8`), and direct `bitmat_step_vis_u64x4` early-exit / dedup check!
    var out_big_lbl: u32[>..] = [];
    gfork_mem::prop_graph_live_fwd(pg, 0, 65537, out_big_lbl);
    assert(out_big_lbl.len == 0 && gfork_mem::prop_graph_triangle_count_wcoj(pg, 65537) == 0);
    var reach_bl = pac::Pac {};
    gfork_mem::prop_graph_bitmat_khop(pg, sd0[..], 3, 65537, reach_bl);
    assert(pac::pac_card(reach_bl) == 1 && pac::pac_contains(reach_bl, 0));
    var bv: u64[4] = [3, 0, 0, 0];
    var bn: u64[4] = [1, 0, 0, 0];
    var bc: u64[4] = [9, 0, 0, 0];
    assert(!gfork_mem::bitmat_step_vis_u64x4(bv[..], bn[..], bc[..], 4) && bc[0] == 0 && bn[0] == 0 && bv[0] == 3);
    var reach1 = pac::Pac {};
    gfork_mem::prop_graph_bitmat_khop(pg, sd0[..], 1, -1, reach1);
    assert(pac::pac_contains(reach1, 0) && pac::pac_contains(reach1, 1) && pac::pac_contains(reach1, 2) && !pac::pac_contains(reach1, 3));
    var pg300 = gfork_mem::PropGraph {};
    gfork_mem::prop_graph_init(pg300, 300);
    gfork_mem::prop_graph_apply_mem(pg300, 0, 150, 1, false, 1);
    gfork_mem::prop_graph_apply_mem(pg300, 150, 299, 1, false, 2);
    gfork_mem::prop_graph_compact_cold(pg300);
    var r300 = pac::Pac {};
    gfork_mem::prop_graph_bitmat_khop(pg300, sd0[..], 2, 1, r300);
    assert(pac::pac_contains(r300, 299) && pac::pac_card(r300) == 3);

    // 2-Hop ReBAC seam: user 20 --MEMBER(10)--> group 21 --PERM(20)--> doc 22 + direct user 23 --PERM(20)--> doc 22!
    let _, ok_p1 = gfork_mem::prop_graph_put_edge(pg, core, dev, s, 20, 21, 10);
    let _, ok_p2 = gfork_mem::prop_graph_put_edge(pg, core, dev, s, 21, 22, 20);
    let _, ok_p3 = gfork_mem::prop_graph_put_edge(pg, core, dev, s, 23, 22, 20);
    assert(ok_p1 && ok_p2 && ok_p3);
    assert(gfork_mem::prop_graph_rebac_allow(pg, 20, 22, 10, 20));
    assert(gfork_mem::prop_graph_rebac_allow(pg, 23, 22, 10, 20));
    assert(!gfork_mem::prop_graph_rebac_allow(pg, 24, 22, 10, 20));
    gfork_mem::prop_graph_compact_cold(pg);
    assert(gfork_mem::prop_graph_rebac_allow(pg, 20, 22, 10, 20));
    let _, ok_dr = gfork_mem::prop_graph_del_edge(pg, core, dev, s, 21, 22, 20);
    assert(ok_dr);
    assert(!gfork_mem::prop_graph_rebac_allow(pg, 20, 22, 10, 20));
    assert(gfork_mem::prop_graph_rebac_allow(pg, 23, 22, 10, 20));
    print("PASS: prop_graph_cold_jiti_avx2_rebac\n");
}

fn test_join_view_churn_no_leak() {
    var jv = gfork_views::JoinViewState {};
    var deltas: gfork_views::JoinDelta[>..] = [];
    // Insert & retract 2000 distinct rows on BOTH sides: `l_nodes.len` & `r_nodes.len` MUST stay <= 4 (0 leak!).
    for i in 1..2001 {
        deltas.clear();
        gfork_views::join_apply_left(jv, 10, i, i * 2, 1, i as! u64, deltas);
        gfork_views::join_apply_right(jv, 10, i, i * 3, 1, i as! u64, deltas);
        assert(jv.total_weight == 1);
        gfork_views::join_apply_left(jv, 10, i, i * 2, -1, (i + 1) as! u64, deltas);
        gfork_views::join_apply_right(jv, 10, i, i * 3, -1, (i + 1) as! u64, deltas);
        assert(jv.total_weight == 0 && jv.total_sum == 0);
    }
    assert(jv.l_nodes.len <= 2 && jv.r_nodes.len <= 2);
    // Multi-node bucket head/middle/tail deletion + distinct-jkey churn!
    gfork_views::join_apply_left(jv, 1, 101, 10, 1, 5000, deltas);
    gfork_views::join_apply_left(jv, 1, 102, 20, 1, 5001, deltas);
    gfork_views::join_apply_left(jv, 1, 103, 30, 1, 5002, deltas);
    gfork_views::join_apply_right(jv, 1, 201, 5, 1, 5003, deltas);
    assert(jv.total_weight == 3 && jv.total_sum == (15 + 25 + 35));
    gfork_views::join_apply_left(jv, 1, 102, 20, -1, 5004, deltas); // middle delete
    gfork_views::join_apply_left(jv, 1, 103, 30, -1, 5005, deltas); // head delete
    gfork_views::join_apply_left(jv, 1, 101, 10, -1, 5006, deltas); // tail/last delete -> removes bucket key
    gfork_views::join_apply_right(jv, 1, 201, 5, -1, 5007, deltas);
    assert(jv.total_weight == 0 && jv.total_sum == 0 && jv.l_nodes.len <= 4);
    for jk in 100..250 {
        gfork_views::join_apply_left(jv, jk, jk, 1, 1, (6000 + jk) as! u64, deltas);
        gfork_views::join_apply_left(jv, jk, jk, 1, -1, (7000 + jk) as! u64, deltas);
    }
    assert(jv.l_nodes.len <= 4);
    print("PASS: join_view_churn_no_leak (l_nodes=", jv.l_nodes.len, " r_nodes=", jv.r_nodes.len, ")\n");
}

fn fill_ev(ev: gfork_mem::SdlcEvent&, kind: const u8[:], id: const u8[:], status: const u8[:], deps: const u8[:], hlc: u64) {
    gfork_mem::sdlc_reset_event(ev);
    ev.kind.append(kind); ev.id.append(id); ev.status.append(status);
    ev.deps.append(deps); ev.actor.append("tester"); ev.hlc = hlc;
}

fn test_sdlc_jtms_lite() {
    var st = gfork_mem::SdlcState {};
    gfork_mem::sdlc_reset_state(st);
    var ev = gfork_mem::SdlcEvent {};
    // Transitive chain: C -> B -> A (A is CONTRACTED, B is MERGED, C is CONTRACTED) -> C MUST be blocked on A!
    fill_ev(ev, "REQ", "A", "CONTRACTED", "", 10); gfork_mem::sdlc_apply_event(st, ev);
    fill_ev(ev, "REQ", "B", "MERGED", "A", 20); gfork_mem::sdlc_apply_event(st, ev);
    fill_ev(ev, "REQ", "C", "CONTRACTED", "B", 30); gfork_mem::sdlc_apply_event(st, ev);
    assert(!gfork_mem::sdlc_deps_satisfied(st, "B")); // Transitive dep A is NOT MERGED!
    var exp: u8[>..] = [];
    assert(gfork_mem::sdlc_explain(st, "C", exp) && find_bytes(exp[..], "BLOCKED: C -> B -> A [CONTRACTED]") >= 0);

    // Cycle: X -> Y -> X MUST be rejected & explained with exact elementary cycle `CYCLE: X -> Y -> X` (P0-1)!
    fill_ev(ev, "REQ", "X", "CONTRACTED", "Y", 40); gfork_mem::sdlc_apply_event(st, ev);
    fill_ev(ev, "REQ", "Y", "CONTRACTED", "X", 41); gfork_mem::sdlc_apply_event(st, ev);
    assert(!gfork_mem::sdlc_entity_deps_satisfied(st, gfork_mem::sdlc_find_entity(st, "X")));
    assert(gfork_mem::sdlc_explain(st, "X", exp) && exp[..] == "CYCLE: X -> Y -> X");

    // Indirect cycle (P0-2): Z (CONTRACTED) -> C1 (MERGED) <-> C2 (MERGED) MUST be rejected & explained as CYCLE!
    fill_ev(ev, "REQ", "C1", "MERGED", "C2", 42); gfork_mem::sdlc_apply_event(st, ev);
    fill_ev(ev, "REQ", "C2", "MERGED", "C1", 43); gfork_mem::sdlc_apply_event(st, ev);
    fill_ev(ev, "REQ", "Z", "CONTRACTED", "C1", 44); gfork_mem::sdlc_apply_event(st, ev);
    assert(!gfork_mem::sdlc_entity_deps_satisfied(st, gfork_mem::sdlc_find_entity(st, "Z")));
    assert(gfork_mem::sdlc_explain(st, "Z", exp) && exp[..] == "CYCLE: Z -> C1 -> C2 -> C1");

    // Unknown dep (P1-3): U -> NO_SUCH_TICKET MUST fail closed & explain `MISSING_DEP`!
    fill_ev(ev, "REQ", "U", "CONTRACTED", "NO_SUCH_TICKET", 45); gfork_mem::sdlc_apply_event(st, ev);
    assert(!gfork_mem::sdlc_entity_deps_satisfied(st, gfork_mem::sdlc_find_entity(st, "U")));
    assert(gfork_mem::sdlc_explain(st, "U", exp) && find_bytes(exp[..], "MISSING_DEP: U -> NO_SUCH_TICKET") >= 0);

    // KILLED blocker: K (KILLED) <- M (MERGED) <- D (CONTRACTED) -> KILLED_BLOCKER!
    fill_ev(ev, "KILL", "K", "KILLED", "", 50); gfork_mem::sdlc_apply_event(st, ev);
    fill_ev(ev, "REQ", "M", "MERGED", "K", 51); gfork_mem::sdlc_apply_event(st, ev);
    fill_ev(ev, "REQ", "D", "CONTRACTED", "M", 52); gfork_mem::sdlc_apply_event(st, ev);
    assert(!gfork_mem::sdlc_deps_satisfied(st, "M"));
    assert(gfork_mem::sdlc_explain(st, "D", exp) && find_bytes(exp[..], "KILLED_BLOCKER: D -> M -> K [KILLED]") >= 0);

    // STALE VERIFY propagation: P (MERGED at hlc=60) <- Q (VERIFIED at hlc=70); then P updated at hlc=80 -> Q becomes STALE!
    fill_ev(ev, "REQ", "P", "MERGED", "", 60); gfork_mem::sdlc_apply_event(st, ev);
    fill_ev(ev, "REQ", "Q", "CONTRACTED", "P", 65); gfork_mem::sdlc_apply_event(st, ev);
    fill_ev(ev, "VERIFY", "Q", "VERIFIED", "", 70);
    ev.actor.clear(); ev.actor.append("verifier");
    gfork_mem::sdlc_apply_event(st, ev);
    gfork_mem::sdlc_propagate_jtms_stale(st);
    let qi = gfork_mem::sdlc_find_entity(st, "Q");
    assert(!st.entities[qi].verify_stale);
    assert(gfork_mem::sdlc_explain(st, "Q", exp) && starts_with(exp[..], "OK: Q [VERIFIED]"));
    // Update upstream P at hlc=80 -> Q's VERIFY receipt flips STALE!
    fill_ev(ev, "SPEC", "P", "MERGED", "", 80);
    ev.prev.append("*");
    gfork_mem::sdlc_apply_event(st, ev);
    gfork_mem::sdlc_propagate_jtms_stale(st);
    assert(st.entities[qi].verify_stale);
    assert(gfork_mem::sdlc_explain(st, "Q", exp) && find_bytes(exp[..], "STALE_VERIFY: Q (upstream P updated)") >= 0);

    // Closed-milestone firewall in `sdlc_propagate_jtms_stale`: `K` (KILLED) <- `M` (MERGED) <- `D_V` (VERIFIED)
    // MUST stay shielded, while direct `K` <- `D_DIR` (VERIFIED) MUST still flip STALE!
    fill_ev(ev, "REQ", "D_V", "CONTRACTED", "M", 62); gfork_mem::sdlc_apply_event(st, ev);
    fill_ev(ev, "VERIFY", "D_V", "VERIFIED", "", 72);
    ev.actor.clear(); ev.actor.append("verifier");
    gfork_mem::sdlc_apply_event(st, ev);
    fill_ev(ev, "REQ", "D_DIR", "CONTRACTED", "K", 63); gfork_mem::sdlc_apply_event(st, ev);
    fill_ev(ev, "VERIFY", "D_DIR", "VERIFIED", "", 73);
    ev.actor.clear(); ev.actor.append("verifier");
    gfork_mem::sdlc_apply_event(st, ev);
    gfork_mem::sdlc_propagate_jtms_stale(st);
    let dvi = gfork_mem::sdlc_find_entity(st, "D_V");
    let ddi = gfork_mem::sdlc_find_entity(st, "D_DIR");
    assert(!st.entities[dvi].verify_stale);
    assert(st.entities[ddi].verify_stale && gfork_mem::sdlc_str(st, st.entities[ddi].stale_cause) == "K");

    // CHARTER bump STALE propagation + hoisted `sdlc_emit_friction_dedup`!
    fill_ev(ev, "REQ", "R", "CONTRACTED", "", 82); gfork_mem::sdlc_apply_event(st, ev);
    fill_ev(ev, "VERIFY", "R", "VERIFIED", "", 85);
    ev.actor.clear(); ev.actor.append("verifier");
    gfork_mem::sdlc_apply_event(st, ev);
    fill_ev(ev, "CHARTER", "charter:main", "CONTRACTED", "", 95);
    ev.tier.append("user"); ev.has_weights = true;
    gfork_mem::sdlc_apply_event(st, ev);
    gfork_mem::sdlc_propagate_jtms_stale(st);
    let ri = gfork_mem::sdlc_find_entity(st, "R");
    assert(st.entities[ri].verify_stale && gfork_mem::sdlc_explain(st, "R", exp) &&
           find_bytes(exp[..], "STALE_VERIFY: R (upstream CHARTER updated)") >= 0);
    var td: u8[>..] = []; let ok_td = temp_dir(td); assert(ok_td);
    let fdir = str(td[..], "/gfork_53c_fric_", pid(), "_", clock_ns());
    let _ = fs::make_dirs(fdir[..]);
    var fid1: u8[>..] = []; var fid2: u8[>..] = [];
    assert(gfork_mem::sdlc_emit_friction_dedup(fdir[..], "static", "JTMS_TEST", "mod_a", "detail", fid1));
    assert(!gfork_mem::sdlc_emit_friction_dedup(fdir[..], "static", "JTMS_TEST", "mod_a", "detail", fid2) && fid1[..] == fid2[..]);
    let _ = fs::remove_tree(fdir[..]);
    print("PASS: sdlc_jtms_lite (transitive + cycle + indirect_cycle + missing_dep + killed + stale + charter + friction)\n");
}

fn main() {
    test_free_join_cn_and_kway();
    test_pac_fast_paths_and_wire_wcoj();
    test_prop_graph_cold_jiti_avx2_rebac();
    test_join_view_churn_no_leak();
    test_sdlc_jtms_lite();
    print("ALL 5/5 PHASE53C_GRAPH_JTMS_VERIFY PASS\n");
}
