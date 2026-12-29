// Phase 53B-CSR-VERIFY-BLAME — Unified CSR Graph Kernel, GPU Divergence/Affine,
// Policy CSR+Dominance, Z3 Vacuity Blame, Secret Provenance & Transitive Conformance Gate.

import std, os, proc, csr, build, ilp;
import gfork_mem.sem_merge, gfork_mem.code_index;

fn run_goose(exe: const u8[:], sub_args: const (const u8[:])[:], out: u8[>..]&) -> i64 {
    out.clear();
    var argv: (const u8[:])[>..] = [exe];
    for a in sub_args { argv.push(a); }
    var so: u8[>..] = [];
    var se: u8[>..] = [];
    let rc = proc::run_args(argv[..], so, se, "", "", 60000);
    out.append(so[..]);
    if se.len > 0 { out.append(se[..]); }
    return rc;
}

fn main() {
    var exe: u8[>..] = [];
    resolve_goose_bin(exe);
    let root = ".work/p53b_csr_vb";
    let _ = make_dir(".work");
    let _ = make_dir(root);
    var out: u8[>..] = [];
    var passed: i64 = 0;
    let total: i64 = 9;

    // [1] Canonical stdlib/csr.goose GraphScratch + 6+1 primitives
    var g = csr::CsrSlice<u32> {};
    var rev = csr::CsrSlice<u32> {};
    var gs = csr::GraphScratch {};
    // Fail-closed OOB edge rejection
    let bad_s: u32[1] = [0];
    let bad_d: u32[1] = [5];
    assert(!csr::csr_build_directed(g, gs, 3, bad_s[..], bad_d[..]));
    // 6-node graph: 0->1->2->3, 0->4->3 (shorter 2-hop path to 3!), 3->5
    let es: u32[6] = [0, 1, 2, 0, 4, 3];
    let ed: u32[6] = [1, 2, 3, 4, 3, 5];
    assert(csr::csr_build_directed(g, gs, 6, es[..], ed[..]));
    csr::csr_transpose(g, rev, gs);
    assert(csr::slice_get(rev, 3).len == 2); // incoming from 2 and 4

    var is_tgt: u8[6] = [0, 0, 0, 1, 0, 0];
    var spath: u32[>..] = [];
    assert(csr::csr_bfs_shortest(g, gs, 0, is_tgt[..], spath));
    assert(spath.len == 3 && spath[0] == 0 && spath[1] == 4 && spath[2] == 3);

    // Cone with stop firewall at node 4 (blocks 4->3 but still reaches 3 via 1->2->3)
    var stop_m: u8[6] = [0, 0, 0, 0, 1, 0];
    var cone: u32[>..] = [];
    let s0: u32[1] = [0];
    csr::csr_bfs_cone(g, gs, s0[..], stop_m[..], cone);
    assert(cone.len == 6);
    var wpath: u32[>..] = [];
    assert(csr::csr_reconstruct_path(gs, 3, wpath));
    assert(wpath.len == 4 && wpath[1] == 1 && wpath[2] == 2 && wpath[3] == 3);

    // Topo sort on DAG succeeds, cycle fails
    var ord: u32[>..] = [];
    assert(csr::csr_topo_sort(g, gs, ord) && ord.len == 6 && ord[0] == 0 && ord[5] == 5);
    var cyc_out: u32[>..] = [];
    assert(!csr::csr_shortest_cycle(g, gs, cyc_out));

    // 100-node big cycle + 3-node inner cycle (2->0->1->2): shortest_cycle returns exact 3-hop cycle!
    var cs: u32[>..] = [];
    var cd: u32[>..] = [];
    for k in 0..100 {
        cs.push(k as! u32);
        cd.push(((k + 1) % 100) as! u32);
    }
    cs.push(2); cd.push(0); // creates 0->1->2->0 length-3 cycle inside 100-node SCC!
    var gc = csr::CsrSlice<u32> {};
    assert(csr::csr_build_directed(gc, gs, 100, cs[..], cd[..]));
    var comp_id: u32[>..] = [];
    var comp_sz: u32[>..] = [];
    let nscc = csr::csr_tarjan_scc(gc, gs, comp_id, comp_sz);
    assert(nscc == 1 && comp_sz[0] == 100);
    assert(!csr::csr_topo_sort(gc, gs, ord));
    assert(csr::csr_shortest_cycle(gc, gs, cyc_out));
    assert(cyc_out.len == 4 && cyc_out[0] == cyc_out[3]); // 3 edges = 4 vertices [u0, u1, u2, u0]

    // Self-loop [u, u], 2-cycle [u, v, u], and u32 gen wraparound (0xFFFFFFFF -> 1)
    var g_sl = csr::CsrSlice<u32> {};
    let sl_s: u32[1] = [0];
    let sl_d: u32[1] = [0];
    assert(csr::csr_build_directed(g_sl, gs, 1, sl_s[..], sl_d[..]));
    assert(csr::csr_shortest_cycle(g_sl, gs, cyc_out) && cyc_out.len == 2 && cyc_out[0] == 0 && cyc_out[1] == 0);
    var g_2c = csr::CsrSlice<u32> {};
    let c2_s: u32[2] = [0, 1];
    let c2_d: u32[2] = [1, 0];
    assert(csr::csr_build_directed(g_2c, gs, 2, c2_s[..], c2_d[..]));
    assert(csr::csr_shortest_cycle(g_2c, gs, cyc_out) && cyc_out.len == 3 && cyc_out[0] == cyc_out[2]);
    gs.gen = 0xFFFFFFFF;
    assert(csr::csr_bfs_shortest(g, gs, 0, is_tgt[..], spath) && gs.gen == 1 && spath.len == 3);
    passed += 1;
    print("  [1/9] stdlib/csr.goose GraphScratch + 6 primitives (SCC/BFS/cycle/topo): PASS");

    // [2] stdlib/build.goose topo_order & stdlib/ilp.goose dag_is_acyclic via csr.goose
    var dag = build::Dag {};
    let t0 = build::add_target(dag, "a", "echo a");
    let t1 = build::add_target(dag, "b", "echo b");
    let t2 = build::add_target(dag, "c", "echo c");
    build::add_dep(dag, t1, t0); // b depends on a
    build::add_dep(dag, t2, t1); // c depends on b
    var bord: i64[>..] = [];
    assert(build::topo_order(dag, bord) && bord.len == 3 && bord[0] == t0 && bord[1] == t1 && bord[2] == t2);
    build::add_dep(dag, t0, t2); // introduce cycle
    assert(!build::topo_order(dag, bord));
    let du: i64[2] = [0, 1];
    let dv: i64[2] = [1, 2];
    assert(ilp::dag_is_acyclic(3, du[..], dv[..]));
    let cu: i64[3] = [0, 1, 2];
    let cv: i64[3] = [1, 2, 0];
    assert(!ilp::dag_is_acyclic(3, cu[..], cv[..]));
    let su: i64[1] = [0];
    assert(!ilp::dag_is_acyclic(1, su[..], su[..])); // self-loop rejected
    passed += 1;
    print("  [2/9] stdlib/build.goose & stdlib/ilp.goose CSR migrations: PASS");

    // [3] packages/gfork_mem/sem_merge.goose arbitrary-depth transitive pure/impure & #secret closure
    let base_d: gfork_mem::DeclUnit[4] = [
        gfork_mem::DeclUnit { id: 1, forbid_effects: gfork_mem::EFF_IO, callee_id: 2 },
        gfork_mem::DeclUnit { id: 2, callee_id: 3 },
        gfork_mem::DeclUnit { id: 3, callee_id: 4 },
        gfork_mem::DeclUnit { id: 4, effects_mask: 0 },
    ];
    let theirs_impure: gfork_mem::DeclUnit[4] = [
        gfork_mem::DeclUnit { id: 1, forbid_effects: gfork_mem::EFF_IO, callee_id: 2 },
        gfork_mem::DeclUnit { id: 2, callee_id: 3 },
        gfork_mem::DeclUnit { id: 3, callee_id: 4 },
        gfork_mem::DeclUnit { id: 4, body_hash: 99, effects_mask: gfork_mem::EFF_IO },
    ];
    var mres = gfork_mem::SemMergeResult {};
    assert(!gfork_mem::sem_merge_3way(base_d[..], base_d[..], theirs_impure[..], mres));
    assert(mres.status == gfork_mem::MERGE_CONFLICT_EFFECT && mres.conflicts.len >= 1);
    assert(mres.conflicts[0].decl_a == 1 && mres.conflicts[0].decl_b == 4);

    let base_sec: gfork_mem::DeclUnit[4] = [
        gfork_mem::DeclUnit { id: 10, forbid_effects: gfork_mem::EFF_SECRET, callee_id: 20 },
        gfork_mem::DeclUnit { id: 20, callee_id: 30 },
        gfork_mem::DeclUnit { id: 30, callee_id: 40 },
        gfork_mem::DeclUnit { id: 40, effects_mask: 0 },
    ];
    let theirs_sec: gfork_mem::DeclUnit[4] = [
        gfork_mem::DeclUnit { id: 10, forbid_effects: gfork_mem::EFF_SECRET, callee_id: 20 },
        gfork_mem::DeclUnit { id: 20, callee_id: 30 },
        gfork_mem::DeclUnit { id: 30, callee_id: 40 },
        gfork_mem::DeclUnit { id: 40, body_hash: 55, effects_mask: gfork_mem::EFF_SECRET },
    ];
    assert(!gfork_mem::sem_merge_3way(base_sec[..], base_sec[..], theirs_sec[..], mres));
    assert(mres.status == gfork_mem::MERGE_CONFLICT_SECRET && mres.conflicts.len >= 1);
    assert(mres.conflicts[0].decl_a == 10 && mres.conflicts[0].decl_b == 40);

    let theirs_clean: gfork_mem::DeclUnit[4] = [
        gfork_mem::DeclUnit { id: 1, forbid_effects: gfork_mem::EFF_IO, callee_id: 2 },
        gfork_mem::DeclUnit { id: 2, callee_id: 3 },
        gfork_mem::DeclUnit { id: 3, callee_id: 4 },
        gfork_mem::DeclUnit { id: 4, body_hash: 77, effects_mask: 0 },
    ];
    assert(gfork_mem::sem_merge_3way(base_d[..], base_d[..], theirs_clean[..], mres));
    assert(mres.ok);
    // Call-graph cycle (A -> B -> A) and self-call (A.callee_id == A.id)
    let cyc_d: gfork_mem::DeclUnit[2] = [
        gfork_mem::DeclUnit { id: 100, forbid_effects: gfork_mem::EFF_IO, callee_id: 101 },
        gfork_mem::DeclUnit { id: 101, callee_id: 100, effects_mask: gfork_mem::EFF_IO },
    ];
    assert(!gfork_mem::sem_merge_3way(cyc_d[..], cyc_d[..], cyc_d[..], mres));
    let self_d: gfork_mem::DeclUnit[1] = [
        gfork_mem::DeclUnit { id: 200, forbid_effects: gfork_mem::EFF_IO, callee_id: 200, effects_mask: gfork_mem::EFF_IO },
    ];
    assert(!gfork_mem::sem_merge_3way(self_d[..], self_d[..], self_d[..], mres));
    passed += 1;
    print("  [3/9] sem_merge 3-hop transitive pure/impure conflict closure: PASS");

    // [4] stdlib/checks.goose policy_enforced CSR + blame witness + check-before-mutate dominance
    let f_pol_bad = str(root, "/pol_bad.goose");
    let _ = write_file(f_pol_bad[..], "#import checks;\n#policy struct Item { v: i64 = 0 }\nfn Item_insert() {}\nfn Item_can_write() -> bool { return true; }\nfn mid_helper() { Item_insert(); }\n#route\nfn handle_bad() { mid_helper(); }\n#check #run checks::policy_enforced();\nfn main() { handle_bad(); }\n");
    let r_pb = run_goose(exe[..], ["check", f_pol_bad[..]], out);
    assert(r_pb != 0 && find_bytes(out[..], "[blame: handle_bad -> mid_helper -> Item_insert]") >= 0);

    let f_pol_ord = str(root, "/pol_order_bad.goose");
    let _ = write_file(f_pol_ord[..], "#import checks;\n#policy struct Item { v: i64 = 0 }\nfn Item_insert() {}\nfn Item_can_write() -> bool { return true; }\n#route\nfn handle_ord() {\n    Item_insert();\n    let _ = Item_can_write();\n}\n#check #run checks::policy_enforced();\nfn main() { handle_ord(); }\n");
    let r_po = run_goose(exe[..], ["check", f_pol_ord[..]], out);
    assert(r_po != 0 && find_bytes(out[..], "before policy gate") >= 0);

    let f_pol_hord = str(root, "/pol_helper_order_bad.goose");
    let _ = write_file(f_pol_hord[..], "#import checks;\n#policy struct Item { v: i64 = 0 }\nfn Item_insert() {}\nfn Item_can_write() -> bool { return true; }\nfn bad_helper() {\n    Item_insert();\n    let _ = Item_can_write();\n}\n#route\nfn handle_hord() { bad_helper(); }\n#check #run checks::policy_enforced();\nfn main() { handle_hord(); }\n");
    let r_pho = run_goose(exe[..], ["check", f_pol_hord[..]], out);
    assert(r_pho != 0 && find_bytes(out[..], "before policy gate") >= 0);

    let f_pol_ok = str(root, "/pol_ok.goose");
    let _ = write_file(f_pol_ok[..], "#import checks;\n#policy struct Item { v: i64 = 0 }\nfn Item_insert() {}\nfn Item_can_write() -> bool { return true; }\n#route\nfn handle_ok() {\n    if Item_can_write() { Item_insert(); }\n}\n#check #run checks::policy_enforced();\nfn main() { handle_ok(); }\n");
    let r_pok = run_goose(exe[..], ["check", f_pol_ok[..]], out);
    assert(r_pok == 0);
    passed += 1;
    print("  [4/9] checks::policy_enforced CSR blame witness + check-before-mutate dominance: PASS");

    // [5] tools/conformance_scan.goose transitive dead-cycle + test-only-chain detection
    let cs_pkg_dir = str(root, "/packages");
    let _ = make_dir(cs_pkg_dir[..]);
    let f_cs_pkg = str(cs_pkg_dir[..], "/my_mod.goose");
    let f_cs_tst = str(root, "/my_mod_test.goose");
    let _ = write_file(f_cs_pkg[..], "namespace my_mod;\nfn live_pub() -> i64 { return 1; }\nfn dead_wrap() -> i64 { return dead_a(2); }\nrecursive fn dead_a(n: i64) -> i64 { if n <= 0 { return 0; } return dead_b(n - 1); }\nrecursive fn dead_b(n: i64) -> i64 { return dead_a(n - 1); }\nfn only_t_leaf() -> i64 { return 7; }\nfn only_t_mid() -> i64 { return only_t_leaf(); }\n");
    let _ = write_file(f_cs_tst[..], "import packages.my_mod;\nfn main() { assert(my_mod::only_t_mid() == 7); }\n");
    let r_cs = run_goose(exe[..], ["run", "tools/conformance_scan.goose", "--", "--json", f_cs_tst[..]], out);
    assert(r_cs == 0);
    assert(find_bytes(out[..], "\"dead_cycle_count\":2") >= 0);
    assert(find_bytes(out[..], "\"test_only_count\":2") >= 0);
    assert(find_bytes(out[..], "only_t_leaf") >= 0 && find_bytes(out[..], "only_t_mid") >= 0);
    passed += 1;
    print("  [5/9] conformance_scan transitive dead-cycle (2) + test-only-chain (2): PASS");

    // [6] src/gpu_emit.h >16-hop converged divergence fixpoint + affine mod-32 SMEM lattice
    let f_gpu_div = str(root, "/gpu_div20.goose");
    let _ = write_file(f_gpu_div[..], "import std, gpu;\n#gpu::kernel\nfn k_div20(out: u32[:]) {\n    var v0: u32 = gpu::tid_x();\n    var v1: u32 = 0; var v2: u32 = 0; var v3: u32 = 0; var v4: u32 = 0;\n    var v5: u32 = 0; var v6: u32 = 0; var v7: u32 = 0; var v8: u32 = 0;\n    var v9: u32 = 0; var v10: u32 = 0; var v11: u32 = 0; var v12: u32 = 0;\n    var v13: u32 = 0; var v14: u32 = 0; var v15: u32 = 0; var v16: u32 = 0;\n    var v17: u32 = 0; var v18: u32 = 0; var v19: u32 = 0;\n    for it in 0..20 {\n        v19 = v18; v18 = v17; v17 = v16; v16 = v15; v15 = v14;\n        v14 = v13; v13 = v12; v12 = v11; v11 = v10; v10 = v9;\n        v9 = v8; v8 = v7; v7 = v6; v6 = v5; v5 = v4;\n        v4 = v3; v3 = v2; v2 = v1; v1 = v0;\n    }\n    if v19 > 0 { gpu::workgroup_barrier(); }\n    let gid = gpu::gid_x();\n    if gid < out.len { out[gid] = v19; }\n}\nfn main() { let w = gpu_wgsl(k_div20); assert(w.len > 0); }\n");
    let r_gd = run_goose(exe[..], ["check", f_gpu_div[..]], out);
    assert(r_gd != 0 && find_bytes(out[..], "must be structurally uniform") >= 0);

    // Directly exercise src/gpu_emit.h's converged >16-pass divergence fixpoint (bypassing ParChecker
    // barrier rejection): 20-hop reverse-copy chain from tid_x() into `v19` MUST NOT emit `bra.uni`
    // in PTX (whereas the identical uniform chain `v0 = 1` DOES emit `bra.uni`!).
    let f_gpu_div_ptx = str(root, "/gpu_div20_ptx.goose");
    let _ = write_file(f_gpu_div_ptx[..], "import std, gpu;\n#gpu::kernel\nfn k_div20_ptx(out: u32[:]) {\n    var v0: u32 = gpu::tid_x();\n    var v1: u32 = 0; var v2: u32 = 0; var v3: u32 = 0; var v4: u32 = 0;\n    var v5: u32 = 0; var v6: u32 = 0; var v7: u32 = 0; var v8: u32 = 0;\n    var v9: u32 = 0; var v10: u32 = 0; var v11: u32 = 0; var v12: u32 = 0;\n    var v13: u32 = 0; var v14: u32 = 0; var v15: u32 = 0; var v16: u32 = 0;\n    var v17: u32 = 0; var v18: u32 = 0; var v19: u32 = 0;\n    for it in 0..20 {\n        v19 = v18; v18 = v17; v17 = v16; v16 = v15; v15 = v14;\n        v14 = v13; v13 = v12; v12 = v11; v11 = v10; v10 = v9;\n        v9 = v8; v8 = v7; v7 = v6; v6 = v5; v5 = v4;\n        v4 = v3; v3 = v2; v2 = v1; v1 = v0;\n    }\n    var res: u32 = 0;\n    if v19 > 0 { res = 1; } else { res = 2; }\n    let gid = gpu::gid_x();\n    if gid < out.len { out[gid] = res; }\n}\n#gpu::kernel\nfn k_unif20_ptx(out: u32[:]) {\n    var v0: u32 = 1;\n    var v1: u32 = 0; var v2: u32 = 0; var v3: u32 = 0; var v4: u32 = 0;\n    var v5: u32 = 0; var v6: u32 = 0; var v7: u32 = 0; var v8: u32 = 0;\n    var v9: u32 = 0; var v10: u32 = 0; var v11: u32 = 0; var v12: u32 = 0;\n    var v13: u32 = 0; var v14: u32 = 0; var v15: u32 = 0; var v16: u32 = 0;\n    var v17: u32 = 0; var v18: u32 = 0; var v19: u32 = 0;\n    for it in 0..20 {\n        v19 = v18; v18 = v17; v17 = v16; v16 = v15; v15 = v14;\n        v14 = v13; v13 = v12; v12 = v11; v11 = v10; v10 = v9;\n        v9 = v8; v8 = v7; v7 = v6; v6 = v5; v5 = v4;\n        v4 = v3; v3 = v2; v2 = v1; v1 = v0;\n    }\n    var res: u32 = 0;\n    if v19 > 0 { res = 1; } else { res = 2; }\n    let gid = gpu::gid_x();\n    if gid < out.len { out[gid] = res; }\n}\nfn count_sub(hay: const u8[:], ndl: const u8[:]) -> i64 {\n    var c: i64 = 0;\n    var pos: i64 = 0;\n    while pos + ndl.len <= hay.len {\n        let idx = find_bytes(hay[pos..], ndl);\n        if idx < 0 { break; }\n        c += 1;\n        pos = pos + idx + ndl.len;\n    }\n    return c;\n}\nfn main() {\n    let pd = gpu_ptx(k_div20_ptx);\n    let pu = gpu_ptx(k_unif20_ptx);\n    assert(pd.len > 0 && pu.len > 0);\n    assert(count_sub(pd, \"bra.uni\") < count_sub(pu, \"bra.uni\"));\n}\n");
    let r_gdp = run_goose(exe[..], ["run", f_gpu_div_ptx[..]], out);
    assert(r_gdp == 0);

    let f_gpu_aff = str(root, "/gpu_aff32.goose");
    let _ = write_file(f_gpu_aff[..], "import std, gpu;\n#gpu::kernel\nfn k_aff32(out: u32[:]) {\n    var sm = gpu::SharedTile<u32, 1024> { data: [0; 1024] };\n    let tx = gpu::tid_x();\n    if tx < 1024 { sm.data[tx] = tx; }\n    gpu::workgroup_barrier();\n    let idx: u32 = (tx & 31) * 32;\n    let gid = gpu::gid_x();\n    if gid < out.len && idx < 1024 { out[gid] = sm.data[idx]; }\n}\nfn main() { let w = gpu_wgsl(k_aff32); assert(w.len > 0); }\n");
    let r_ga = run_goose(exe[..], ["check", f_gpu_aff[..]], out);
    assert(r_ga == 0 && find_bytes(out[..], "bank conflict") >= 0);

    // Negative cases: padded stride 33 & mixed wrapped-mod32 `((tx * 31) & 31) + tx` must NOT warn!
    let f_gpu_pad = str(root, "/gpu_aff_pad.goose");
    let _ = write_file(f_gpu_pad[..], "import std, gpu;\n#gpu::kernel\nfn k_aff_pad(out: u32[:]) {\n    var sm = gpu::SharedTile<u32, 1056> { data: [0; 1056] };\n    let tx = gpu::tid_x();\n    if tx < 1056 { sm.data[tx] = tx; }\n    gpu::workgroup_barrier();\n    let idx1: u32 = (tx & 31) * 33;\n    let idx2: u32 = ((tx * 31) & 31) + tx;\n    let gid = gpu::gid_x();\n    if gid < out.len && idx1 < 1056 && idx2 < 1056 { out[gid] = sm.data[idx1] + sm.data[idx2]; }\n}\nfn main() { let w = gpu_wgsl(k_aff_pad); assert(w.len > 0); }\n");
    let r_gp = run_goose(exe[..], ["check", f_gpu_pad[..]], out);
    assert(r_gp == 0 && find_bytes(out[..], "bank conflict") < 0);

    // u64 SharedTile (eb = 8): stride 16 * 8 = 128 bytes -> warns!
    let f_gpu_u64 = str(root, "/gpu_aff_u64.goose");
    let _ = write_file(f_gpu_u64[..], "import std, gpu;\n#gpu::kernel\nfn k_aff_u64(out: u32[:]) {\n    var sm = gpu::SharedTile<u64, 512> { data: [0; 512] };\n    let tx = gpu::tid_x();\n    if tx < 512 { sm.data[tx] = tx as u64; }\n    gpu::workgroup_barrier();\n    let idx: u32 = (tx & 31) * 16;\n    let gid = gpu::gid_x();\n    if gid < out.len && idx < 512 { out[gid] = (sm.data[idx] & 0xFFFF) as! u32; }\n}\nfn main() { let w = gpu_ptx(k_aff_u64); assert(w.len > 0); }\n");
    let r_gu = run_goose(exe[..], ["check", f_gpu_u64[..]], out);
    assert(r_gu == 0 && find_bytes(out[..], "bank conflict") >= 0);
    passed += 1;
    print("  [6/9] gpu_emit.h 20-hop converged divergence + affine mod-32 SMEM bank conflict: PASS");

    // [7] src/z3prove.h Vacuous==1 minimal unsat-core line blame
    let f_vac = str(root, "/z3_vac_blame.goose");
    let _ = write_file(f_vac[..], "import os;\nfn vac_fn(x: i64) -> i64\n    requires x > 10\n    requires x < 5\n    ensures result == 99\n{\n    return x;\n}\nfn main() { let _ = vac_fn(args().len); }\n");
    let r_vac = run_goose(exe[..], ["check", "-O2", "--contracts-report", f_vac[..]], out);
    assert(r_vac == 0 && find_bytes(out[..], "proved vacuously: the check is unreachable (contradicting lines:") >= 0);
    assert(find_bytes(out[..], "3, 4") >= 0);
    // Regression: Vacuous==1 line blame preserved across if/else MergeStates
    let f_vac_m = str(root, "/z3_vac_merge.goose");
    let _ = write_file(f_vac_m[..], "import os;\nfn vac_m(x: i64, b: bool) -> i64\n    requires x > 10\n    requires x < 5\n    ensures result == 99\n{\n    var y: i64 = x;\n    if b { y = y + 1; } else { y = y + 2; }\n    return y;\n}\nfn main() { let _ = vac_m(args().len, args().len > 0); }\n");
    let r_vm = run_goose(exe[..], ["check", "-O2", "--contracts-report", f_vac_m[..]], out);
    assert(r_vm == 0 && find_bytes(out[..], "contradicting lines: 3, 4") >= 0);
    passed += 1;
    print("  [7/9] z3prove.h Vacuous==1 minimal unsat-core line blame (lines 3, 4): PASS");

    // [8] src/secret_taint.h multi-hop provenance chain
    let f_sec = str(root, "/sec_prov.goose");
    let _ = write_file(f_sec[..], "struct Key { #secret k: i64, pub_v: i64 }\nfn leaf_leak(x: i64) { print(x); }\nfn mid_pass(x: i64) { leaf_leak(x + 1); }\nfn main() { mid_pass(Key { k: 7, pub_v: 0 }.k); }\n");
    let r_sec = run_goose(exe[..], ["check", f_sec[..]], out);
    assert(r_sec != 0 && find_bytes(out[..], "secret taint violation") >= 0);
    assert(find_bytes(out[..], "[via main:4 -> mid_pass:3]") >= 0);
    // Mutually recursive secret propagation must terminate cleanly (no infinite provenance loop)
    let f_sec_rec = str(root, "/sec_rec.goose");
    let _ = write_file(f_sec_rec[..], "struct Key { #secret k: i64, pub_v: i64 }\nrecursive fn rec_a(x: i64, n: i64) { if n <= 0 { print(x); return; } rec_b(x, n - 1); }\nrecursive fn rec_b(x: i64, n: i64) { rec_a(x, n - 1); }\nfn main() { rec_a(Key { k: 7, pub_v: 0 }.k, 2); }\n");
    let r_srec = run_goose(exe[..], ["check", f_sec_rec[..]], out);
    assert(r_srec != 0 && find_bytes(out[..], "secret taint violation") >= 0);
    passed += 1;
    print("  [8/9] secret_taint.h multi-hop provenance chain [via main:4 -> mid_pass:3]: PASS");

    // [9] tools/sdlc_verify.goose CSR blame path selftest + --format=agent 1-line blame
    let r_sv_st = run_goose(exe[..], ["run", "tools/sdlc_verify.goose", "--", "--self-test"], out);
    assert(r_sv_st == 0);
    let r_sv_ag = run_goose(exe[..], ["run", "tools/sdlc_verify.goose", "--", "--format=agent", f_sec[..]], out);
    assert(r_sv_ag != 0 && find_bytes(out[..], "FAIL check") >= 0);
    passed += 1;
    print("  [9/9] sdlc_verify CSR blame selftest + --format=agent 1-line blame: PASS");

    assert(passed == total);
    print("phase53b_csr_verify_blame: PASS (9/9)");
}
