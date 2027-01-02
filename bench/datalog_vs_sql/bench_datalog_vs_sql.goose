// Phase 53C Rival Suite (`bench/datalog_vs_sql/bench_datalog_vs_sql.goose`):
// Head-to-head `EXP-DL1..DL4` Datalog / WCOJ / Bit-Matrix / eqrel vs Vendored SQLite 3.49.1 SQL
// with 100% exact result parity + Honest Negative Control (Clause 9 anti-cherry-picking!).
import std, prof, sqlite, egraph;
import free_join from "../../packages/gfork_pack";

fn main() {
    print("=== Phase 53C Datalog / WCOJ vs SQLite 3.49.1 SQL Rival Suite ===\n");

    // ---- Build deterministic sparse graph (N=256 nodes, ~1,600 undirected edges, clustered triangles) ----
    let n_nodes: i64 = 256;
    var eu: u32[>..] = [];
    var ev: u32[>..] = [];
    for u in 0..n_nodes {
        // Local clique edges + pseudo-random chords
        for d in 1..6 {
            let v = (u + d) % n_nodes;
            if u < v { eu.push(u as! u32); ev.push(v as! u32); }
        }
        let c1 = ((u * 37 + 13) % n_nodes);
        if u < c1 && c1 > u + 5 { eu.push(u as! u32); ev.push(c1 as! u32); }
    }
    var off: i64[>..] = [];
    var dst: u32[>..] = [];
    let t_csr0 = clock_ns();
    free_join::build_oriented_csr(n_nodes, eu[..], ev[..], off, dst);
    let csr_prep_ns = (clock_ns() - t_csr0) as f64;

    // Load exact same directed oriented edges into SQLite 3.49.1 in-memory DB with covering index!
    let db = sqlite::open(":memory:");
    assert(db != 0);
    let _ = sqlite::exec(db, "CREATE TABLE edge(u INT, v INT, PRIMARY KEY(u, v)) WITHOUT ROWID;");
    let _ = sqlite::exec(db, "BEGIN;");
    let st_ins = sqlite::prepare(db, "INSERT OR IGNORE INTO edge(u, v) VALUES(?, ?);");
    for u in 0..n_nodes {
        for p in off[u]..off[u + 1] {
            sqlite::stmt_reset(st_ins);
            let _ = sqlite::bind_i64(st_ins, 1, u);
            let _ = sqlite::bind_i64(st_ins, 2, dst[p]);
            let _ = sqlite::step(st_ins);
        }
    }
    let _ = sqlite::exec(db, "COMMIT;");

    // ---- EXP-DL1: WCOJ Triangle Counting (`K3`) vs SQLite 3-Way Self-Join ----
    let tri_wcoj = free_join::triangle_count_wcoj(off[..], dst[..]);
    let st_k3 = sqlite::prepare(db, "SELECT COUNT(*) FROM edge a JOIN edge b ON a.v = b.u JOIN edge c ON a.u = c.u AND b.v = c.v;");
    sqlite::stmt_reset(st_k3);
    assert(sqlite::step(st_k3) == 1);
    let tri_sql = sqlite::col_i64(st_k3, 0);
    assert(tri_wcoj == tri_sql && tri_wcoj > 0);

    var sink: i64 = 0;
    let r_k3_g = prof::repeat_test(dst.len * 4, 32, 200, 400) {
        sink ^= free_join::triangle_count_wcoj(off[..], dst[..]);
    };
    let r_k3_s = prof::repeat_test(dst.len * 4, 8, 200, 40) {
        sqlite::stmt_reset(st_k3);
        if sqlite::step(st_k3) == 1 { sink ^= sqlite::col_i64(st_k3, 0); }
    };
    print("EXP-DL1 K3 Triangles [L1D, Compiled Kernel / No SQL Planner] (exact=", tri_wcoj, ", csr_prep_us=", csr_prep_ns / 1e3,
          "): Gfork WCOJ=", (r_k3_g.min_ns as f64) / 1e3,
          " us | SQLite 3-join=", (r_k3_s.min_ns as f64) / 1e3,
          " us | speedup=", (r_k3_s.min_ns as f64) / max(r_k3_g.min_ns, 1), "x");

    // ---- EXP-DL1b: WCOJ `K4` 4-Clique Counting via `leapfrog_intersect2` ----
    var k4_cnt: i64      = 0;
    var common: u32[>..] = [];
    for u in 0..n_nodes {
        let nu = dst[off[u]..off[u + 1]];
        for pi in 0..nu.len {
            let v = nu[pi] as i64;
            common.clear();
            let k = free_join::leapfrog_intersect2(nu, dst[off[v]..off[v + 1]], common);
            for ci in 0..k {
                let w = common[ci] as i64;
                k4_cnt += free_join::leapfrog_count2(common[0..k], dst[off[w]..off[w + 1]]);
            }
        }
    }
    let st_k4 = sqlite::prepare(db,
        "SELECT COUNT(*) FROM edge a JOIN edge b ON a.v=b.u JOIN edge c ON a.u=c.u AND b.v=c.v JOIN edge d ON a.u=d.u JOIN edge e ON b.u=e.u AND d.v=e.v JOIN edge f ON c.v=f.u AND d.v=f.v;");
    sqlite::stmt_reset(st_k4);
    assert(sqlite::step(st_k4) == 1);
    let k4_sql = sqlite::col_i64(st_k4, 0);
    assert(k4_cnt == k4_sql && k4_cnt > 0);
    print("EXP-DL1b K4 Cliques (exact=", k4_cnt, " == SQLite ", k4_sql, "): BIT-EXACT");

    // ---- EXP-DL2 (`54A-ANTI-OVERFIT-BENCH-GATE`): Incremental Delta Triangle Maintenance vs Fair SQLite Neighbor-Intersection ----
    let t_sym0 = clock_ns();
    var sym_deg: i64[>..] = []; sym_deg.resize(n_nodes, 0);
    for i in 0..eu.len { sym_deg[eu[i]] += 1; sym_deg[ev[i]] += 1; }
    var sym_off: i64[>..] = []; sym_off.resize(n_nodes + 1, 0);
    for i in 0..n_nodes { sym_off[i + 1] = sym_off[i] + sym_deg[i]; }
    var sym_dst: u32[>..] = []; sym_dst.resize(sym_off[n_nodes], 0);
    var cur_p:   i64[>..] = []; for i in 0..n_nodes { cur_p.push(sym_off[i]); }
    for i in 0..eu.len {
        let u = eu[i] as i64; let v = ev[i] as i64;
        sym_dst[cur_p[u]] = v as! u32; cur_p[u] += 1;
        sym_dst[cur_p[v]] = u as! u32; cur_p[v] += 1;
    }
    for u in 0..n_nodes { sort(sym_dst[sym_off[u]..sym_off[u + 1]]); }
    let sym_prep_ns = (clock_ns() - t_sym0) as f64;

    // Fair apples-to-apples SQLite rival: symmetric covering index + 2-way neighbor-intersection query (NOT full 3-join!).
    let _ = sqlite::exec(db, "CREATE TABLE edge_sym(u INT, v INT, PRIMARY KEY(u, v)) WITHOUT ROWID; BEGIN;");
    let st_sins = sqlite::prepare(db, "INSERT OR IGNORE INTO edge_sym(u, v) VALUES(?, ?);");
    for u in 0..n_nodes {
        for p in sym_off[u]..sym_off[u + 1] {
            sqlite::stmt_reset(st_sins);
            let _ = sqlite::bind_i64(st_sins, 1, u);
            let _ = sqlite::bind_i64(st_sins, 2, sym_dst[p]);
            let _ = sqlite::step(st_sins);
        }
    }
    let _ = sqlite::exec(db, "COMMIT;");
    let st_dl2 = sqlite::prepare(db, "SELECT COUNT(*) FROM edge_sym a JOIN edge_sym b ON a.v = b.v WHERE a.u = ? AND b.u = ?;");
    let dl2_g_val = free_join::triangle_delta_edge(sym_off[..], sym_dst[..], 0, 10, 1);
    sqlite::stmt_reset(st_dl2);
    let _ = sqlite::bind_i64(st_dl2, 1, 0);
    let _ = sqlite::bind_i64(st_dl2, 2, 10);
    assert(sqlite::step(st_dl2) == 1);
    let dl2_s_val = sqlite::col_i64(st_dl2, 0);
    assert(dl2_g_val == dl2_s_val && dl2_g_val > 0);

    let r_dl2 = prof::repeat_test(64, 64, 200, 2000) {
        sink ^= free_join::triangle_delta_edge(sym_off[..], sym_dst[..], 0, 10, 1);
    };
    let r_dl2_s = prof::repeat_test(64, 32, 200, 1000) {
        sqlite::stmt_reset(st_dl2);
        let _ = sqlite::bind_i64(st_dl2, 1, 0);
        let _ = sqlite::bind_i64(st_dl2, 2, 10);
        if sqlite::step(st_dl2) == 1 { sink ^= sqlite::col_i64(st_dl2, 0); }
    };
    print("EXP-DL2 Inc-Delta Neighbor-Intersect [L1D, read-only slice intersect, exact=", dl2_g_val,
          ", sym_prep_us=", sym_prep_ns / 1e3, "]: Gfork=", r_dl2.min_ns,
          " ns | SQLite inc-intersect=", r_dl2_s.min_ns, " ns (fair speedup=",
          (r_dl2_s.min_ns as f64) / max(r_dl2.min_ns, 1), "x; full 3-join ref=", (r_k3_s.min_ns as f64) / 1e3, " us)");

    // ---- EXP-DL3: Bit-Matrix Transitive Closure (64-node DAG) vs SQLite `WITH RECURSIVE` ----
    let dn: i64 = 64;
    let _ = sqlite::exec(db, "CREATE TABLE dag(u INT, v INT, PRIMARY KEY(u, v)) WITHOUT ROWID; BEGIN;");
    let st_dag = sqlite::prepare(db, "INSERT OR IGNORE INTO dag(u, v) VALUES(?, ?);");
    var adj: u64[64] = [0; 64];
    for u in 0..dn {
        for step in [1, 3, 7] {
            let v = u + step;
            if v < dn {
                adj[u] |= (1 as u64) << (v as! u64);
                sqlite::stmt_reset(st_dag);
                let _ = sqlite::bind_i64(st_dag, 1, u);
                let _ = sqlite::bind_i64(st_dag, 2, v);
                let _ = sqlite::step(st_dag);
            }
        }
    }
    let _ = sqlite::exec(db, "COMMIT;");
    let st_tc = sqlite::prepare(db,
        "WITH RECURSIVE tc(u, v) AS (SELECT u, v FROM dag UNION SELECT tc.u, d.v FROM tc JOIN dag d ON tc.v = d.u) SELECT COUNT(*) FROM tc;");
    sqlite::stmt_reset(st_tc);
    assert(sqlite::step(st_tc) == 1);
    let tc_sql = sqlite::col_i64(st_tc, 0);

    var reach: u64[64] = [0; 64];
    let r_tc_g = prof::repeat_test(64 * 8, 64, 200, 2000) {
        for i in 0..64 { reach[i] = adj[i]; }
        var changed = true;
        while changed {
            changed = false;
            for u in 0..64 {
                var m = reach[u];
                var acc = m;
                while m != 0 {
                    let v = ctz(m);
                    m &= m - 1;
                    acc |= reach[v];
                }
                if acc != reach[u] { reach[u] = acc; changed = true; }
            }
        }
        var tot: i64 = 0;
        for u in 0..64 { tot += popcount(reach[u]); }
        sink ^= tot;
    };
    var tc_bit: i64 = 0;
    for u in 0..64 { tc_bit += popcount(reach[u]); }
    assert(tc_bit == tc_sql);
    let r_tc_s = prof::repeat_test(64 * 8, 8, 200, 30) {
        sqlite::stmt_reset(st_tc);
        if sqlite::step(st_tc) == 1 { sink ^= sqlite::col_i64(st_tc, 0); }
    };
    print("EXP-DL3 Bit-Matrix TC [L1D, Fixed N<=64 Bit-Matrix] (exact=", tc_bit, " pairs): Gfork=", r_tc_g.min_ns,
          " ns | SQLite RECURSIVE=", (r_tc_s.min_ns as f64) / 1e3,
          " us | speedup=", (r_tc_s.min_ns as f64) / max(r_tc_g.min_ns, 1), "x");

    // ---- EXP-DL4: `egraph` Union-Find `eqrel` + Honest Negative Control (1-hop indexed point lookup) ----
    let r_uf = prof::repeat_test(eu.len * 8, 16, 200, 300) {
        var eg = egraph::EGraph {};
        var ids: u32[256] = [0; 256];
        for i in 0..n_nodes { ids[i] = egraph::add_var(eg, i); }
        for i in 0..eu.len { let _ = egraph::merge(eg, ids[eu[i]], ids[ev[i]]); }
        sink ^= egraph::find(eg, ids[0]);
    };
    let st_neg = sqlite::prepare(db, "SELECT COUNT(*) FROM edge WHERE u = ?;");
    let r_neg_s = prof::repeat_test(64, 32, 200, 2000) {
        sqlite::stmt_reset(st_neg);
        let _ = sqlite::bind_i64(st_neg, 1, 42);
        if sqlite::step(st_neg) == 1 { sink ^= sqlite::col_i64(st_neg, 0); }
    };
    print("EXP-DL4 eqrel EGraph UF (", eu.len, " unions): ", (r_uf.min_ns as f64) / 1e3,
          " us | Negative Control (SQLite 1-hop covering index): ", r_neg_s.min_ns, " ns (sink=", sink, ")");
    // 2-regime node-relabeling perturbation check on K3 WCOJ (`u' = (u * 13 + 7) % N`): exact parity & real cliff!
    var peu: u32[>..] = [];
    var pev: u32[>..] = [];
    for i in 0..eu.len {
        let a = (((eu[i] as i64) * 13 + 7) % n_nodes) as! u32;
        let b = (((ev[i] as i64) * 13 + 7) % n_nodes) as! u32;
        if a < b { peu.push(a); pev.push(b); } else { peu.push(b); pev.push(a); }
    }
    var poff: i64[>..] = [];
    var pdst: u32[>..] = [];
    free_join::build_oriented_csr(n_nodes, peu[..], pev[..], poff, pdst);
    let tri_perm = free_join::triangle_count_wcoj(poff[..], pdst[..]);
    assert(tri_perm == tri_wcoj);
    let r_k3_perm = prof::repeat_test(pdst.len * 4, 32, 200, 400) {
        sink ^= free_join::triangle_count_wcoj(poff[..], pdst[..]);
    };
    let k3_cliff = (r_k3_perm.min_ns as f64) / max(r_k3_g.min_ns, 1);

    let mc = prof::metal_caps();
    let ws_k3 = (off.len * 8) + (dst.len * 4);
    let rf_k3 = prof::audit_roofline(mc, ws_k3, dst.len * 4, dst.len * 4, r_k3_g.min_ns);
    var bcard_out: u8[>..] = [];
    let _ = prof::emit_bench_card_jsonl(bcard_out, prof::BenchCard {
        bench_name:         "datalog_vs_sql_k3_wcoj",
        mechanism_tag:      "oriented_csr_leapfrog_wcoj_compiled_kernel",
        scope_tag:          "[L1D, Compiled Kernel / No SQL Planner; EXP-DL3 Fixed N<=64 Bit-Matrix]",
        when_rival_wins:    "SQLite wins on ad-hoc dynamic SQL queries, multi-table planner flexibility, transactional ACID mutations, and arbitrary N>64 graph schemas without recompiling CSR.",
        mem_tier:           rf_k3.tier,
        phys_gbps:          rf_k3.phys_gbps,
        logical_gbps:       rf_k3.logical_gbps,
        roofline_pct:       rf_k3.roofline_pct,
        prep_ns:            csr_prep_ns,
        exec_ns:            r_k3_g.min_ns,
        perturbation_cliff: k3_cliff,
        rival_speedup:      (r_k3_s.min_ns as f64) / max(r_k3_g.min_ns, 1),
        physics_ok:         rf_k3.passed,
        perturbation_ok:    k3_cliff <= 3.0,
        parity_ok:          tri_wcoj == tri_sql && tri_perm == tri_wcoj && k4_cnt == k4_sql && dl2_g_val == dl2_s_val && tc_bit == tc_sql,
    });
    print(bcard_out[..]);
    sqlite::close(db);
}
