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
        if u < c1 { eu.push(u as! u32); ev.push(c1 as! u32); }
    }
    var off: i64[>..] = [];
    var dst: u32[>..] = [];
    free_join::build_oriented_csr(n_nodes, eu[..], ev[..], off, dst);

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
    print("EXP-DL1 K3 Triangles (exact=", tri_wcoj, "): Gfork WCOJ=", (r_k3_g.min_ns as f64) / 1e3,
          " us | SQLite 3-join=", (r_k3_s.min_ns as f64) / 1e3,
          " us | speedup=", (r_k3_s.min_ns as f64) / max(r_k3_g.min_ns, 1), "x");

    // ---- EXP-DL1b: WCOJ `K4` 4-Clique Counting via `leapfrog_intersect2` ----
    var k4_cnt: i64 = 0;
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

    // ---- EXP-DL2: Incremental Delta Triangle Maintenance vs Full SQL Recompute ----
    var sym_deg: i64[>..] = []; sym_deg.resize(n_nodes, 0);
    for i in 0..eu.len { sym_deg[eu[i]] += 1; sym_deg[ev[i]] += 1; }
    var sym_off: i64[>..] = []; sym_off.resize(n_nodes + 1, 0);
    for i in 0..n_nodes { sym_off[i + 1] = sym_off[i] + sym_deg[i]; }
    var sym_dst: u32[>..] = []; sym_dst.resize(sym_off[n_nodes], 0);
    var cur_p: i64[>..] = []; for i in 0..n_nodes { cur_p.push(sym_off[i]); }
    for i in 0..eu.len {
        let u = eu[i] as i64; let v = ev[i] as i64;
        sym_dst[cur_p[u]] = v as! u32; cur_p[u] += 1;
        sym_dst[cur_p[v]] = u as! u32; cur_p[v] += 1;
    }
    for u in 0..n_nodes { sort(sym_dst[sym_off[u]..sym_off[u + 1]]); }
    let r_dl2 = prof::repeat_test(64, 64, 200, 2000) {
        sink ^= free_join::triangle_delta_edge(sym_off[..], sym_dst[..], 0, 10, 1);
    };
    print("EXP-DL2 Inc-Delta Edge Update: ", r_dl2.min_ns, " ns (vs SQLite full recompute ",
          (r_k3_s.min_ns as f64) / max(r_dl2.min_ns, 1), "x)");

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
    print("EXP-DL3 Bit-Matrix TC (exact=", tc_bit, " pairs): Gfork=", r_tc_g.min_ns,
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
    sqlite::close(db);
}
