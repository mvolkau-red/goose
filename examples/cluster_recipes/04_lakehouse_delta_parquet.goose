// Cluster Recipe 04 (`45B` 0-Avro Open Lakehouse): Hive-Partitioned S3 Parquet +
// Atomic Delta Lake NDJSON `_delta_log/` (`0` Avro, `0` JVM!).
import std, csr, storage_sim, gfork_columns, gfork_bridge.lakehouse_relays;

pure fn delta_ver_next(cur: i64) -> i64
requires cur >= 0 && cur < 1000000
ensures result == cur + 1 {
    return cur + 1;
}

fn main() {
    var s3 = storage_sim::SimS3 {};
    var tbl = gfork_columns::Table {};
    let ids: u32[4] = [10, 20, 30, 40];
    let amts: i64[4] = [100, 250, 500, 750];
    assert(gfork_columns::append_col_u32(tbl, "id", ids[..]));
    assert(gfork_columns::append_col_i64(tbl, "amount", amts[..]));

    var k0: u8[>..] = []; var sz0: i64 = 0;
    assert(gfork_relays::write_hive_parquet(s3, "lake/events", "dt", "2026-12-21", "part-000", tbl, k0, sz0));
    assert(k0[..] == "lake/events/dt=2026-12-21/part-000.parquet" && sz0 > 0);
    assert(gfork_relays::delta_commit_add(s3, "lake/events", 0, "dt=2026-12-21/part-000.parquet", sz0, 4, 1700000000000));
    // Duplicate version 0 MUST fail closed (`If-None-Match: *`)!
    assert(!gfork_relays::delta_commit_add(s3, "lake/events", 0, "dt=2026-12-21/dup.parquet", sz0, 4, 1700000000001));

    var k1: u8[>..] = []; var sz1: i64 = 0;
    assert(gfork_relays::write_hive_parquet(s3, "lake/events", "dt", "2026-12-22", "part-001", tbl, k1, sz1));
    assert(gfork_relays::delta_commit_add(s3, "lake/events", delta_ver_next(0), "dt=2026-12-22/part-001.parquet", sz1, 4, 1700000005000));
    assert(gfork_relays::delta_commit_remove(s3, "lake/events", 2, "dt=2026-12-21/part-000.parquet", 1700000009000));

    var active = csr::CsrBytes {};
    let vers = gfork_relays::delta_list_active_files(s3, "lake/events", active);
    assert(vers == 3 && csr::csr_len(active) == 1);
    assert(csr::csr_get(active, 0) == "dt=2026-12-22/part-001.parquet");
    print("PASS: recipe_04_lakehouse_delta_parquet");
}
