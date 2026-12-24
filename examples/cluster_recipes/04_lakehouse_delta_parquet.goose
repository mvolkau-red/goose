// Cluster Recipe 04 (`45B` 0-Avro Open Lakehouse): Hive-Partitioned S3 Parquet +
// Atomic Delta Lake NDJSON `_delta_log/` (`0` Avro, `0` JVM!).
import std, storage_sim, gfork_columns;
import lakehouse_relays from "../../packages/gfork_bridge";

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
    assert(gfork_relays::delta_commit_add(s3, "lake/events", 1, "dt=2026-12-22/part-001.parquet", sz1, 4, 1700000005000));
    assert(gfork_relays::delta_commit_remove(s3, "lake/events", 2, "dt=2026-12-21/part-000.parquet", 1700000009000));

    var pbuf: u8[>..] = []; var poffs: i64[>..] = []; var plens: i64[>..] = [];
    let vers = gfork_relays::delta_list_active_files(s3, "lake/events", pbuf, poffs, plens);
    assert(vers == 3 && poffs.len == 1);
    assert(pbuf[poffs[0]..poffs[0] + plens[0]] == "dt=2026-12-22/part-001.parquet");
    print("PASS: recipe_04_lakehouse_delta_parquet");
}
