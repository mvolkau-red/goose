// Cluster Recipe 02 (`CP-146`): Zero-Coordinator Stateless Scatter-Gather via `S3Lease`
// (`If-None-Match` / `If-Match` CAS) + Associative Fold.
import std, time, storage_sim, shard_router;

pure fn leases_partition_complete(a: i64, b: i64, n: i64) -> bool
requires a >= 0 && b >= 0 && n > 0
ensures result == (a + b == n) {
    return a + b == n;
}

fn main() {
    var s3 = storage_sim::SimS3 {};
    let t0 = time::WallSec { sec: 1000 };

    // Two stateless workers race to claim 4 partitions under `jobs/batch-9/part-<i>`:
    var p_w1: i64[>..] = []; var l_w1: shard_router::S3Lease[>..] = [];
    var p_w2: i64[>..] = []; var l_w2: shard_router::S3Lease[>..] = [];
    let c1 = shard_router::s3_scatter_claim_partitions(s3, "jobs/batch-9", 4, 1001, 30, t0, 2, p_w1, l_w1);
    let c2 = shard_router::s3_scatter_claim_partitions(s3, "jobs/batch-9", 4, 1002, 30, t0, 4, p_w2, l_w2);
    assert(c1 == 2 && c2 == 2 && leases_partition_complete(c1, c2, 4)); // Disjoint ownership: 0 duplicate partition work!

    // Renew & fold partial partition counts using associative monoid reduction.
    assert(shard_router::s3_lease_renew(s3, l_w1[0], 30, time::WallSec { sec: 1010 }));
    var total: i64 = 0;
    for p in p_w1 { total += (p + 1) * 10; }
    for p in p_w2 { total += (p + 1) * 10; }
    assert(total == 100);

    // Expired lease takeover bumps `fence_token` cleanly (`1 -> 2`) so zombie workers are fenced out!
    var takeover = shard_router::S3Lease {};
    assert(!shard_router::s3_lease_acquire(s3, "jobs/batch-9/part-2", 2001, 30, time::WallSec { sec: 1015 }, takeover));
    assert(shard_router::s3_lease_acquire(s3, "jobs/batch-9/part-2", 2001, 30, time::WallSec { sec: 1035 }, takeover));
    assert(takeover.fence_token == 2);
    // Old owner `l_w2[0]` (fence=1) cannot delete new owner's lease!
    assert(!shard_router::s3_lease_release(s3, l_w2[0]));
    assert(shard_router::s3_lease_release(s3, takeover));
    print("PASS: recipe_02_s3_lease_scatter_gather");
}
