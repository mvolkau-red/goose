// Cluster Recipe 01 (`CP-146`): Turnkey `ClusterClient` — Static + S3-Manifest Discovery,
// Jump/Rendezvous Consistent Hashing, `ST_MOVED` Auto-Retry & Hedged Reads.
import std, storage_sim, shard_router, gfork_wire;

pure fn valid_shard_id(id: i64, n: i64) -> bool
requires n > 0
ensures result == (id >= 0 && id < n) {
    return id >= 0 && id < n;
}

fn main() {
    var cc = shard_router::ClusterClient {};
    defer shard_router::cluster_close(cc);

    // 1. Zero-Etcd S3-manifest discovery (identical code on `SimS3` and live `s3::S3Client`!).
    var s3 = storage_sim::SimS3 {};
    let manifest = "127.0.0.1:19101\n127.0.0.1:19102\n127.0.0.1:19103\n";
    var etag: u8[>..] = [];
    assert(::obj_put(s3, "cluster/topology.txt", manifest, etag));
    assert(shard_router::cluster_discover_s3(cc, s3, "cluster/topology.txt", 1));
    assert(cc.router.n_shards == 3 && cc.node_count == 3);

    // 2. Consistent Jump Hash & fault-tolerant Rendezvous Hash (skips down nodes without rebuilding!).
    let j = shard_router::jump_hash(shard_router::fnv1a_u64("tenant:acme:order:42"), 3);
    assert(valid_shard_id(j, 3));
    let nids: u64[3] = [101, 102, 103];
    let alive_all: bool[3] = [true, true, true];
    let alive_drop: bool[3] = [true, false, true];
    let r1 = shard_router::rendezvous_shard("tenant:acme:order:42", nids[..], alive_all[..]);
    let r2 = shard_router::rendezvous_shard("tenant:acme:order:42", nids[..], alive_drop[..]);
    assert(r1 >= 0 && r2 >= 0 && r2 != 1);

    // 3. `ST_MOVED` redirect table update with monotonic epoch guard.
    var mpay: u8[>..] = [];
    gfork_wire::encode_moved_payload(2, 2, "127.0.0.1:19103", mpay);
    var new_addr: u8[>..] = [];
    let ok_m, ndec = shard_router::handle_moved(cc.router, mpay[..], 0, new_addr);
    assert(ok_m && ndec.shard_id == 2 && new_addr[..] == "127.0.0.1:19103");
    print("PASS: recipe_01_cluster_client_kv");
}
