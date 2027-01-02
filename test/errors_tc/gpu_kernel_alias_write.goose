// Negative test (CP-192b E2/E7): cross-thread write-write GPU buffer aliasing without `distinct` must fail.
import std, gpu;

#gpu::kernel(256)
fn k_alias_write(a: u32[:], b: u32[:]) {
    let gid = gpu::gid_x();
    let tid = gpu::tid_x();
    let bid = gpu::bid_x();
    if gid < a.len { a[gid] = gid; }
    if tid == 0 {
        if bid < b.len { b[bid] = bid; }
    }
}

fn main() {
    let p = gpu_ptx(k_alias_write);
    print(p.len);
}
