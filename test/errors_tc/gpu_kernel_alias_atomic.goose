// Negative test (CP-192b E2/E7): atomic buffer aliasing non-atomic read buffer without `distinct` must fail.
import std, gpu;

#gpu::kernel(256)
fn k_alias_atomic(inp: const u32[:], ctr: u32[:]) {
    let gid = gpu::gid_x();
    if gid < inp.len && 0 < ctr.len {
        let v = inp[gid];
        let _ = gpu::atomic_add_u32(ctr, 0, v);
    }
}

fn main() {
    let p = gpu_ptx(k_alias_atomic);
    print(p.len);
}
