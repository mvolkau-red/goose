// Negative test (CP-192b E2/E7): cross-thread read/write GPU buffer aliasing without `distinct` must fail.
import std, gpu;

#gpu::kernel(256)
fn k_alias_read(src: const f32[:], dst: f32[:]) {
    let i = gpu::gid_x();
    if i + 1 < src.len && i < dst.len {
        dst[i] = src[i + 1];
    }
}

fn main() {
    let p = gpu_ptx(k_alias_read);
    print(p.len);
}
