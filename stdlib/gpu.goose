// Safe linear GPU host runtime & compile-time kernel descriptors (Phase 28).
// Zero new keywords: uses Goose's `linear` resource handles, 0-byte `sealed` proof
// witnesses, `const` generics, and Phase 27C typed `#gpu::kernel(...)` notes.
namespace gpu;

import std, binary, cuda_rt;

const GPU_SMEM_BYTES: i64 = 49152; // 48 KiB default per-block shared memory (sm_61+)

// 0-byte unforgeable proof witnesses (erased at codegen — sizeof == 0).
sealed struct Synced {}
sealed struct CoalescedLayout {}

#assert sizeof<Synced> == 0, "Synced witness must be 0 bytes";
#assert sizeof<CoalescedLayout> == 0, "CoalescedLayout witness must be 0 bytes";

// Compile-time kernel metadata for Phase 28B `#gpu::kernel(.{ block_x: 256 })`.
struct KernelCfg {
    block_x:   i64  = 256,
    block_y:   i64  = 1,
    block_z:   i64  = 1,
    smem_max:  i64  = GPU_SMEM_BYTES,
    fast_math: bool = false,
}

pure fn kernel(block_x: i64 = 256, block_y: i64 = 1, block_z: i64 = 1,
               smem_max: i64 = GPU_SMEM_BYTES, fast_math: bool = false) -> KernelCfg =
    KernelCfg { block_x, block_y, block_z, smem_max, fast_math }

// Workgroup shared-memory tile for Stage 28C (`#assert sizeof<SharedTile<T, N>> <= GPU_SMEM_BYTES`).
struct SharedTile<T, const N: i64> {
    data: T[N],
}

// Kernel thread/block intrinsics (lowered to PTX/GLSL in Stage 28B; CPU stubs for twins).
pure fn gid_x() -> u32 = 0
pure fn gid_y() -> u32 = 0
pure fn tid_x() -> u32 = 0
pure fn tid_y() -> u32 = 0
pure fn bid_x() -> u32 = 0
pure fn bid_y() -> u32 = 0
pure fn bdim_x() -> u32 = 1
pure fn bdim_y() -> u32 = 1
fn workgroup_barrier() {}

// Race-free, Z3/BCE bounds-checked GPU global atomic intrinsics (PTX 6.0 `atom.global.*` / `ld.global.cg.u64`;
// CPU fallback implementations for single-threaded twin verification).
fn atomic_cas_u64(buf: u64[:], idx: u32, expected: u64, desired: u64) -> u64 {
    let old = buf[idx]
    if old == expected { buf[idx] = desired }
    return old
}
fn atomic_cas_u32(buf: u32[:], idx: u32, expected: u32, desired: u32) -> u32 {
    let old = buf[idx]
    if old == expected { buf[idx] = desired }
    return old
}
fn atomic_add_u32(buf: u32[:], idx: u32, val: u32) -> u32 {
    let old = buf[idx]
    buf[idx] = old + val
    return old
}
fn atomic_or_u32(buf: u32[:], idx: u32, val: u32) -> u32 {
    let old = buf[idx]
    buf[idx] = old | val
    return old
}
fn atomic_load_u64(buf: const u64[:], idx: u32) -> u64 = buf[idx]

// Warp-level collective intrinsics (PTX 6.0 `vote.sync.ballot.b32`, `%laneid`, and 1-atomic/warp
// compacted slot allocation `warp_alloc_u32`; CPU single-lane fallbacks for twin verification).
pure fn warp_ballot(pred: bool) -> u32 = if pred { 1 } else { 0 }
pure fn warp_lane() -> u32 = 0
fn warp_alloc_u32(buf: u32[:], idx: u32, active: bool) -> u32 {
    if !active { return 0xffffffff }
    let old = buf[idx]
    buf[idx] = old + 1
    return old
}

// Linear GPU handles (enforced statically at compile time: no VRAM leaks, no unawaited DMA).
sealed struct DeviceContext {
    dev:         i32,
    ctx:         u64,
    stream:      u64,
    sm_major:    i32,
    sm_minor:    i32,
    smem_bytes:  i64,
    max_threads: i32,
    sm_count:    i32,
}

sealed struct GpuBuf<T> {
    dptr:  u64,
    len:   i64,
    bytes: i64,
}

// Structural seam tokens: split by direction (`PendingUpload<T>` vs `PendingDownload<T>`)
// so awaiting an upload as a download (or vice versa) is rejected at compile time.
sealed struct PendingUpload<T> {
    dptr:    u64,
    len:     i64,
    bytes:   i64,
    staging: u64,
    event:   u64,
}

sealed struct PendingDownload<T> {
    dptr:    u64,
    len:     i64,
    bytes:   i64,
    staging: u64,
    event:   u64,
}

sealed struct Kernel {
    mod_h: u64,
    fn_h:  u64,
}

sealed struct ComputePass {
    stream:   u64,
    start_ev: u64,
    end_ev:   u64,
}

// Sealed 2D tiled view metadata (zero runtime allocation; constructed only via `tile_view`).
sealed struct TileView<T> invariant self.width <= self.stride {
    dptr:   u64,
    width:  u32,
    height: u32,
    stride: u32,
}

fn device_count() -> i64 = cuda_rt::available()

fn last_error() -> u8[>..] {
    var s: u8[>..] = []
    cuda_rt::last_error(s)
    return s
}

fn device_name(dev_idx: i32 = 0) -> u8[>..] {
    var s: u8[>..] = []
    let _ = cuda_rt::device_name(dev_idx, s)
    return s
}

// Mint a 0-byte `CoalescedLayout` witness only for natural 4/8/16-byte GPU element sizes.
trusted fn coalesced_witness<T>() -> CoalescedLayout {
    #assert sizeof<T> == 4 || sizeof<T> == 8 || sizeof<T> == 16,
            "CoalescedLayout requires 4, 8, or 16 byte element type";
    return CoalescedLayout {}
}

trusted fn open(dev_idx: i32 = 0) -> linear DeviceContext, bool {
    let ctx = cuda_rt::ctx_open(dev_idx)
    if ctx == 0 {
        return DeviceContext {
            dev:      dev_idx, ctx: 0, stream: 0,
            sm_major: 0, sm_minor: 0, smem_bytes: 0, max_threads: 0, sm_count: 0,
        }, false
    }
    let st = cuda_rt::stream_create()
    if st == 0 {
        cuda_rt::ctx_close(dev_idx, ctx)
        return DeviceContext {
            dev:      dev_idx, ctx: 0, stream: 0,
            sm_major: 0, sm_minor: 0, smem_bytes: 0, max_threads: 0, sm_count: 0,
        }, false
    }
    let maj = cuda_rt::device_attr(dev_idx, cuda_rt::ATTR_CC_MAJOR)
    let min = cuda_rt::device_attr(dev_idx, cuda_rt::ATTR_CC_MINOR)
    let smem = cuda_rt::device_attr(dev_idx, cuda_rt::ATTR_MAX_SMEM_PER_BLOCK) as i64
    let mthr = cuda_rt::device_attr(dev_idx, cuda_rt::ATTR_MAX_THREADS_PER_BLOCK)
    let smc = cuda_rt::device_attr(dev_idx, cuda_rt::ATTR_MULTIPROCESSOR_COUNT)
    return DeviceContext {
        dev:      dev_idx, ctx: ctx, stream: st,
        sm_major: maj, sm_minor: min, smem_bytes: smem, max_threads: mthr, sm_count: smc,
    }, true
}

trusted fn close(ctx: linear DeviceContext) {
    if ctx.stream != 0 {
        let _ = cuda_rt::stream_sync(ctx.stream)
        cuda_rt::stream_destroy(ctx.stream)
    }
    if ctx.ctx != 0 { cuda_rt::ctx_close(ctx.dev, ctx.ctx) }
    let _ .= ctx
}

trusted fn sync(ctx: const DeviceContext&) -> Synced {
    assert(ctx.ctx != 0 && ctx.stream != 0)
    let rc = cuda_rt::stream_sync(ctx.stream)
    assert(rc == 0)
    return Synced {}
}

trusted fn alloc<T>(ctx: const DeviceContext&, n: i64) -> linear GpuBuf<T>, bool {
    let esz = sizeof<T>
    if ctx.ctx == 0 || n <= 0 || esz <= 0 || n > (0x7fffffffffffffff / esz) {
        return GpuBuf<T> { dptr: 0, len: 0, bytes: 0 }, false
    }
    let nb = n * esz
    let p = cuda_rt::alloc(nb)
    if p == 0 { return GpuBuf<T> { dptr: 0, len: 0, bytes: 0 }, false }
    return GpuBuf<T> { dptr: p, len: n, bytes: nb }, true
}

trusted fn free<T>(buf: linear GpuBuf<T>) {
    if buf.dptr != 0 { cuda_rt::free(buf.dptr) }
    let _ .= buf
}

// shortcut: raw device pointer escape for untyped `dispatch(..., args: u64[:])`;
// callers must not `gpu::free` a buffer referenced by an active `ComputePass` before `end_compute`.
trusted fn buf_ptr<T>(buf: const GpuBuf<T>&) -> u64 = buf.dptr
trusted fn buf_len<T>(buf: const GpuBuf<T>&) -> i64 = buf.len
trusted fn buf_bytes<T>(buf: const GpuBuf<T>&) -> i64 = buf.bytes

trusted fn tile_view<T>(buf: const GpuBuf<T>&, width: u32, height: u32, stride: u32) -> TileView<T>, CoalescedLayout {
    assert(buf.dptr != 0 && width <= stride && (height as u64) * (stride as u64) <= (buf.len as u64))
    return TileView<T> { dptr: buf.dptr, width: width, height: height, stride: stride }, coalesced_witness<T>()
}

trusted fn upload_async<T>(ctx: const DeviceContext&, buf: linear GpuBuf<T>,
                           src: const T[:]) -> linear PendingUpload<T> {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0)
    let raw = bytes_of(src)
    assert(raw.len == buf.bytes)
    let stg = cuda_rt::htod_async_staged(buf.dptr, raw, ctx.stream)
    assert(stg != 0)
    let ev = cuda_rt::event_create()
    assert(ev != 0 && cuda_rt::event_record(ev, ctx.stream) == 0)
    let p = PendingUpload<T> {
        dptr:    buf.dptr, len: buf.len, bytes: buf.bytes,
        staging: stg, event: ev,
    }
    let _ .= buf
    return p
}

trusted fn download_async<T>(ctx: const DeviceContext&, buf: linear GpuBuf<T>) -> linear PendingDownload<T> {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0)
    let stg = cuda_rt::dtoh_async_staged(buf.dptr, buf.bytes, ctx.stream)
    assert(stg != 0)
    let ev = cuda_rt::event_create()
    assert(ev != 0 && cuda_rt::event_record(ev, ctx.stream) == 0)
    let p = PendingDownload<T> {
        dptr:    buf.dptr, len: buf.len, bytes: buf.bytes,
        staging: stg, event: ev,
    }
    let _ .= buf
    return p
}

trusted fn await_upload<T>(p: linear PendingUpload<T>) -> linear GpuBuf<T>, Synced {
    let rc = cuda_rt::event_sync(p.event)
    cuda_rt::event_destroy(p.event)
    cuda_rt::staging_free(p.staging)
    assert(rc == 0)
    let buf = GpuBuf<T> { dptr: p.dptr, len: p.len, bytes: p.bytes }
    let _ .= p
    return buf, Synced {}
}

trusted fn await_download<T>(p: linear PendingDownload<T>) -> linear GpuBuf<T>, T[>..], Synced {
    let rc = cuda_rt::event_sync(p.event)
    cuda_rt::event_destroy(p.event)
    if rc != 0 {
        cuda_rt::staging_free(p.staging)
        assert(false)
    }
    var img: u8[>..] = []
    cuda_rt::staging_finish_image(p.staging, p.bytes, img)
    let arr, ok = from_bytes<T[>..]>(img)
    assert(ok)
    let buf = GpuBuf<T> { dptr: p.dptr, len: p.len, bytes: p.bytes }
    let _ .= p
    return buf, arr, Synced {}
}

trusted fn await_download_f32(p: linear PendingDownload<f32>, dst: f32[:]) -> linear GpuBuf<f32>, Synced {
    let rc = cuda_rt::event_sync(p.event)
    cuda_rt::event_destroy(p.event)
    if rc != 0 {
        cuda_rt::staging_free(p.staging)
        assert(false)
    }
    let fc = cuda_rt::staging_finish_f32(p.staging, p.bytes, dst)
    assert(fc == 0)
    let buf = GpuBuf<f32> { dptr: p.dptr, len: p.len, bytes: p.bytes }
    let _ .= p
    return buf, Synced {}
}

trusted fn await_download_u32(p: linear PendingDownload<u32>, dst: u32[:]) -> linear GpuBuf<u32>, Synced {
    let rc = cuda_rt::event_sync(p.event)
    cuda_rt::event_destroy(p.event)
    if rc != 0 {
        cuda_rt::staging_free(p.staging)
        assert(false)
    }
    let fc = cuda_rt::staging_finish_u32(p.staging, p.bytes, dst)
    assert(fc == 0)
    let buf = GpuBuf<u32> { dptr: p.dptr, len: p.len, bytes: p.bytes }
    let _ .= p
    return buf, Synced {}
}

trusted fn await_download_i32(p: linear PendingDownload<i32>, dst: i32[:]) -> linear GpuBuf<i32>, Synced {
    let rc = cuda_rt::event_sync(p.event)
    cuda_rt::event_destroy(p.event)
    if rc != 0 {
        cuda_rt::staging_free(p.staging)
        assert(false)
    }
    let fc = cuda_rt::staging_finish_i32(p.staging, p.bytes, dst)
    assert(fc == 0)
    let buf = GpuBuf<i32> { dptr: p.dptr, len: p.len, bytes: p.bytes }
    let _ .= p
    return buf, Synced {}
}

trusted fn await_download_u64(p: linear PendingDownload<u64>, dst: u64[:]) -> linear GpuBuf<u64>, Synced {
    let rc = cuda_rt::event_sync(p.event)
    cuda_rt::event_destroy(p.event)
    if rc != 0 {
        cuda_rt::staging_free(p.staging)
        assert(false)
    }
    let fc = cuda_rt::staging_finish_u64(p.staging, p.bytes, dst)
    assert(fc == 0)
    let buf = GpuBuf<u64> { dptr: p.dptr, len: p.len, bytes: p.bytes }
    let _ .= p
    return buf, Synced {}
}

// Fast GPU-resident buffer zero/fill & borrowed small-slice transfers (keeps `linear GpuBuf` resident in VRAM).
trusted fn memset_u32<T>(ctx: const DeviceContext&, buf: const GpuBuf<T>&, val: u32) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0 && (buf.bytes % 4) == 0)
    assert(cuda_rt::memset_u32(buf.dptr, val, buf.bytes / 4, ctx.stream) == 0)
}

trusted fn upload_slice<T>(ctx: const DeviceContext&, buf: const GpuBuf<T>&, src: const T[:]) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0 && src.len <= buf.len)
    if src.len == 0 { return }
    let stg = cuda_rt::htod_async_staged(buf.dptr, bytes_of(src), ctx.stream)
    assert(stg != 0 && cuda_rt::stream_sync(ctx.stream) == 0)
    cuda_rt::staging_free(stg)
}

trusted fn readback_u32s(ctx: const DeviceContext&, buf: const GpuBuf<u32>&, dst: u32[:]) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0 && dst.len <= buf.len)
    if dst.len == 0 { return }
    assert(cuda_rt::dtoh_sync_u32(buf.dptr, dst, ctx.stream) == 0)
}

trusted fn readback_u64s(ctx: const DeviceContext&, buf: const GpuBuf<u64>&, dst: u64[:]) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0 && dst.len <= buf.len)
    if dst.len == 0 { return }
    let nb = dst.len * 8
    let stg = cuda_rt::dtoh_async_staged(buf.dptr, nb, ctx.stream)
    assert(stg != 0 && cuda_rt::stream_sync(ctx.stream) == 0)
    assert(cuda_rt::staging_finish_u64(stg, nb, dst) == 0)
}

trusted fn write_u64_at(ctx: const DeviceContext&, buf: const GpuBuf<u64>&, idx: i64, val: u64) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0 && idx >= 0 && idx < buf.len)
    let one: u64[1] = [val]
    let stg = cuda_rt::htod_async_staged(buf.dptr + ((idx * 8) as u64), bytes_of(one[..]), ctx.stream)
    assert(stg != 0 && cuda_rt::stream_sync(ctx.stream) == 0)
    cuda_rt::staging_free(stg)
}

trusted fn load_ptx(ctx: const DeviceContext&, ptx: const u8[:], entry: const u8[:]) -> linear Kernel, bool {
    assert(ctx.ctx != 0 && ctx.stream != 0)
    let m = cuda_rt::module_load_ptx(ptx)
    if m == 0 { return Kernel { mod_h: 0, fn_h: 0 }, false }
    let f = cuda_rt::module_get_fn(m, entry)
    if f == 0 {
        cuda_rt::module_unload(m)
        return Kernel { mod_h: 0, fn_h: 0 }, false
    }
    return Kernel { mod_h: m, fn_h: f }, true
}

trusted fn unload(k: linear Kernel) {
    if k.mod_h != 0 { cuda_rt::module_unload(k.mod_h) }
    let _ .= k
}

trusted fn begin_compute(ctx: const DeviceContext&) -> linear ComputePass {
    assert(ctx.ctx != 0 && ctx.stream != 0)
    let s = cuda_rt::event_create()
    let e = cuda_rt::event_create()
    assert(s != 0 && e != 0 && cuda_rt::event_record(s, ctx.stream) == 0)
    return ComputePass { stream: ctx.stream, start_ev: s, end_ev: e }
}

trusted fn dispatch(pass: ComputePass&, k: const Kernel&,
                    gx: u32, gy: u32, gz: u32,
                    bx: u32, by: u32, bz: u32,
                    smem: u32, args: const u64[:]) {
    let rc = cuda_rt::launch(k.fn_h, gx, gy, gz, bx, by, bz, smem, pass.stream, args)
    assert(rc == 0)
}

trusted fn end_compute(pass: linear ComputePass) -> Synced, f32 {
    let r1 = cuda_rt::event_record(pass.end_ev, pass.stream)
    let r2 = cuda_rt::event_sync(pass.end_ev)
    let ms = cuda_rt::event_elapsed(pass.start_ev, pass.end_ev)
    cuda_rt::event_destroy(pass.start_ev)
    cuda_rt::event_destroy(pass.end_ev)
    assert(r1 == 0 && r2 == 0)
    let _ .= pass
    return Synced {}, ms
}

// Arg packing helpers for `dispatch` (pack 32-bit scalars cleanly into 64-bit launch slots).
pure fn arg_u32(v: u32) -> u64 = v
pure fn arg_i32(v: i32) -> u64 = v as u32
pure fn arg_f32(v: f32) -> u64 = binary::bits_of_f32(v)
pure fn grid_1d(n: u32, bsz: u32) -> u32 = if n == 0 || bsz == 0 { 0 } else { (n - 1) / bsz + 1 }

// Internal single-stream two-pass workgroup tree reduction driver (zero intermediate CPU syncs).
// Caps Pass 1 at `block_x` blocks (256 blocks x 256 threads = 65,536 active threads) so Pass 2 is
// always a single block and each thread amortizes shared-memory barriers across coalesced loads.
pure fn reduce_blocks(n: i64, block_x: u32) -> u32 {
    if n <= 0 || block_x == 0 { return 0 }
    let bx = block_x as i64
    let raw = (n - 1) / bx + 1
    return if raw > bx { block_x } else { raw as u32 }
}

trusted fn reduce_passes(ctx: const DeviceContext&, k: const Kernel&,
                         src_ptr: u64, n: i64, tmp_a_ptr: u64, tmp_b_ptr: u64,
                         block_x: u32) -> u64, f32 {
    assert(n > 0 && n <= 0xffffffff && block_x >= 1 && block_x <= 1024 && (block_x & (block_x - 1)) == 0)
    var cur_n:   u32 = n as u32
    var cur_ptr: u64 = src_ptr
    var nb = reduce_blocks(n, block_x)
    var use_a = true
    var last_ptr: u64 = tmp_a_ptr
    var pass = begin_compute(ctx)
    while true {
        let out_ptr = if use_a { tmp_a_ptr } else { tmp_b_ptr }
        let rargs: u64[3] = [arg_u32(cur_n), cur_ptr, out_ptr]
        dispatch(pass, k, nb, 1, 1, block_x, 1, 1, 0, rargs[..])
        last_ptr = out_ptr
        if nb <= 1 { break }
        cur_n = nb
        cur_ptr = out_ptr
        nb = reduce_blocks(cur_n, block_x)
        use_a = !use_a
    }
    let _, kms = end_compute(pass)
    return last_ptr, kms
}

trusted fn readback_u32_scalar(ctx: const DeviceContext&, dptr: u64, fallback: u32) -> u32 {
    var out_val: u32[1] = [fallback]
    let stg = cuda_rt::dtoh_async_staged(dptr, 4, ctx.stream)
    assert(stg != 0 && cuda_rt::stream_sync(ctx.stream) == 0)
    assert(cuda_rt::staging_finish_u32(stg, 4, out_val[..]) == 0)
    return out_val[0]
}

// Two-level deterministic workgroup tree reduction host drivers for `gpu_reduce_ptx` (Stage 28C).
// Runs Pass 1 (N -> <=block_x partials) and Pass 2 (<=block_x -> 1) on the in-order stream.
trusted fn reduce_u32_timed(ctx: const DeviceContext&, k: const Kernel&,
                            buf:   const GpuBuf<u32>&, tmp_a: const GpuBuf<u32>&,
                            tmp_b: const GpuBuf<u32>&, identity: u32,
                            block_x: u32 = 256) -> u32, f32, Synced {
    assert(ctx.ctx != 0 && ctx.stream != 0)
    if buf.len == 0 { return identity, 0.0, Synced {} }
    assert(buf.dptr != 0 && buf.len <= 0xffffffff)
    let nb = reduce_blocks(buf.len, block_x)
    assert(tmp_a.dptr != buf.dptr && tmp_a.len >= nb &&
           (nb <= 1 || (tmp_b.dptr != buf.dptr && tmp_b.dptr != tmp_a.dptr && tmp_b.len >= reduce_blocks(nb, block_x))))
    let last_ptr, kms = reduce_passes(ctx, k, buf.dptr, buf.len, tmp_a.dptr, tmp_b.dptr, block_x)
    return readback_u32_scalar(ctx, last_ptr, identity), kms, Synced {}
}

trusted fn reduce_raw_u32(ctx: const DeviceContext&, k: const Kernel&,
                          src_ptr: u64, n: i64, identity: u32, block_x: u32) -> u32, Synced {
    assert(ctx.ctx != 0 && ctx.stream != 0)
    if n == 0 { return identity, Synced {} }
    assert(src_ptr != 0 && n > 0 && n <= 0xffffffff)
    let nb = reduce_blocks(n, block_x)
    let tmp_a, ok_a = alloc<u32>(ctx, nb)
    assert(ok_a)
    if nb <= 1 {
        let lp, _ = reduce_passes(ctx, k, src_ptr, n, tmp_a.dptr, tmp_a.dptr, block_x)
        let v = readback_u32_scalar(ctx, lp, identity)
        free<u32>(tmp_a)
        return v, Synced {}
    }
    let tmp_b, ok_b = alloc<u32>(ctx, reduce_blocks(nb, block_x))
    assert(ok_b)
    let lp, _ = reduce_passes(ctx, k, src_ptr, n, tmp_a.dptr, tmp_b.dptr, block_x)
    let v = readback_u32_scalar(ctx, lp, identity)
    free<u32>(tmp_a)
    free<u32>(tmp_b)
    return v, Synced {}
}

trusted fn reduce_u32(ctx: const DeviceContext&, k: const Kernel&,
                      buf: const GpuBuf<u32>&, identity: u32, block_x: u32 = 256) -> u32, Synced {
    let v, s = reduce_raw_u32(ctx, k, buf.dptr, buf.len, identity, block_x)
    return v, s
}

trusted fn reduce_i32(ctx: const DeviceContext&, k: const Kernel&,
                      buf: const GpuBuf<i32>&, identity: i32, block_x: u32 = 256) -> i32, Synced {
    let v, s = reduce_raw_u32(ctx, k, buf.dptr, buf.len, identity as u32, block_x)
    return v as i32, s
}
