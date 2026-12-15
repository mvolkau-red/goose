// Safe linear GPU host runtime & compile-time kernel descriptors (Phase 28).
// Zero new keywords: uses Goose's `linear` resource handles, 0-byte `sealed` proof
// witnesses, `const` generics, and Phase 27C typed `#gpu::kernel(...)` notes.
namespace gpu;

import std, os, binary, cuda_rt;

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

// Warp-level collective & bit intrinsics (PTX 6.0 `vote.sync.ballot.b32`, `shfl.sync.bfly.b32`,
// `popc.b32`, `%laneid`, and 1-atomic/warp compacted slot allocation `warp_alloc_u32`;
// CPU single-lane fallbacks for twin verification).
pure fn warp_ballot(pred: bool) -> u32 = if pred { 1 } else { 0 }
pure fn warp_lane() -> u32 = 0
pure fn warp_shfl_xor(val: u32, lane_mask: u32) -> u32 = val
pure fn popcount_u32(x: u32) -> u32 = popcount(x) as! u32
fn warp_alloc_u32(buf: u32[:], idx: u32, active: bool) -> u32 {
    if !active { return 0xffffffff }
    let old = buf[idx]
    buf[idx] = old + 1
    return old
}

// Runtime-probed GPU memory architecture & portable execution backend (Stage 35B).
enum MemoryTier { Discrete, UnifiedZeroCopy, UnifiedCoherent }
enum Backend { Cuda, CpuEmu }

// Module-local CPU-emulation byte-slab arena for `Backend.CpuEmu` (`GOOSE_GPU_BACKEND=emu`).
var g_emu_data:     u8[>..]  = []
var g_emu_offs:     i64[>..] = []
var g_emu_lens:     i64[>..] = []
var g_emu_caps:     i64[>..] = []
var g_emu_live:     u8[>..]  = []
var g_emu_live_cnt: i64      = 0

fn emu_alloc_bytes(nbytes: i64) -> i64, u64 {
    if nbytes <= 0 { return -1, 0 }
    for i in 0..g_emu_live.len {
        if g_emu_live[i] == 0 && g_emu_caps[i] >= nbytes && (g_emu_caps[i] / 2) <= nbytes {
            g_emu_live[i] = 1
            g_emu_live_cnt += 1
            g_emu_lens[i] = nbytes
            let off = g_emu_offs[i]
            for k in 0..nbytes { g_emu_data[off + k] = 0 }
            return i, 0xE0000000 | ((i + 1) as! u64)
        }
    }
    let id = g_emu_live.len
    if id >= 0x0FFFFFFE { return -1, 0 }
    let off = g_emu_data.len
    g_emu_data.resize(off + nbytes, 0)
    g_emu_offs.push(off)
    g_emu_lens.push(nbytes)
    g_emu_caps.push(nbytes)
    g_emu_live.push(1)
    g_emu_live_cnt += 1
    return id, 0xE0000000 | ((id + 1) as! u64)
}

fn emu_free_id(id: i64) {
    assert(id >= 0 && id < g_emu_live.len && g_emu_live[id] != 0)
    g_emu_live[id] = 0
    g_emu_live_cnt -= 1
    if g_emu_live_cnt == 0 {
        g_emu_data.clear()
        g_emu_offs.clear()
        g_emu_lens.clear()
        g_emu_caps.clear()
        g_emu_live.clear()
    }
}

fn emu_check_span(id: i64, off: i64, nbytes: i64) -> i64 {
    assert(id >= 0 && id < g_emu_live.len && g_emu_live[id] != 0)
    assert(off >= 0 && nbytes >= 0 && off <= g_emu_lens[id] && nbytes <= g_emu_lens[id] - off)
    return g_emu_offs[id] + off
}

fn emu_write_raw(id: i64, off: i64, src: const u8[:]) {
    let base = emu_check_span(id, off, src.len)
    for i in 0..src.len { g_emu_data[base + i] = src[i] }
}

fn emu_read_raw(id: i64, off: i64, dst: u8[:]) {
    let base = emu_check_span(id, off, dst.len)
    for i in 0..dst.len { dst[i] = g_emu_data[base + i] }
}

fn emu_append_uleb(out: u8[>..]&, v0: u64) {
    var v = v0
    loop {
        var b = (v & 0x7f) as! u8
        v >>= 7
        if v != 0 { b |= 0x80 }
        out.push(b)
        if v == 0 { break }
    }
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
    backend:     Backend,
    tier:        MemoryTier,
}

sealed struct GpuBuf<T> {
    ctx:    u64,
    dptr:   u64,
    len:    i64,
    bytes:  i64,
    shared: bool,
    emu_id: i64,
}

// Linear UMA/portable host-borrow view (fixed-size POD; Axiom A1: consuming `linear GpuBuf<T>`
// statically prevents concurrent GPU dispatch while the host reads or mutates the buffer).
sealed struct HostView<T> {
    ctx:     u64,
    dptr:    u64,
    len:     i64,
    bytes:   i64,
    shared:  bool,
    emu_id:  i64,
    stg_id:  i64, // CpuEmu/Discrete host staging slab id (-1 if direct UMA managed)
    dirty:   bool,
}

// Structural seam tokens: split by direction (`PendingUpload<T>` vs `PendingDownload<T>`)
// so awaiting an upload as a download (or vice versa) is rejected at compile time.
sealed struct PendingUpload<T> {
    ctx:     u64,
    dptr:    u64,
    len:     i64,
    bytes:   i64,
    staging: u64,
    event:   u64,
    shared:  bool,
    emu_id:  i64,
}

sealed struct PendingDownload<T> {
    ctx:     u64,
    dptr:    u64,
    len:     i64,
    bytes:   i64,
    staging: u64,
    event:   u64,
    shared:  bool,
    emu_id:  i64,
}

sealed struct Kernel {
    ctx:    u64,
    mod_h:  u64,
    fn_h:   u64,
    is_emu: bool,
}

sealed struct ComputePass {
    ctx:      u64,
    stream:   u64,
    start_ev: u64,
    end_ev:   u64,
    is_emu:   bool,
}

// Sealed 2D tiled view metadata (zero runtime allocation; constructed only via `tile_view`).
sealed struct TileView<T> invariant self.width <= self.stride {
    dptr:   u64,
    width:  u32,
    height: u32,
    stride: u32,
}

fn device_count() -> i64 {
    var ev: u8[>..] = []
    if env("GOOSE_GPU_BACKEND", ev) && compare(ev[..], "emu") == 0 { return 1 }
    return cuda_rt::available()
}

pure fn memory_tier(ctx: const DeviceContext&) -> MemoryTier = ctx.tier
pure fn backend(ctx: const DeviceContext&) -> Backend = ctx.backend
fn staging_pool_bytes() -> i64 = cuda_rt::staging_pool_bytes()

fn last_error() -> u8[>..] {
    var s: u8[>..] = []
    cuda_rt::last_error(s)
    return s
}

fn device_name(dev_idx: i32 = 0) -> u8[>..] {
    var ev: u8[>..] = []
    if env("GOOSE_GPU_BACKEND", ev) && compare(ev[..], "emu") == 0 {
        var emu_n: u8[>..] = []
        emu_n.append("CpuEmu")
        return emu_n
    }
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

trusted fn open_backend(dev_idx: i32, req_backend: Backend) -> linear DeviceContext, bool {
    if req_backend == Backend.CpuEmu {
        return DeviceContext {
            dev: dev_idx, ctx: 1, stream: 1,
            sm_major: 6, sm_minor: 1, smem_bytes: GPU_SMEM_BYTES, max_threads: 1024, sm_count: 1,
            backend: Backend.CpuEmu, tier: MemoryTier.UnifiedCoherent,
        }, true
    }
    let ctx = cuda_rt::ctx_open(dev_idx)
    if ctx == 0 {
        return DeviceContext {
            dev: dev_idx, ctx: 0, stream: 0,
            sm_major: 0, sm_minor: 0, smem_bytes: 0, max_threads: 0, sm_count: 0,
            backend: Backend.Cuda, tier: MemoryTier.Discrete,
        }, false
    }
    let st = cuda_rt::stream_create()
    if st == 0 {
        cuda_rt::ctx_close(dev_idx, ctx)
        return DeviceContext {
            dev: dev_idx, ctx: 0, stream: 0,
            sm_major: 0, sm_minor: 0, smem_bytes: 0, max_threads: 0, sm_count: 0,
            backend: Backend.Cuda, tier: MemoryTier.Discrete,
        }, false
    }
    let maj = cuda_rt::device_attr(dev_idx, cuda_rt::ATTR_CC_MAJOR)
    let min = cuda_rt::device_attr(dev_idx, cuda_rt::ATTR_CC_MINOR)
    let smem = cuda_rt::device_attr(dev_idx, cuda_rt::ATTR_MAX_SMEM_PER_BLOCK) as i64
    let mthr = cuda_rt::device_attr(dev_idx, cuda_rt::ATTR_MAX_THREADS_PER_BLOCK)
    let smc = cuda_rt::device_attr(dev_idx, cuda_rt::ATTR_MULTIPROCESSOR_COUNT)
    let integ = cuda_rt::device_attr(dev_idx, cuda_rt::ATTR_INTEGRATED)
    let conc = cuda_rt::device_attr(dev_idx, cuda_rt::ATTR_CONCURRENT_MANAGED_ACCESS)
    let direct_h = cuda_rt::device_attr(dev_idx, cuda_rt::ATTR_DIRECT_MANAGED_MEM_ACCESS_FROM_HOST)
    let tier = if direct_h == 1 || (integ == 1 && conc == 1) {
        MemoryTier.UnifiedCoherent
    } else if integ == 1 {
        MemoryTier.UnifiedZeroCopy
    } else {
        MemoryTier.Discrete
    }
    return DeviceContext {
        dev: dev_idx, ctx: ctx, stream: st,
        sm_major: maj, sm_minor: min, smem_bytes: smem, max_threads: mthr, sm_count: smc,
        backend: Backend.Cuda, tier: tier,
    }, true
}

trusted fn open(dev_idx: i32 = 0) -> linear DeviceContext, bool {
    var ev: u8[>..] = []
    if env("GOOSE_GPU_BACKEND", ev) && compare(ev[..], "emu") == 0 {
        return open_backend(dev_idx, Backend.CpuEmu)
    }
    return open_backend(dev_idx, Backend.Cuda)
}

trusted fn close(ctx: linear DeviceContext) {
    if ctx.backend == Backend.Cuda {
        if ctx.ctx != 0 { let _ = cuda_rt::ctx_bind(ctx.ctx) }
        if ctx.stream != 0 {
            let _ = cuda_rt::stream_sync(ctx.stream)
            cuda_rt::stream_destroy(ctx.stream)
        }
        if ctx.ctx != 0 { cuda_rt::ctx_close(ctx.dev, ctx.ctx) }
    }
    let _ .= ctx
}

trusted fn sync(ctx: const DeviceContext&) -> Synced {
    assert(ctx.ctx != 0 && ctx.stream != 0)
    if ctx.backend == Backend.CpuEmu { return Synced {} }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let rc = cuda_rt::stream_sync(ctx.stream)
    assert(rc == 0)
    return Synced {}
}

trusted fn alloc<T>(ctx: const DeviceContext&, n: i64) -> linear GpuBuf<T>, bool {
    let esz = sizeof<T>
    if ctx.ctx == 0 || n <= 0 || esz <= 0 || n > (0x7fffffffffffffff / esz) {
        return GpuBuf<T> { ctx: 0, dptr: 0, len: 0, bytes: 0, shared: false, emu_id: -1 }, false
    }
    let nb = n * esz
    if ctx.backend == Backend.CpuEmu {
        let eid, p = emu_alloc_bytes(nb)
        if eid < 0 { return GpuBuf<T> { ctx: 0, dptr: 0, len: 0, bytes: 0, shared: false, emu_id: -1 }, false }
        return GpuBuf<T> { ctx: ctx.ctx, dptr: p, len: n, bytes: nb, shared: true, emu_id: eid }, true
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let p = cuda_rt::alloc(nb)
    if p == 0 { return GpuBuf<T> { ctx: 0, dptr: 0, len: 0, bytes: 0, shared: false, emu_id: -1 }, false }
    return GpuBuf<T> { ctx: ctx.ctx, dptr: p, len: n, bytes: nb, shared: false, emu_id: -1 }, true
}

// Portable UMA-aware allocation: uses managed zero-copy memory on UMA/CpuEmu and standard
// VRAM on discrete GPUs so one binary runs optimally across every tier.
trusted fn alloc_shared<T>(ctx: const DeviceContext&, n: i64) -> linear GpuBuf<T>, bool {
    let esz = sizeof<T>
    if ctx.ctx == 0 || n <= 0 || esz <= 0 || n > (0x7fffffffffffffff / esz) {
        return GpuBuf<T> { ctx: 0, dptr: 0, len: 0, bytes: 0, shared: false, emu_id: -1 }, false
    }
    let nb = n * esz
    if ctx.backend == Backend.CpuEmu {
        let eid, p = emu_alloc_bytes(nb)
        if eid < 0 { return GpuBuf<T> { ctx: 0, dptr: 0, len: 0, bytes: 0, shared: false, emu_id: -1 }, false }
        return GpuBuf<T> { ctx: ctx.ctx, dptr: p, len: n, bytes: nb, shared: true, emu_id: eid }, true
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    if ctx.tier != MemoryTier.Discrete {
        let mp = cuda_rt::alloc_managed(nb)
        if mp != 0 {
            return GpuBuf<T> { ctx: ctx.ctx, dptr: mp, len: n, bytes: nb, shared: true, emu_id: -1 }, true
        }
    }
    let p = cuda_rt::alloc(nb)
    if p == 0 { return GpuBuf<T> { ctx: 0, dptr: 0, len: 0, bytes: 0, shared: false, emu_id: -1 }, false }
    return GpuBuf<T> { ctx: ctx.ctx, dptr: p, len: n, bytes: nb, shared: false, emu_id: -1 }, true
}

trusted fn free<T>(buf: linear GpuBuf<T>) {
    if buf.emu_id >= 0 { emu_free_id(buf.emu_id) }
    else if buf.dptr != 0 {
        if buf.ctx != 0 { let _ = cuda_rt::ctx_bind(buf.ctx) }
        cuda_rt::free(buf.dptr)
    }
    let _ .= buf
}

// Sealed type-erased POD handle for composite `linear` GPU caches (`stdlib/gpu_col.goose`).
sealed struct RawBuf {
    ctx:    u64  = 0,
    dptr:   u64  = 0,
    len:    i64  = 0,
    bytes:  i64  = 0,
    shared: bool = false,
    emu_id: i64  = -1,
}

pure fn raw_empty() -> RawBuf = RawBuf {}
pure fn raw_ptr(r: const RawBuf&) -> u64 = r.dptr
pure fn raw_bytes(r: const RawBuf&) -> i64 = r.bytes

trusted fn into_raw<T>(buf: linear GpuBuf<T>) -> RawBuf {
    let r = RawBuf { ctx: buf.ctx, dptr: buf.dptr, len: buf.len, bytes: buf.bytes, shared: buf.shared, emu_id: buf.emu_id }
    let _ .= buf
    return r
}

trusted fn free_raw(r: RawBuf&) {
    if r.emu_id >= 0 { emu_free_id(r.emu_id) }
    else if r.dptr != 0 {
        if r.ctx != 0 { let _ = cuda_rt::ctx_bind(r.ctx) }
        cuda_rt::free(r.dptr)
    }
    r.ctx = 0; r.dptr = 0; r.len = 0; r.bytes = 0; r.shared = false; r.emu_id = -1
}

trusted fn memset_raw_u32(ctx: const DeviceContext&, r: const RawBuf&, val: u32) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && r.dptr != 0 && r.bytes >= 0 && (r.bytes % 4) == 0)
    assert((ctx.backend == Backend.CpuEmu) == (r.emu_id >= 0))
    if r.emu_id >= 0 {
        let off = emu_check_span(r.emu_id, 0, r.bytes)
        let cnt = r.bytes / 4
        for i in 0..cnt { binary::put_u32le(g_emu_data[..], off + i * 4, val) }
        return
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    assert(cuda_rt::memset_u32(r.dptr, val, r.bytes / 4, ctx.stream) == 0)
}

trusted fn readback_raw_u32s(ctx: const DeviceContext&, r: const RawBuf&, dst: u32[:]) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && r.dptr != 0 && r.bytes >= 0 && dst.len <= r.bytes / 4)
    assert((ctx.backend == Backend.CpuEmu) == (r.emu_id >= 0))
    if dst.len == 0 { return }
    if r.emu_id >= 0 {
        let off = emu_check_span(r.emu_id, 0, dst.len * 4)
        for i in 0..dst.len { dst[i] = binary::u32le(g_emu_data[..], off + i * 4) }
        return
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    assert(cuda_rt::dtoh_sync_u32(r.dptr, dst, ctx.stream) == 0)
}

trusted fn readback_raw_f32s(ctx: const DeviceContext&, r: const RawBuf&, dst: f32[:]) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && r.dptr != 0 && r.bytes >= 0 && dst.len <= r.bytes / 4)
    assert((ctx.backend == Backend.CpuEmu) == (r.emu_id >= 0))
    if dst.len == 0 { return }
    if r.emu_id >= 0 {
        let off = emu_check_span(r.emu_id, 0, dst.len * 4)
        for i in 0..dst.len { dst[i] = binary::f32_of_bits(binary::u32le(g_emu_data[..], off + i * 4)) }
        return
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let nb = dst.len * 4
    let stg = cuda_rt::dtoh_async_staged(r.dptr, nb, ctx.stream)
    assert(stg != 0 && cuda_rt::stream_sync(ctx.stream) == 0)
    assert(cuda_rt::staging_finish_f32(stg, nb, dst) == 0)
}

trusted fn readback_raw_u64s(ctx: const DeviceContext&, r: const RawBuf&, dst: u64[:]) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && r.dptr != 0 && r.bytes >= 0 && dst.len <= r.bytes / 8)
    assert((ctx.backend == Backend.CpuEmu) == (r.emu_id >= 0))
    if dst.len == 0 { return }
    if r.emu_id >= 0 {
        let off = emu_check_span(r.emu_id, 0, dst.len * 8)
        for i in 0..dst.len { dst[i] = binary::u64le(g_emu_data[..], off + i * 8) }
        return
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let nb = dst.len * 8
    let stg = cuda_rt::dtoh_async_staged(r.dptr, nb, ctx.stream)
    assert(stg != 0 && cuda_rt::stream_sync(ctx.stream) == 0)
    assert(cuda_rt::staging_finish_u64(stg, nb, dst) == 0)
}

// Axiom A1 UMA linear host borrow: consumes `linear GpuBuf<T>` so no GPU kernel can
// run on the buffer while the host reads or mutates the view.
// On `UnifiedCoherent`/`UnifiedZeroCopy` and `Backend.CpuEmu`, zero DMA staging copies occur.
trusted fn acquire_host<T>(ctx: const DeviceContext&, buf: linear GpuBuf<T>) -> linear HostView<T> {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0)
    assert((ctx.backend == Backend.CpuEmu) == (buf.emu_id >= 0))
    var stg_id: i64 = -1
    if buf.emu_id < 0 {
        assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
        assert(cuda_rt::stream_sync(ctx.stream) == 0)
        if !buf.shared {
            // Discrete fallback: mirror into a host slab so `host_read`/`host_write` stay uniform.
            let sid, _ = emu_alloc_bytes(buf.bytes)
            assert(sid >= 0)
            let stg = cuda_rt::dtoh_async_staged(buf.dptr, buf.bytes, ctx.stream)
            assert(stg != 0 && cuda_rt::stream_sync(ctx.stream) == 0)
            var img: u8[>..] = []
            cuda_rt::staging_finish_image(stg, buf.bytes, img)
            // Skip ULEB128 header emitted by staging_finish_image.
            var pos: i64 = 0
            while pos < img.len && (img[pos] & 0x80) != 0 { pos += 1 }
            pos += 1
            assert(pos + buf.bytes <= img.len)
            emu_write_raw(sid, 0, img[pos..pos + buf.bytes])
            stg_id = sid
        }
    }
    let hv = HostView<T> {
        ctx: buf.ctx, dptr: buf.dptr, len: buf.len, bytes: buf.bytes,
        shared: buf.shared, emu_id: buf.emu_id, stg_id: stg_id, dirty: false,
    }
    let _ .= buf
    return hv
}

trusted fn host_write<T>(hv: HostView<T>&, src: const T[:]) {
    let raw = bytes_of(src)
    assert(raw.len == hv.bytes)
    if hv.emu_id >= 0 {
        emu_write_raw(hv.emu_id, 0, raw)
    } else if hv.shared {
        assert(cuda_rt::managed_write(hv.dptr, 0, raw) == 0)
    } else {
        assert(hv.stg_id >= 0)
        emu_write_raw(hv.stg_id, 0, raw)
    }
    hv.dirty = true
}

trusted fn host_read_u32(hv: const HostView<u32>&, dst: u32[:]) {
    assert(dst.len == hv.len)
    if hv.emu_id >= 0 {
        let off = emu_check_span(hv.emu_id, 0, hv.bytes)
        for i in 0..hv.len { dst[i] = binary::u32le(g_emu_data[..], off + i * 4) }
    } else if hv.shared {
        var tmp: u8[>..] = []
        tmp.resize(hv.bytes, 0)
        assert(cuda_rt::managed_read(hv.dptr, 0, tmp[..]) == 0)
        for i in 0..hv.len { dst[i] = binary::u32le(tmp[..], i * 4) }
    } else {
        let off = emu_check_span(hv.stg_id, 0, hv.bytes)
        for i in 0..hv.len { dst[i] = binary::u32le(g_emu_data[..], off + i * 4) }
    }
}

trusted fn host_read_f32(hv: const HostView<f32>&, dst: f32[:]) {
    assert(dst.len == hv.len)
    if hv.emu_id >= 0 {
        let off = emu_check_span(hv.emu_id, 0, hv.bytes)
        for i in 0..hv.len { dst[i] = binary::f32_of_bits(binary::u32le(g_emu_data[..], off + i * 4)) }
    } else if hv.shared {
        var tmp: u8[>..] = []
        tmp.resize(hv.bytes, 0)
        assert(cuda_rt::managed_read(hv.dptr, 0, tmp[..]) == 0)
        for i in 0..hv.len { dst[i] = binary::f32_of_bits(binary::u32le(tmp[..], i * 4)) }
    } else {
        let off = emu_check_span(hv.stg_id, 0, hv.bytes)
        for i in 0..hv.len { dst[i] = binary::f32_of_bits(binary::u32le(g_emu_data[..], off + i * 4)) }
    }
}

trusted fn release_to_gpu<T>(ctx: const DeviceContext&, view: linear HostView<T>) -> linear GpuBuf<T>, Synced {
    assert(ctx.ctx != 0 && ctx.stream != 0 && view.dptr != 0)
    assert((ctx.backend == Backend.CpuEmu) == (view.emu_id >= 0))
    if view.emu_id < 0 && !view.shared {
        let off = emu_check_span(view.stg_id, 0, view.bytes)
        if view.dirty {
            assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
            let stg = cuda_rt::htod_async_staged(view.dptr, g_emu_data[off..off + view.bytes], ctx.stream)
            assert(stg != 0 && cuda_rt::stream_sync(ctx.stream) == 0)
            cuda_rt::staging_free(stg)
        }
        emu_free_id(view.stg_id)
    }
    let buf = GpuBuf<T> {
        ctx: view.ctx, dptr: view.dptr, len: view.len, bytes: view.bytes,
        shared: view.shared, emu_id: view.emu_id,
    }
    let _ .= view
    return buf, Synced {}
}

// shortcut: raw device pointer escape for untyped `dispatch(..., args: u64[:])`;
// callers must not `gpu::free` a buffer referenced by an active `ComputePass` before `end_compute`.
trusted fn buf_ptr<T>(buf: const GpuBuf<T>&) -> u64 = buf.dptr
trusted fn buf_len<T>(buf: const GpuBuf<T>&) -> i64 = buf.len
trusted fn buf_bytes<T>(buf: const GpuBuf<T>&) -> i64 = buf.bytes
trusted fn buf_is_shared<T>(buf: const GpuBuf<T>&) -> bool = buf.shared

trusted fn tile_view<T>(buf: const GpuBuf<T>&, width: u32, height: u32, stride: u32) -> TileView<T>, CoalescedLayout {
    assert(buf.dptr != 0 && width <= stride && (height as u64) * (stride as u64) <= (buf.len as u64))
    return TileView<T> { dptr: buf.dptr, width: width, height: height, stride: stride }, coalesced_witness<T>()
}

trusted fn upload_async<T>(ctx: const DeviceContext&, buf: linear GpuBuf<T>,
                           src: const T[:]) -> linear PendingUpload<T> {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0)
    assert((ctx.backend == Backend.CpuEmu) == (buf.emu_id >= 0))
    let raw = bytes_of(src)
    assert(raw.len == buf.bytes)
    if buf.emu_id >= 0 {
        emu_write_raw(buf.emu_id, 0, raw)
        let p = PendingUpload<T> {
            ctx: buf.ctx, dptr: buf.dptr, len: buf.len, bytes: buf.bytes,
            staging: 0, event: 0, shared: buf.shared, emu_id: buf.emu_id,
        }
        let _ .= buf
        return p
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let stg = cuda_rt::htod_async_staged(buf.dptr, raw, ctx.stream)
    assert(stg != 0)
    let ev = cuda_rt::event_create()
    assert(ev != 0 && cuda_rt::event_record(ev, ctx.stream) == 0)
    let p = PendingUpload<T> {
        ctx: buf.ctx, dptr: buf.dptr, len: buf.len, bytes: buf.bytes,
        staging: stg, event: ev, shared: buf.shared, emu_id: -1,
    }
    let _ .= buf
    return p
}

trusted fn download_async<T>(ctx: const DeviceContext&, buf: linear GpuBuf<T>) -> linear PendingDownload<T> {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0)
    assert((ctx.backend == Backend.CpuEmu) == (buf.emu_id >= 0))
    if buf.emu_id >= 0 {
        let p = PendingDownload<T> {
            ctx: buf.ctx, dptr: buf.dptr, len: buf.len, bytes: buf.bytes,
            staging: 0, event: 0, shared: buf.shared, emu_id: buf.emu_id,
        }
        let _ .= buf
        return p
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let stg = cuda_rt::dtoh_async_staged(buf.dptr, buf.bytes, ctx.stream)
    assert(stg != 0)
    let ev = cuda_rt::event_create()
    assert(ev != 0 && cuda_rt::event_record(ev, ctx.stream) == 0)
    let p = PendingDownload<T> {
        ctx: buf.ctx, dptr: buf.dptr, len: buf.len, bytes: buf.bytes,
        staging: stg, event: ev, shared: buf.shared, emu_id: -1,
    }
    let _ .= buf
    return p
}

trusted fn await_upload<T>(p: linear PendingUpload<T>) -> linear GpuBuf<T>, Synced {
    if p.emu_id < 0 {
        if p.ctx != 0 { assert(cuda_rt::ctx_bind(p.ctx) == 0) }
        let rc = cuda_rt::event_sync(p.event)
        cuda_rt::event_destroy(p.event)
        cuda_rt::staging_free(p.staging)
        assert(rc == 0)
    }
    let buf = GpuBuf<T> { ctx: p.ctx, dptr: p.dptr, len: p.len, bytes: p.bytes, shared: p.shared, emu_id: p.emu_id }
    let _ .= p
    return buf, Synced {}
}

trusted fn await_download<T>(p: linear PendingDownload<T>) -> linear GpuBuf<T>, T[>..], Synced {
    var img: u8[>..] = []
    if p.emu_id >= 0 {
        let off = emu_check_span(p.emu_id, 0, p.bytes)
        emu_append_uleb(img, p.bytes as! u64)
        img.append(g_emu_data[off..off + p.bytes])
    } else {
        if p.ctx != 0 { assert(cuda_rt::ctx_bind(p.ctx) == 0) }
        let rc = cuda_rt::event_sync(p.event)
        cuda_rt::event_destroy(p.event)
        if rc != 0 {
            cuda_rt::staging_free(p.staging)
            assert(false)
        }
        cuda_rt::staging_finish_image(p.staging, p.bytes, img)
    }
    let arr, ok = from_bytes<T[>..]>(img)
    assert(ok)
    let buf = GpuBuf<T> { ctx: p.ctx, dptr: p.dptr, len: p.len, bytes: p.bytes, shared: p.shared, emu_id: p.emu_id }
    let _ .= p
    return buf, arr, Synced {}
}

trusted fn await_download_f32(p: linear PendingDownload<f32>, dst: f32[:]) -> linear GpuBuf<f32>, Synced {
    if p.emu_id >= 0 {
        assert(p.len <= dst.len)
        let off = emu_check_span(p.emu_id, 0, p.len * 4)
        for i in 0..p.len { dst[i] = binary::f32_of_bits(binary::u32le(g_emu_data[..], off + i * 4)) }
    } else {
        if p.ctx != 0 { assert(cuda_rt::ctx_bind(p.ctx) == 0) }
        let rc = cuda_rt::event_sync(p.event)
        cuda_rt::event_destroy(p.event)
        if rc != 0 {
            cuda_rt::staging_free(p.staging)
            assert(false)
        }
        let fc = cuda_rt::staging_finish_f32(p.staging, p.bytes, dst)
        assert(fc == 0)
    }
    let buf = GpuBuf<f32> { ctx: p.ctx, dptr: p.dptr, len: p.len, bytes: p.bytes, shared: p.shared, emu_id: p.emu_id }
    let _ .= p
    return buf, Synced {}
}

trusted fn await_download_u32(p: linear PendingDownload<u32>, dst: u32[:]) -> linear GpuBuf<u32>, Synced {
    if p.emu_id >= 0 {
        assert(p.len <= dst.len)
        let off = emu_check_span(p.emu_id, 0, p.len * 4)
        for i in 0..p.len { dst[i] = binary::u32le(g_emu_data[..], off + i * 4) }
    } else {
        if p.ctx != 0 { assert(cuda_rt::ctx_bind(p.ctx) == 0) }
        let rc = cuda_rt::event_sync(p.event)
        cuda_rt::event_destroy(p.event)
        if rc != 0 {
            cuda_rt::staging_free(p.staging)
            assert(false)
        }
        let fc = cuda_rt::staging_finish_u32(p.staging, p.bytes, dst)
        assert(fc == 0)
    }
    let buf = GpuBuf<u32> { ctx: p.ctx, dptr: p.dptr, len: p.len, bytes: p.bytes, shared: p.shared, emu_id: p.emu_id }
    let _ .= p
    return buf, Synced {}
}

trusted fn await_download_i32(p: linear PendingDownload<i32>, dst: i32[:]) -> linear GpuBuf<i32>, Synced {
    if p.emu_id >= 0 {
        assert(p.len <= dst.len)
        let off = emu_check_span(p.emu_id, 0, p.len * 4)
        for i in 0..p.len { dst[i] = binary::u32le(g_emu_data[..], off + i * 4) as! i32 }
    } else {
        if p.ctx != 0 { assert(cuda_rt::ctx_bind(p.ctx) == 0) }
        let rc = cuda_rt::event_sync(p.event)
        cuda_rt::event_destroy(p.event)
        if rc != 0 {
            cuda_rt::staging_free(p.staging)
            assert(false)
        }
        let fc = cuda_rt::staging_finish_i32(p.staging, p.bytes, dst)
        assert(fc == 0)
    }
    let buf = GpuBuf<i32> { ctx: p.ctx, dptr: p.dptr, len: p.len, bytes: p.bytes, shared: p.shared, emu_id: p.emu_id }
    let _ .= p
    return buf, Synced {}
}

trusted fn await_download_u64(p: linear PendingDownload<u64>, dst: u64[:]) -> linear GpuBuf<u64>, Synced {
    if p.emu_id >= 0 {
        assert(p.len <= dst.len)
        let off = emu_check_span(p.emu_id, 0, p.len * 8)
        for i in 0..p.len { dst[i] = binary::u64le(g_emu_data[..], off + i * 8) }
    } else {
        if p.ctx != 0 { assert(cuda_rt::ctx_bind(p.ctx) == 0) }
        let rc = cuda_rt::event_sync(p.event)
        cuda_rt::event_destroy(p.event)
        if rc != 0 {
            cuda_rt::staging_free(p.staging)
            assert(false)
        }
        let fc = cuda_rt::staging_finish_u64(p.staging, p.bytes, dst)
        assert(fc == 0)
    }
    let buf = GpuBuf<u64> { ctx: p.ctx, dptr: p.dptr, len: p.len, bytes: p.bytes, shared: p.shared, emu_id: p.emu_id }
    let _ .= p
    return buf, Synced {}
}

// Fast GPU-resident buffer zero/fill & borrowed small-slice transfers (keeps `linear GpuBuf` resident in VRAM).
trusted fn memset_u32<T>(ctx: const DeviceContext&, buf: const GpuBuf<T>&, val: u32) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0 && (buf.bytes % 4) == 0)
    assert((ctx.backend == Backend.CpuEmu) == (buf.emu_id >= 0))
    if buf.emu_id >= 0 {
        let off = emu_check_span(buf.emu_id, 0, buf.bytes)
        let cnt = buf.bytes / 4
        for i in 0..cnt { binary::put_u32le(g_emu_data[..], off + i * 4, val) }
        return
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    assert(cuda_rt::memset_u32(buf.dptr, val, buf.bytes / 4, ctx.stream) == 0)
}

trusted fn upload_slice<T>(ctx: const DeviceContext&, buf: const GpuBuf<T>&, src: const T[:]) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0 && src.len <= buf.len)
    assert((ctx.backend == Backend.CpuEmu) == (buf.emu_id >= 0))
    if src.len == 0 { return }
    if buf.emu_id >= 0 {
        emu_write_raw(buf.emu_id, 0, bytes_of(src))
        return
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let stg = cuda_rt::htod_async_staged(buf.dptr, bytes_of(src), ctx.stream)
    assert(stg != 0 && cuda_rt::stream_sync(ctx.stream) == 0)
    cuda_rt::staging_free(stg)
}

trusted fn readback_u32s(ctx: const DeviceContext&, buf: const GpuBuf<u32>&, dst: u32[:]) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0 && dst.len <= buf.len)
    assert((ctx.backend == Backend.CpuEmu) == (buf.emu_id >= 0))
    if dst.len == 0 { return }
    if buf.emu_id >= 0 {
        let off = emu_check_span(buf.emu_id, 0, dst.len * 4)
        for i in 0..dst.len { dst[i] = binary::u32le(g_emu_data[..], off + i * 4) }
        return
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    assert(cuda_rt::dtoh_sync_u32(buf.dptr, dst, ctx.stream) == 0)
}

trusted fn readback_u64s(ctx: const DeviceContext&, buf: const GpuBuf<u64>&, dst: u64[:]) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0 && dst.len <= buf.len)
    assert((ctx.backend == Backend.CpuEmu) == (buf.emu_id >= 0))
    if dst.len == 0 { return }
    if buf.emu_id >= 0 {
        let off = emu_check_span(buf.emu_id, 0, dst.len * 8)
        for i in 0..dst.len { dst[i] = binary::u64le(g_emu_data[..], off + i * 8) }
        return
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let nb = dst.len * 8
    let stg = cuda_rt::dtoh_async_staged(buf.dptr, nb, ctx.stream)
    assert(stg != 0 && cuda_rt::stream_sync(ctx.stream) == 0)
    assert(cuda_rt::staging_finish_u64(stg, nb, dst) == 0)
}

trusted fn write_u64_at(ctx: const DeviceContext&, buf: const GpuBuf<u64>&, idx: i64, val: u64) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0 && idx >= 0 && idx < buf.len)
    assert((ctx.backend == Backend.CpuEmu) == (buf.emu_id >= 0))
    if buf.emu_id >= 0 {
        let off = emu_check_span(buf.emu_id, idx * 8, 8)
        binary::put_u64le(g_emu_data[..], off, val)
        return
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let one: u64[1] = [val]
    let stg = cuda_rt::htod_async_staged(buf.dptr + ((idx * 8) as u64), bytes_of(one[..]), ctx.stream)
    assert(stg != 0 && cuda_rt::stream_sync(ctx.stream) == 0)
    cuda_rt::staging_free(stg)
}

trusted fn load_ptx(ctx: const DeviceContext&, ptx: const u8[:], entry: const u8[:]) -> linear Kernel, bool {
    assert(ctx.ctx != 0 && ctx.stream != 0)
    if ctx.backend == Backend.CpuEmu {
        let ok = ptx.len > 0 && entry.len > 0 && find_bytes(ptx, ".version") >= 0 && find_bytes(ptx, entry) >= 0
        return Kernel { ctx: ctx.ctx, mod_h: if ok { 1 } else { 0 }, fn_h: if ok { 1 } else { 0 }, is_emu: true }, ok
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let m = cuda_rt::module_load_ptx(ptx)
    if m == 0 { return Kernel { ctx: 0, mod_h: 0, fn_h: 0, is_emu: false }, false }
    let f = cuda_rt::module_get_fn(m, entry)
    if f == 0 {
        cuda_rt::module_unload(m)
        return Kernel { ctx: 0, mod_h: 0, fn_h: 0, is_emu: false }, false
    }
    return Kernel { ctx: ctx.ctx, mod_h: m, fn_h: f, is_emu: false }, true
}

pure fn kernel_valid(k: const Kernel&) -> bool = k.fn_h != 0

trusted fn unload(k: linear Kernel) {
    if !k.is_emu && k.mod_h != 0 {
        if k.ctx != 0 { let _ = cuda_rt::ctx_bind(k.ctx) }
        cuda_rt::module_unload(k.mod_h)
    }
    let _ .= k
}

trusted fn begin_compute(ctx: const DeviceContext&) -> linear ComputePass {
    assert(ctx.ctx != 0 && ctx.stream != 0)
    if ctx.backend == Backend.CpuEmu {
        return ComputePass { ctx: ctx.ctx, stream: 1, start_ev: 0, end_ev: 0, is_emu: true }
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let s = cuda_rt::event_create()
    let e = cuda_rt::event_create()
    assert(s != 0 && e != 0 && cuda_rt::event_record(s, ctx.stream) == 0)
    return ComputePass { ctx: ctx.ctx, stream: ctx.stream, start_ev: s, end_ev: e, is_emu: false }
}

trusted fn dispatch(pass: ComputePass&, k: const Kernel&,
                    gx: u32, gy: u32, gz: u32,
                    bx: u32, by: u32, bz: u32,
                    smem: u32, args: const u64[:]) {
    if pass.is_emu {
        assert(k.is_emu && k.fn_h != 0 && gx > 0 && gy > 0 && gz > 0 && bx > 0 && by > 0 && bz > 0)
        return
    }
    assert(!k.is_emu && k.fn_h != 0)
    if pass.ctx != 0 { assert(cuda_rt::ctx_bind(pass.ctx) == 0) }
    let rc = cuda_rt::launch(k.fn_h, gx, gy, gz, bx, by, bz, smem, pass.stream, args)
    assert(rc == 0)
}

trusted fn end_compute(pass: linear ComputePass) -> Synced, f32 {
    if pass.is_emu {
        let _ .= pass
        return Synced {}, 0.0
    }
    if pass.ctx != 0 { assert(cuda_rt::ctx_bind(pass.ctx) == 0) }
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
    if ctx.backend == Backend.CpuEmu {
        if (dptr & 0xFFFFFFFFF0000000) == 0xE0000000 {
            let eid = ((dptr & 0x0FFFFFFF) as i64) - 1
            if eid >= 0 && eid < g_emu_live.len && g_emu_live[eid] != 0 && g_emu_lens[eid] >= 4 {
                return binary::u32le(g_emu_data[..], g_emu_offs[eid])
            }
        }
        return fallback
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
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
