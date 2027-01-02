// Safe linear GPU host runtime & compile-time kernel descriptors (Phase 28).
// Zero new keywords: uses Goose's `linear` resource handles, 0-byte `sealed` proof
// witnesses, `const` generics, and Phase 27C typed `#gpu::kernel(...)` notes.
namespace gpu;

import std, os, binary, trace_ir, cuda_rt, vk_rt;

const GPU_SMEM_BYTES: i64 = 32768; // 32 KiB portable per-workgroup shared memory cap (Vulkan/Metal/CUDA)
const BUNDLE_FLAG_PURE_ELEMENTWISE: u8 = 8; // 1-bit flag: no barrier/warp/SMEM/atomics (safe Metal dispatchThreads:)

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
fn atomic_load_u32(buf: const u32[:], idx: u32) -> u32 = buf[idx]

// CP-185: Portable 4x8-bit signed packed dot-product accumulate (`dp4a.s32.s32` on PTX sm_61+,
// portable GLSL/SPIR-V/WGSL/HLSL/MSL lowering via `_gs_dp4a_s32`, exact wrapping CPU fallback).
pure fn dp4a_s32(a: u32, b: u32, c: i32) -> i32 {
    let a0 = (a & 0xff) as! u8 as! i8 as! i32;
    let a1 = ((a >> 8) & 0xff) as! u8 as! i8 as! i32;
    let a2 = ((a >> 16) & 0xff) as! u8 as! i8 as! i32;
    let a3 = ((a >> 24) & 0xff) as! u8 as! i8 as! i32;
    let b0 = (b & 0xff) as! u8 as! i8 as! i32;
    let b1 = ((b >> 8) & 0xff) as! u8 as! i8 as! i32;
    let b2 = ((b >> 16) & 0xff) as! u8 as! i8 as! i32;
    let b3 = ((b >> 24) & 0xff) as! u8 as! i8 as! i32;
    let dot = a0 * b0 + a1 * b1 + a2 * b2 + a3 * b3;
    return ((c as! u32) + (dot as! u32)) as! i32;
}

// Warp-level collective & bit intrinsics (PTX 6.0 `vote.sync.{ballot,all,any}`, `shfl.sync.bfly.b32`,
// `popc.b32`, `%laneid`, and 1-atomic/warp compacted slot allocation `warp_alloc_u32`;
// CPU single-lane fallbacks for twin verification).
pure fn warp_ballot(pred: bool) -> u32 = if pred { 1 } else { 0 }
pure fn warp_all(pred: bool) -> bool = pred
pure fn warp_any(pred: bool) -> bool = pred
pure fn warp_lane() -> u32 = 0
pure fn warp_shfl_xor(val: u32, lane_mask: u32) -> u32 = val
pure fn popcount_u32(x: u32) -> u32 = popcount(x) as! u32
fn warp_alloc_u32(buf: u32[:], idx: u32, active: bool) -> u32 {
    if !active { return 0xffffffff }
    let old = buf[idx]
    buf[idx] = old + 1
    return old
}

// Runtime-probed GPU memory architecture, execution backend & recoverable device status (Stages 35B, 36C, 37C-GPU).
enum MemoryTier { Discrete, UnifiedZeroCopy, UnifiedCoherent }
enum Backend { Cuda, Vulkan, CpuEmu }
enum DeviceStatus { Ok, Timeout, DeviceLost }

// Test-only fault-injection latch: forces next `try_await_compute` to report `Timeout` cleanly.
var g_fault_inject_timeout: u64 = 0;
fn set_fault_inject_timeout(on: bool) {
    atomic_detail::store_u64(g_fault_inject_timeout, if on { 1 } else { 0 });
}

// Module-local CPU-emulation byte-slab arena for `Backend.CpuEmu` (`GOOSE_GPU_BACKEND=emu`),
// guarded by an atomic spinlock so multi-threaded CpuEmu calls never race on `g_emu_*`.
var g_emu_lock:     u64      = 0
var g_emu_data:     u8[>..]  = []
var g_emu_offs:     i64[>..] = []
var g_emu_lens:     i64[>..] = []
var g_emu_caps:     i64[>..] = []
var g_emu_live:     u8[>..]  = []
var g_emu_live_cnt: i64      = 0

fn emu_lock() {
    while atomic_detail::cas_u64(g_emu_lock, 0, 1) != 0 {}
}
fn emu_unlock() {
    atomic_detail::store_u64(g_emu_lock, 0)
}

fn emu_alloc_bytes(nbytes: i64) -> i64, u64 {
    if nbytes <= 0 { return -1, 0 }
    emu_lock()
    defer emu_unlock()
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
    emu_lock()
    defer emu_unlock()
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

fn emu_check_span_locked(id: i64, off: i64, nbytes: i64) -> i64 {
    assert(id >= 0 && id < g_emu_live.len && g_emu_live[id] != 0)
    assert(off >= 0 && nbytes >= 0 && off <= g_emu_lens[id] && nbytes <= g_emu_lens[id] - off)
    return g_emu_offs[id] + off
}

fn emu_write_raw(id: i64, off: i64, src: const u8[:]) {
    emu_lock()
    defer emu_unlock()
    let base = emu_check_span_locked(id, off, src.len)
    for i in 0..src.len { g_emu_data[base + i] = src[i] }
}

fn emu_read_raw(id: i64, off: i64, dst: u8[:]) {
    emu_lock()
    defer emu_unlock()
    let base = emu_check_span_locked(id, off, dst.len)
    for i in 0..dst.len { dst[i] = g_emu_data[base + i] }
}

fn emu_fill_u32(id: i64, nbytes: i64, val: u32) {
    emu_lock()
    defer emu_unlock()
    let off = emu_check_span_locked(id, 0, nbytes)
    let cnt = nbytes / 4
    for i in 0..cnt { binary::put_u32le(g_emu_data[..], off + i * 4, val) }
}

fn emu_read_u32s(id: i64, dst: u32[:]) {
    emu_lock()
    defer emu_unlock()
    let off = emu_check_span_locked(id, 0, dst.len * 4)
    for i in 0..dst.len { dst[i] = binary::u32le(g_emu_data[..], off + i * 4) }
}

fn emu_read_f32s(id: i64, dst: f32[:]) {
    emu_lock()
    defer emu_unlock()
    let off = emu_check_span_locked(id, 0, dst.len * 4)
    for i in 0..dst.len { dst[i] = binary::f32_of_bits(binary::u32le(g_emu_data[..], off + i * 4)) }
}

fn emu_read_i32s(id: i64, dst: i32[:]) {
    emu_lock()
    defer emu_unlock()
    let off = emu_check_span_locked(id, 0, dst.len * 4)
    for i in 0..dst.len { dst[i] = binary::u32le(g_emu_data[..], off + i * 4) as! i32 }
}

fn emu_read_u64s(id: i64, dst: u64[:]) {
    emu_lock()
    defer emu_unlock()
    let off = emu_check_span_locked(id, 0, dst.len * 8)
    for i in 0..dst.len { dst[i] = binary::u64le(g_emu_data[..], off + i * 8) }
}

fn emu_append_to_buf(id: i64, nbytes: i64, out: u8[>..]&) {
    emu_lock()
    defer emu_unlock()
    let off = emu_check_span_locked(id, 0, nbytes)
    out.append(g_emu_data[off..off + nbytes])
}

fn emu_write_u64_at(id: i64, idx: i64, val: u64) {
    emu_lock()
    defer emu_unlock()
    let off = emu_check_span_locked(id, idx * 8, 8)
    binary::put_u64le(g_emu_data[..], off, val)
}

fn emu_read_u32_by_ptr(dptr: u64, fallback: u32) -> u32 {
    if (dptr & 0xFFFFFFFFF0000000) != 0xE0000000 { return fallback }
    emu_lock()
    defer emu_unlock()
    let eid = ((dptr & 0x0FFFFFFF) as i64) - 1
    if eid >= 0 && eid < g_emu_live.len && g_emu_live[eid] != 0 && g_emu_lens[eid] >= 4 {
        return binary::u32le(g_emu_data[..], g_emu_offs[eid])
    }
    return fallback
}

fn emu_append_uleb(out: u8[>..]&, v0: u64) {
    binary::write_uleb128(out, v0)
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
    ctx:     u64,
    dptr:    u64,
    len:     i64,
    bytes:   i64,
    shared:  bool,
    emu_id:  i64,
    backend: Backend,
}

// Linear UMA/portable host-borrow view (fixed-size POD; Axiom A1: consuming `linear GpuBuf<T>`
// statically prevents concurrent GPU dispatch while the host reads or mutates the buffer).
sealed struct HostView<T> {
    ctx:        u64,
    dptr:       u64,
    len:        i64,
    bytes:      i64,
    shared:     bool,
    emu_id:     i64,
    stg_id:     i64, // CpuEmu/Vulkan discrete host staging slab id (-1 if direct UMA or pinned CUDA staging)
    pinned_stg: u64, // CP-174 (GI-04): pooled CUDA pinned host staging handle (0 if unused)
    dirty:      bool,
    backend:    Backend,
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
    backend: Backend,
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
    backend: Backend,
}

sealed struct Kernel {
    ctx:      u64,
    mod_h:    u64,
    fn_h:     u64,
    backend:  Backend,
    block_x:  u32,
    block_y:  u32,
    block_z:  u32,
    flags:    u8,
    meta:     u8[64],
    meta_len: u8,
}

// Axiom A1 linear read-only GPU view over an immutable `SharedPage<T>`:
// Uses `VK_EXT_external_memory_host` (Vulkan) or `cuMemHostRegister` (CUDA) for zero-copy GPU reads,
// falling back transparently to a device buffer copy when the driver lacks host-pointer import.
sealed struct GpuSharedRo<T> {
    ctx:       u64,
    dptr:      u64,
    host_ptr:  u64,
    page_h:    u64,
    len:       i64,
    bytes:     i64,
    zero_copy: bool,
    owned_buf: bool,
    emu_id:    i64,
    backend:   Backend,
}

sealed struct ComputePass {
    ctx:      u64,
    stream:   u64,
    start_ev: u64,
    end_ev:   u64,
    backend:  Backend,
}

// Non-blocking compute submission token (Stage 36C: enables CPU AVX2 + GPU overlap in `gpu_hybrid.goose`).
sealed struct PendingCompute {
    ctx:      u64,
    stream:   u64,
    start_ev: u64,
    end_ev:   u64,
    backend:  Backend,
}

// Sealed 2D tiled view metadata (zero runtime allocation; constructed only via `tile_view`).
sealed struct TileView<T> invariant self.width <= self.stride {
    dptr:   u64,
    width:  u32,
    height: u32,
    stride: u32,
}

fn device_count_for(b: Backend) -> i64 {
    if b == Backend.CpuEmu { return 1 }
    if b == Backend.Vulkan { return vk_rt::available() }
    return cuda_rt::available()
}

fn device_count() -> i64 {
    var ev: u8[>..] = []
    if env("GOOSE_GPU_BACKEND", ev) {
        if compare(ev[..], "emu") == 0 { return 1 }
        if compare(ev[..], "vulkan") == 0 { return vk_rt::available() }
        if compare(ev[..], "cuda") == 0 { return cuda_rt::available() }
    }
    let c = cuda_rt::available()
    if c > 0 { return c }
    return vk_rt::available()
}

pure fn memory_tier(ctx: const DeviceContext&) -> MemoryTier = ctx.tier
pure fn backend(ctx: const DeviceContext&) -> Backend = ctx.backend
fn staging_pool_bytes() -> i64 = cuda_rt::staging_pool_bytes()

fn last_error() -> u8[>..] {
    var s: u8[>..] = []
    cuda_rt::last_error(s)
    if s.len == 0 { vk_rt::last_error(s) }
    return s
}

fn last_error_for(b: Backend) -> u8[>..] {
    var s: u8[>..] = []
    if b == Backend.Vulkan { vk_rt::last_error(s) }
    else if b == Backend.Cuda { cuda_rt::last_error(s) }
    return s
}

fn device_name_for(b: Backend, dev_idx: i32 = 0) -> u8[>..] {
    var s: u8[>..] = []
    if b == Backend.CpuEmu { s.append("CpuEmu"); return s }
    if b == Backend.Vulkan { let _ = vk_rt::device_name(dev_idx, s); return s }
    let _ = cuda_rt::device_name(dev_idx, s)
    return s
}

fn device_name(dev_idx: i32 = 0) -> u8[>..] {
    var ev: u8[>..] = []
    if env("GOOSE_GPU_BACKEND", ev) {
        if compare(ev[..], "emu") == 0 { return device_name_for(Backend.CpuEmu, dev_idx) }
        if compare(ev[..], "vulkan") == 0 { return device_name_for(Backend.Vulkan, dev_idx) }
        if compare(ev[..], "cuda") == 0 { return device_name_for(Backend.Cuda, dev_idx) }
    }
    if cuda_rt::available() > 0 { return device_name_for(Backend.Cuda, dev_idx) }
    return device_name_for(Backend.Vulkan, dev_idx)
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
    if req_backend == Backend.Vulkan {
        let vctx = vk_rt::ctx_open(dev_idx)
        if vctx == 0 {
            return DeviceContext {
                dev: dev_idx, ctx: 0, stream: 0,
                sm_major: 0, sm_minor: 0, smem_bytes: 0, max_threads: 0, sm_count: 0,
                backend: Backend.Vulkan, tier: MemoryTier.Discrete,
            }, false
        }
        let tv = vk_rt::ctx_memory_tier(vctx)
        let tier = if tv == vk_rt::TIER_UNIFIED_COHERENT {
            MemoryTier.UnifiedCoherent
        } else if tv == vk_rt::TIER_UNIFIED_ZEROCOPY {
            MemoryTier.UnifiedZeroCopy
        } else {
            MemoryTier.Discrete
        }
        return DeviceContext {
            dev: dev_idx, ctx: vctx, stream: 1,
            sm_major: 1, sm_minor: 1, smem_bytes: 32768, max_threads: 256, sm_count: 1,
            backend: Backend.Vulkan, tier: tier,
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

fn gpu_has_ci_sub(hay: const u8[:], needle_lo: const u8[:]) -> bool {
    if needle_lo.len == 0 || hay.len < needle_lo.len { return false }
    let lim = hay.len - needle_lo.len + 1
    for i in 0..lim {
        var ok = true
        for j in 0..needle_lo.len {
            var c = hay[i + j]
            if c >= 'A' && c <= 'Z' { c += 32 }
            if c != needle_lo[j] { ok = false; break }
        }
        if ok { return true }
    }
    return false
}

// Stage 44B (`CP-154a`): Detect CPU/software Vulkan renderers (`DEV_CPU`, `llvmpipe`, `swiftshader`, `lavapipe`).
fn is_software_device(b: Backend, dev_idx: i32 = 0) -> bool {
    if b == Backend.CpuEmu { return true }
    if b == Backend.Cuda { return false }
    if vk_rt::device_type(dev_idx) == vk_rt::DEV_CPU { return true }
    let nm = device_name_for(Backend.Vulkan, dev_idx)
    return gpu_has_ci_sub(nm[..], "llvmpipe") || gpu_has_ci_sub(nm[..], "swiftshader") || gpu_has_ci_sub(nm[..], "lavapipe")
}

fn best_vulkan_device() -> i32, bool {
    let vn = vk_rt::available()
    for i in 0..vn {
        let di = i as! i32
        if vk_rt::device_type(di) == vk_rt::DEV_DISCRETE && !is_software_device(Backend.Vulkan, di) {
            return di, true
        }
    }
    for i in 0..vn {
        let di = i as! i32
        if vk_rt::device_type(di) == vk_rt::DEV_INTEGRATED && !is_software_device(Backend.Vulkan, di) {
            return di, true
        }
    }
    for i in 0..vn {
        let di = i as! i32
        if !is_software_device(Backend.Vulkan, di) { return di, true }
    }
    return 0, false
}

// Ranks hardware GPUs: CUDA dGPU > Vulkan Discrete > Vulkan Integrated > other non-software Vulkan.
// Honors explicit `GOOSE_GPU_BACKEND` override when set; skips `llvmpipe`/CPU Vulkan renderers!
fn best_hardware_device() -> Backend, i32, bool {
    var ev: u8[>..] = []
    if env("GOOSE_GPU_BACKEND", ev) {
        if compare(ev[..], "emu") == 0 { return Backend.CpuEmu, 0, true }
        if compare(ev[..], "cuda") == 0 {
            if cuda_rt::available() > 0 { return Backend.Cuda, 0, true }
            return Backend.Cuda, 0, false
        }
        if compare(ev[..], "vulkan") == 0 {
            let di, ok = best_vulkan_device()
            return Backend.Vulkan, di, ok
        }
    }
    if cuda_rt::available() > 0 { return Backend.Cuda, 0, true }
    let di, ok = best_vulkan_device()
    if ok { return Backend.Vulkan, di, true }
    return Backend.Cuda, 0, false
}

trusted fn open_best() -> linear DeviceContext, bool {
    let b, idx, ok = best_hardware_device()
    if !ok {
        return DeviceContext {
            dev: 0, ctx: 0, stream: 0,
            sm_major: 0, sm_minor: 0, smem_bytes: 0, max_threads: 0, sm_count: 0,
            backend: Backend.Cuda, tier: MemoryTier.Discrete,
        }, false
    }
    return open_backend(idx, b)
}

trusted fn open(dev_idx: i32 = 0) -> linear DeviceContext, bool {
    var ev: u8[>..] = []
    if env("GOOSE_GPU_BACKEND", ev) {
        if compare(ev[..], "emu") == 0 { return open_backend(dev_idx, Backend.CpuEmu) }
        if compare(ev[..], "vulkan") == 0 { return open_backend(dev_idx, Backend.Vulkan) }
        if compare(ev[..], "cuda") == 0 { return open_backend(dev_idx, Backend.Cuda) }
    }
    if cuda_rt::available() > 0 { return open_backend(dev_idx, Backend.Cuda) }
    if vk_rt::available() > 0 { return open_backend(dev_idx, Backend.Vulkan) }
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
    } else if ctx.backend == Backend.Vulkan {
        if ctx.ctx != 0 { vk_rt::ctx_close(ctx.ctx) }
    }
    let _ .= ctx
}

trusted fn sync(ctx: const DeviceContext&) -> Synced {
    assert(ctx.ctx != 0 && ctx.stream != 0)
    if ctx.backend == Backend.CpuEmu { return Synced {} }
    if ctx.backend == Backend.Vulkan {
        assert(vk_rt::ctx_sync(ctx.ctx) == 0)
        return Synced {}
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let rc = cuda_rt::stream_sync(ctx.stream)
    assert(rc == 0)
    return Synced {}
}

trusted fn alloc<T>(ctx: const DeviceContext&, n: i64) -> linear GpuBuf<T>, bool {
    let esz = sizeof<T>
    if ctx.ctx == 0 || n <= 0 || esz <= 0 || n > (0x7fffffffffffffff / esz) {
        return GpuBuf<T> { ctx: 0, dptr: 0, len: 0, bytes: 0, shared: false, emu_id: -1, backend: ctx.backend }, false
    }
    let nb = n * esz
    if ctx.backend == Backend.CpuEmu {
        let eid, p = emu_alloc_bytes(nb)
        if eid < 0 { return GpuBuf<T> { ctx: 0, dptr: 0, len: 0, bytes: 0, shared: false, emu_id: -1, backend: Backend.CpuEmu }, false }
        return GpuBuf<T> { ctx: ctx.ctx, dptr: p, len: n, bytes: nb, shared: true, emu_id: eid, backend: Backend.CpuEmu }, true
    }
    if ctx.backend == Backend.Vulkan {
        let vp = vk_rt::alloc(ctx.ctx, nb, 0)
        if vp == 0 { return GpuBuf<T> { ctx: 0, dptr: 0, len: 0, bytes: 0, shared: false, emu_id: -1, backend: Backend.Vulkan }, false }
        let is_sh = vk_rt::buf_is_mapped(vp) != 0
        return GpuBuf<T> { ctx: ctx.ctx, dptr: vp, len: n, bytes: nb, shared: is_sh, emu_id: -1, backend: Backend.Vulkan }, true
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let p = cuda_rt::alloc(nb)
    if p == 0 { return GpuBuf<T> { ctx: 0, dptr: 0, len: 0, bytes: 0, shared: false, emu_id: -1, backend: Backend.Cuda }, false }
    return GpuBuf<T> { ctx: ctx.ctx, dptr: p, len: n, bytes: nb, shared: false, emu_id: -1, backend: Backend.Cuda }, true
}

// Portable UMA-aware allocation: uses mapped/managed zero-copy memory on UMA/CpuEmu and standard
// VRAM on discrete GPUs so one binary runs optimally across every tier.
trusted fn alloc_shared<T>(ctx: const DeviceContext&, n: i64) -> linear GpuBuf<T>, bool {
    let esz = sizeof<T>
    if ctx.ctx == 0 || n <= 0 || esz <= 0 || n > (0x7fffffffffffffff / esz) {
        return GpuBuf<T> { ctx: 0, dptr: 0, len: 0, bytes: 0, shared: false, emu_id: -1, backend: ctx.backend }, false
    }
    let nb = n * esz
    if ctx.backend == Backend.CpuEmu {
        let eid, p = emu_alloc_bytes(nb)
        if eid < 0 { return GpuBuf<T> { ctx: 0, dptr: 0, len: 0, bytes: 0, shared: false, emu_id: -1, backend: Backend.CpuEmu }, false }
        return GpuBuf<T> { ctx: ctx.ctx, dptr: p, len: n, bytes: nb, shared: true, emu_id: eid, backend: Backend.CpuEmu }, true
    }
    if ctx.backend == Backend.Vulkan {
        let vp = vk_rt::alloc(ctx.ctx, nb, 1)
        if vp == 0 { return GpuBuf<T> { ctx: 0, dptr: 0, len: 0, bytes: 0, shared: false, emu_id: -1, backend: Backend.Vulkan }, false }
        let is_sh = vk_rt::buf_is_mapped(vp) != 0
        return GpuBuf<T> { ctx: ctx.ctx, dptr: vp, len: n, bytes: nb, shared: is_sh, emu_id: -1, backend: Backend.Vulkan }, true
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    if ctx.tier != MemoryTier.Discrete {
        let mp = cuda_rt::alloc_managed(nb)
        if mp != 0 {
            return GpuBuf<T> { ctx: ctx.ctx, dptr: mp, len: n, bytes: nb, shared: true, emu_id: -1, backend: Backend.Cuda }, true
        }
    }
    let p = cuda_rt::alloc(nb)
    if p == 0 { return GpuBuf<T> { ctx: 0, dptr: 0, len: 0, bytes: 0, shared: false, emu_id: -1, backend: Backend.Cuda }, false }
    return GpuBuf<T> { ctx: ctx.ctx, dptr: p, len: n, bytes: nb, shared: false, emu_id: -1, backend: Backend.Cuda }, true
}

trusted fn free<T>(buf: linear GpuBuf<T>) {
    if buf.backend == Backend.CpuEmu {
        if buf.emu_id >= 0 { emu_free_id(buf.emu_id) }
    } else if buf.backend == Backend.Vulkan {
        if buf.dptr != 0 { vk_rt::free(buf.dptr) }
    } else if buf.dptr != 0 {
        if buf.ctx != 0 { let _ = cuda_rt::ctx_bind(buf.ctx) }
        cuda_rt::free(buf.dptr)
    }
    let _ .= buf
}

// Sealed type-erased POD handle for composite `linear` GPU caches (`stdlib/gpu_col.goose`).
sealed struct RawBuf {
    ctx:     u64     = 0,
    dptr:    u64     = 0,
    len:     i64     = 0,
    bytes:   i64     = 0,
    shared:  bool    = false,
    emu_id:  i64     = -1,
    backend: Backend = Backend.Cuda,
}

pure fn raw_empty() -> RawBuf = RawBuf {}
pure fn raw_ptr(r: const RawBuf&) -> u64 = r.dptr
pure fn raw_bytes(r: const RawBuf&) -> i64 = r.bytes

trusted fn into_raw<T>(buf: linear GpuBuf<T>) -> RawBuf {
    let r = RawBuf { ctx: buf.ctx, dptr: buf.dptr, len: buf.len, bytes: buf.bytes, shared: buf.shared, emu_id: buf.emu_id, backend: buf.backend }
    let _ .= buf
    return r
}

trusted fn free_raw(r: RawBuf&) {
    if r.backend == Backend.CpuEmu {
        if r.emu_id >= 0 { emu_free_id(r.emu_id) }
    } else if r.backend == Backend.Vulkan {
        if r.dptr != 0 { vk_rt::free(r.dptr) }
    } else if r.dptr != 0 {
        if r.ctx != 0 { let _ = cuda_rt::ctx_bind(r.ctx) }
        cuda_rt::free(r.dptr)
    }
    r.ctx = 0; r.dptr = 0; r.len = 0; r.bytes = 0; r.shared = false; r.emu_id = -1; r.backend = Backend.Cuda
}

trusted fn memset_raw_u32(ctx: const DeviceContext&, r: const RawBuf&, val: u32) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && r.dptr != 0 && r.bytes >= 0 && (r.bytes % 4) == 0)
    assert(ctx.backend == r.backend && ctx.ctx == r.ctx)
    if r.backend == Backend.CpuEmu {
        emu_fill_u32(r.emu_id, r.bytes, val)
        return
    }
    if r.backend == Backend.Vulkan {
        assert(vk_rt::memset_u32(ctx.ctx, r.dptr, val, r.bytes / 4) == 0)
        return
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    assert(cuda_rt::memset_u32(r.dptr, val, r.bytes / 4, ctx.stream) == 0)
}

trusted fn readback_raw_u32s(ctx: const DeviceContext&, r: const RawBuf&, dst: u32[:]) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && r.dptr != 0 && r.bytes >= 0 && dst.len <= r.bytes / 4)
    assert(ctx.backend == r.backend && ctx.ctx == r.ctx)
    if dst.len == 0 { return }
    if r.backend == Backend.CpuEmu {
        emu_read_u32s(r.emu_id, dst)
        return
    }
    if r.backend == Backend.Vulkan {
        assert(vk_rt::download_u32(ctx.ctx, r.dptr, dst) == 0)
        return
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    assert(cuda_rt::dtoh_sync_u32(r.dptr, dst, ctx.stream) == 0)
}

trusted fn readback_raw_f32s(ctx: const DeviceContext&, r: const RawBuf&, dst: f32[:]) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && r.dptr != 0 && r.bytes >= 0 && dst.len <= r.bytes / 4)
    assert(ctx.backend == r.backend && ctx.ctx == r.ctx)
    if dst.len == 0 { return }
    if r.backend == Backend.CpuEmu {
        emu_read_f32s(r.emu_id, dst)
        return
    }
    if r.backend == Backend.Vulkan {
        assert(vk_rt::download_f32(ctx.ctx, r.dptr, dst) == 0)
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
    assert(ctx.backend == r.backend && ctx.ctx == r.ctx)
    if dst.len == 0 { return }
    if r.backend == Backend.CpuEmu {
        emu_read_u64s(r.emu_id, dst)
        return
    }
    if r.backend == Backend.Vulkan {
        assert(vk_rt::download_u64(ctx.ctx, r.dptr, dst) == 0)
        return
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let nb = dst.len * 8
    let stg = cuda_rt::dtoh_async_staged(r.dptr, nb, ctx.stream)
    assert(stg != 0 && cuda_rt::stream_sync(ctx.stream) == 0)
    assert(cuda_rt::staging_finish_u64(stg, nb, dst) == 0)
}

trusted fn upload_raw_u64s(ctx: const DeviceContext&, r: const RawBuf&, src: const u64[:]) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && r.dptr != 0 && src.len * 8 <= r.bytes)
    assert(ctx.backend == r.backend && ctx.ctx == r.ctx)
    if src.len == 0 { return }
    if r.backend == Backend.CpuEmu {
        emu_write_raw(r.emu_id, 0, bytes_of(src))
        return
    }
    if r.backend == Backend.Vulkan {
        assert(vk_rt::upload_bytes(ctx.ctx, r.dptr, 0, bytes_of(src)) == 0)
        return
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let stg = cuda_rt::htod_async_staged(r.dptr, bytes_of(src), ctx.stream)
    assert(stg != 0 && cuda_rt::stream_sync(ctx.stream) == 0)
    cuda_rt::staging_free(stg)
}

trusted fn write_raw_u64_at(ctx: const DeviceContext&, r: const RawBuf&, idx: i64, val: u64) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && r.dptr != 0 && idx >= 0 && (idx + 1) * 8 <= r.bytes)
    assert(ctx.backend == r.backend && ctx.ctx == r.ctx)
    if r.backend == Backend.CpuEmu {
        emu_write_u64_at(r.emu_id, idx, val)
        return
    }
    let one: u64[1] = [val]
    if r.backend == Backend.Vulkan {
        assert(vk_rt::upload_bytes(ctx.ctx, r.dptr, idx * 8, bytes_of(one[..])) == 0)
        return
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let stg = cuda_rt::htod_async_staged(r.dptr + ((idx * 8) as u64), bytes_of(one[..]), ctx.stream)
    assert(stg != 0 && cuda_rt::stream_sync(ctx.stream) == 0)
    cuda_rt::staging_free(stg)
}

// Axiom A1 UMA linear host borrow: consumes `linear GpuBuf<T>` so no GPU kernel can
// run on the buffer while the host reads or mutates the view.
// On `UnifiedCoherent`/`UnifiedZeroCopy` and `Backend.CpuEmu`, zero DMA staging copies occur.
trusted fn acquire_host<T>(ctx: const DeviceContext&, buf: linear GpuBuf<T>) -> linear HostView<T> {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0)
    assert(ctx.backend == buf.backend && ctx.ctx == buf.ctx)
    var stg_id: i64 = -1
    var pinned_stg: u64 = 0
    if buf.backend == Backend.Vulkan {
        assert(vk_rt::ctx_sync(ctx.ctx) == 0)
        if buf.shared {
            assert(vk_rt::host_invalidate(buf.dptr) == 0)
        } else {
            let sid, _ = emu_alloc_bytes(buf.bytes)
            assert(sid >= 0)
            var tmp: u8[>..] = []
            tmp.resize(buf.bytes, 0)
            assert(vk_rt::download_bytes(ctx.ctx, buf.dptr, 0, tmp[..]) == 0)
            emu_write_raw(sid, 0, tmp[..])
            stg_id = sid
        }
    } else if buf.backend == Backend.Cuda {
        assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
        assert(cuda_rt::stream_sync(ctx.stream) == 0)
        if !buf.shared {
            // CP-174 (GI-04): hold pooled pinned host staging directly (0 emu_alloc_bytes, 0 temp u8[>..] copies!).
            let stg = cuda_rt::dtoh_async_staged(buf.dptr, buf.bytes, ctx.stream)
            assert(stg != 0 && cuda_rt::stream_sync(ctx.stream) == 0)
            pinned_stg = stg
        }
    }
    let hv = HostView<T> {
        ctx: buf.ctx, dptr: buf.dptr, len: buf.len, bytes: buf.bytes,
        shared: buf.shared, emu_id: buf.emu_id, stg_id: stg_id, pinned_stg: pinned_stg, dirty: false,
        backend: buf.backend,
    }
    let _ .= buf
    return hv
}

trusted fn host_write<T>(hv: HostView<T>&, src: const T[:]) {
    let raw = bytes_of(src)
    assert(raw.len == hv.bytes)
    if hv.backend == Backend.CpuEmu {
        emu_write_raw(hv.emu_id, 0, raw)
    } else if hv.backend == Backend.Vulkan && hv.shared {
        assert(vk_rt::upload_bytes(hv.ctx, hv.dptr, 0, raw) == 0)
    } else if hv.backend == Backend.Cuda && hv.shared {
        assert(cuda_rt::managed_write(hv.dptr, 0, raw) == 0)
    } else if hv.pinned_stg != 0 {
        assert(cuda_rt::staging_write_bytes(hv.pinned_stg, 0, raw) == 0)
    } else {
        assert(hv.stg_id >= 0)
        emu_write_raw(hv.stg_id, 0, raw)
    }
    hv.dirty = true
}

trusted fn host_read_u32(hv: const HostView<u32>&, dst: u32[:]) {
    assert(dst.len == hv.len)
    if hv.backend == Backend.CpuEmu {
        emu_read_u32s(hv.emu_id, dst)
    } else if hv.backend == Backend.Vulkan && hv.shared {
        assert(vk_rt::download_u32(hv.ctx, hv.dptr, dst) == 0)
    } else if hv.backend == Backend.Cuda && hv.shared {
        assert(cuda_rt::managed_read_u32(hv.dptr, dst) == 0)
    } else if hv.pinned_stg != 0 {
        assert(cuda_rt::staging_read_u32(hv.pinned_stg, dst) == 0)
    } else {
        emu_read_u32s(hv.stg_id, dst)
    }
}

trusted fn host_read_f32(hv: const HostView<f32>&, dst: f32[:]) {
    assert(dst.len == hv.len)
    if hv.backend == Backend.CpuEmu {
        emu_read_f32s(hv.emu_id, dst)
    } else if hv.backend == Backend.Vulkan && hv.shared {
        assert(vk_rt::download_f32(hv.ctx, hv.dptr, dst) == 0)
    } else if hv.backend == Backend.Cuda && hv.shared {
        assert(cuda_rt::managed_read_f32(hv.dptr, dst) == 0)
    } else if hv.pinned_stg != 0 {
        assert(cuda_rt::staging_read_f32(hv.pinned_stg, dst) == 0)
    } else {
        emu_read_f32s(hv.stg_id, dst)
    }
}

trusted fn release_to_gpu<T>(ctx: const DeviceContext&, view: linear HostView<T>) -> linear GpuBuf<T>, Synced {
    assert(ctx.ctx != 0 && ctx.stream != 0 && view.dptr != 0)
    assert(ctx.backend == view.backend && ctx.ctx == view.ctx)
    if view.backend == Backend.Vulkan {
        if view.shared {
            if view.dirty { assert(vk_rt::host_flush(view.dptr) == 0) }
        } else {
            if view.dirty {
                var tmp: u8[>..] = []
                tmp.resize(view.bytes, 0)
                emu_read_raw(view.stg_id, 0, tmp[..])
                assert(vk_rt::upload_bytes(ctx.ctx, view.dptr, 0, tmp[..]) == 0)
            }
            emu_free_id(view.stg_id)
        }
    } else if view.backend == Backend.Cuda && !view.shared {
        if view.pinned_stg != 0 {
            if view.dirty {
                assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
                assert(cuda_rt::staging_htod_async(view.dptr, view.pinned_stg, view.bytes, ctx.stream) == 0)
                assert(cuda_rt::stream_sync(ctx.stream) == 0)
            }
            cuda_rt::staging_free(view.pinned_stg)
        } else if view.stg_id >= 0 {
            emu_free_id(view.stg_id)
        }
    }
    let buf = GpuBuf<T> {
        ctx: view.ctx, dptr: view.dptr, len: view.len, bytes: view.bytes,
        shared: view.shared, emu_id: view.emu_id, backend: view.backend,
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
    assert(ctx.backend == buf.backend && ctx.ctx == buf.ctx)
    let raw = bytes_of(src)
    assert(raw.len == buf.bytes)
    if buf.backend == Backend.CpuEmu {
        emu_write_raw(buf.emu_id, 0, raw)
        let p = PendingUpload<T> {
            ctx: buf.ctx, dptr: buf.dptr, len: buf.len, bytes: buf.bytes,
            staging: 0, event: 0, shared: buf.shared, emu_id: buf.emu_id, backend: Backend.CpuEmu,
        }
        let _ .= buf
        return p
    }
    if buf.backend == Backend.Vulkan {
        // CP-147a: Non-blocking DMA submit onto dedicated `VK_QUEUE_TRANSFER_BIT` queue when available!
        assert(vk_rt::upload_bytes_async(ctx.ctx, buf.dptr, 0, raw) == 0)
        let p = PendingUpload<T> {
            ctx: buf.ctx, dptr: buf.dptr, len: buf.len, bytes: buf.bytes,
            staging: 0, event: 0, shared: buf.shared, emu_id: -1, backend: Backend.Vulkan,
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
        staging: stg, event: ev, shared: buf.shared, emu_id: -1, backend: Backend.Cuda,
    }
    let _ .= buf
    return p
}

trusted fn download_async<T>(ctx: const DeviceContext&, buf: linear GpuBuf<T>) -> linear PendingDownload<T> {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0)
    assert(ctx.backend == buf.backend && ctx.ctx == buf.ctx)
    if buf.backend == Backend.CpuEmu {
        let p = PendingDownload<T> {
            ctx: buf.ctx, dptr: buf.dptr, len: buf.len, bytes: buf.bytes,
            staging: 0, event: 0, shared: buf.shared, emu_id: buf.emu_id, backend: Backend.CpuEmu,
        }
        let _ .= buf
        return p
    }
    if buf.backend == Backend.Vulkan {
        let req = vk_rt::dtoh_async(ctx.ctx, buf.dptr, buf.bytes)
        assert(req != 0)
        let p = PendingDownload<T> {
            ctx: buf.ctx, dptr: buf.dptr, len: buf.len, bytes: buf.bytes,
            staging: req, event: 0, shared: buf.shared, emu_id: -1, backend: Backend.Vulkan,
        }
        let _ .= buf
        return p
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let stg = cuda_rt::dtoh_async_staged(buf.dptr, buf.bytes, ctx.stream)
    assert(stg != 0)
    let ev = cuda_rt::event_create()
    if ev == 0 {
        cuda_rt::staging_free(stg)
        assert(false)
    }
    if cuda_rt::event_record(ev, ctx.stream) != 0 {
        cuda_rt::event_destroy(ev)
        cuda_rt::staging_free(stg)
        assert(false)
    }
    let p = PendingDownload<T> {
        ctx: buf.ctx, dptr: buf.dptr, len: buf.len, bytes: buf.bytes,
        staging: stg, event: ev, shared: buf.shared, emu_id: -1, backend: Backend.Cuda,
    }
    let _ .= buf
    return p
}

trusted fn await_upload<T>(p: linear PendingUpload<T>) -> linear GpuBuf<T>, Synced {
    if p.backend == Backend.Cuda {
        if p.ctx != 0 { assert(cuda_rt::ctx_bind(p.ctx) == 0) }
        let rc = cuda_rt::event_sync(p.event)
        cuda_rt::event_destroy(p.event)
        cuda_rt::staging_free(p.staging)
        assert(rc == 0)
    } else if p.backend == Backend.Vulkan {
        if p.ctx != 0 { assert(vk_rt::xfer_sync(p.ctx) == 0) }
    }
    let buf = GpuBuf<T> { ctx: p.ctx, dptr: p.dptr, len: p.len, bytes: p.bytes, shared: p.shared, emu_id: p.emu_id, backend: p.backend }
    let _ .= p
    return buf, Synced {}
}

// Stage 44D (`CP-147a` + `CP-154b`): Vulkan capability queries & CUDA P2P / transfer-stream helpers.
fn has_atomic_int64(ctx: const DeviceContext&) -> bool {
    if ctx.backend == Backend.Cuda { return true }
    if ctx.backend == Backend.Vulkan { return vk_rt::ctx_has_atomic_int64(ctx.ctx) != 0 }
    return true
}

fn has_transfer_queue(ctx: const DeviceContext&) -> bool {
    if ctx.backend == Backend.Cuda { return true }
    if ctx.backend == Backend.Vulkan { return vk_rt::ctx_has_transfer_queue(ctx.ctx) != 0 }
    return false
}

fn can_access_peer(a: const DeviceContext&, b: const DeviceContext&) -> bool {
    if a.backend != Backend.Cuda || b.backend != Backend.Cuda { return false }
    if a.dev == b.dev { return true }
    return cuda_rt::can_access_peer(a.dev, b.dev) != 0
}

trusted fn enable_peer_access(src: const DeviceContext&, dst: const DeviceContext&) -> bool {
    if !can_access_peer(src, dst) { return false }
    if src.dev == dst.dev { return true }
    if cuda_rt::ctx_bind(src.ctx) != 0 { return false }
    return cuda_rt::enable_peer_access(dst.ctx) == 0
}

trusted fn peer_copy_sync<T>(dst_ctx: const DeviceContext&, dst: const GpuBuf<T>&,
                             src_ctx: const DeviceContext&, src: const GpuBuf<T>&) -> bool {
    if dst.bytes != src.bytes || dst.bytes <= 0 { return false }
    if dst_ctx.backend != Backend.Cuda || src_ctx.backend != Backend.Cuda { return false }
    if dst.backend != Backend.Cuda || src.backend != Backend.Cuda { return false }
    if dst.ctx != dst_ctx.ctx || src.ctx != src_ctx.ctx || dst.dptr == 0 || src.dptr == 0 { return false }
    if cuda_rt::ctx_bind(dst_ctx.ctx) != 0 { return false }
    if dst_ctx.dev == src_ctx.dev {
        if cuda_rt::dtod_async(dst.dptr, src.dptr, dst.bytes, dst_ctx.stream) != 0 { return false }
        return cuda_rt::stream_sync(dst_ctx.stream) == 0
    }
    if cuda_rt::peer_copy_async(dst.dptr, dst_ctx.ctx, src.dptr, src_ctx.ctx, dst.bytes, dst_ctx.stream) != 0 { return false }
    return cuda_rt::stream_sync(dst_ctx.stream) == 0
}

trusted fn await_download<T>(p: linear PendingDownload<T>) -> linear GpuBuf<T>, T[>..], Synced {
    var img: u8[>..] = []
    if p.backend == Backend.CpuEmu {
        emu_append_uleb(img, p.bytes as! u64)
        emu_append_to_buf(p.emu_id, p.bytes, img)
    } else if p.backend == Backend.Vulkan {
        emu_append_uleb(img, p.bytes as! u64)
        assert(vk_rt::dtoh_await_image(p.staging, img) == 0)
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
    let buf = GpuBuf<T> { ctx: p.ctx, dptr: p.dptr, len: p.len, bytes: p.bytes, shared: p.shared, emu_id: p.emu_id, backend: p.backend }
    let _ .= p
    return buf, arr, Synced {}
}

trusted fn await_download_f32(p: linear PendingDownload<f32>, dst: f32[:]) -> linear GpuBuf<f32>, Synced {
    if p.backend == Backend.CpuEmu {
        assert(p.len <= dst.len)
        emu_read_f32s(p.emu_id, dst[0..p.len])
    } else if p.backend == Backend.Vulkan {
        assert(vk_rt::dtoh_await_f32(p.staging, dst) == 0)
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
    let buf = GpuBuf<f32> { ctx: p.ctx, dptr: p.dptr, len: p.len, bytes: p.bytes, shared: p.shared, emu_id: p.emu_id, backend: p.backend }
    let _ .= p
    return buf, Synced {}
}

trusted fn await_download_u32(p: linear PendingDownload<u32>, dst: u32[:]) -> linear GpuBuf<u32>, Synced {
    if p.backend == Backend.CpuEmu {
        assert(p.len <= dst.len)
        emu_read_u32s(p.emu_id, dst[0..p.len])
    } else if p.backend == Backend.Vulkan {
        assert(vk_rt::dtoh_await_u32(p.staging, dst) == 0)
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
    let buf = GpuBuf<u32> { ctx: p.ctx, dptr: p.dptr, len: p.len, bytes: p.bytes, shared: p.shared, emu_id: p.emu_id, backend: p.backend }
    let _ .= p
    return buf, Synced {}
}

trusted fn await_download_i32(p: linear PendingDownload<i32>, dst: i32[:]) -> linear GpuBuf<i32>, Synced {
    if p.backend == Backend.CpuEmu {
        assert(p.len <= dst.len)
        emu_read_i32s(p.emu_id, dst[0..p.len])
    } else if p.backend == Backend.Vulkan {
        assert(vk_rt::dtoh_await_i32(p.staging, dst) == 0)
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
    let buf = GpuBuf<i32> { ctx: p.ctx, dptr: p.dptr, len: p.len, bytes: p.bytes, shared: p.shared, emu_id: p.emu_id, backend: p.backend }
    let _ .= p
    return buf, Synced {}
}

trusted fn await_download_u64(p: linear PendingDownload<u64>, dst: u64[:]) -> linear GpuBuf<u64>, Synced {
    if p.backend == Backend.CpuEmu {
        assert(p.len <= dst.len)
        emu_read_u64s(p.emu_id, dst[0..p.len])
    } else if p.backend == Backend.Vulkan {
        assert(vk_rt::dtoh_await_u64(p.staging, dst) == 0)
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
    let buf = GpuBuf<u64> { ctx: p.ctx, dptr: p.dptr, len: p.len, bytes: p.bytes, shared: p.shared, emu_id: p.emu_id, backend: p.backend }
    let _ .= p
    return buf, Synced {}
}

// Fast GPU-resident buffer zero/fill & borrowed small-slice transfers (keeps `linear GpuBuf` resident in VRAM).
trusted fn memset_u32<T>(ctx: const DeviceContext&, buf: const GpuBuf<T>&, val: u32) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0 && (buf.bytes % 4) == 0)
    assert(ctx.backend == buf.backend && ctx.ctx == buf.ctx)
    if buf.backend == Backend.CpuEmu {
        emu_fill_u32(buf.emu_id, buf.bytes, val)
        return
    }
    if buf.backend == Backend.Vulkan {
        assert(vk_rt::memset_u32(ctx.ctx, buf.dptr, val, buf.bytes / 4) == 0)
        return
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    assert(cuda_rt::memset_u32(buf.dptr, val, buf.bytes / 4, ctx.stream) == 0)
}

// In-pass GPU buffer fill (`vkCmdFillBuffer` / `cuMemsetD32Async` on the active pass, eliminating extra WDDM submits).
trusted fn pass_memset_u32<T>(pass: ComputePass&, buf: const GpuBuf<T>&, val: u32) {
    assert(pass.ctx != 0 && pass.stream != 0 && buf.dptr != 0 && (buf.bytes % 4) == 0)
    assert(pass.backend == buf.backend && pass.ctx == buf.ctx)
    if buf.backend == Backend.CpuEmu {
        emu_fill_u32(buf.emu_id, buf.bytes, val)
        return
    }
    if buf.backend == Backend.Vulkan {
        assert(vk_rt::pass_fill_u32(pass.stream, buf.dptr, val, buf.bytes / 4) == 0)
        return
    }
    assert(cuda_rt::ctx_bind(pass.ctx) == 0)
    assert(cuda_rt::memset_u32(buf.dptr, val, buf.bytes / 4, pass.stream) == 0)
}

trusted fn upload_slice<T>(ctx: const DeviceContext&, buf: const GpuBuf<T>&, src: const T[:]) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0 && src.len <= buf.len)
    assert(ctx.backend == buf.backend && ctx.ctx == buf.ctx)
    if src.len == 0 { return }
    if buf.backend == Backend.CpuEmu {
        emu_write_raw(buf.emu_id, 0, bytes_of(src))
        return
    }
    if buf.backend == Backend.Vulkan {
        assert(vk_rt::upload_bytes(ctx.ctx, buf.dptr, 0, bytes_of(src)) == 0)
        return
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let stg = cuda_rt::htod_async_staged(buf.dptr, bytes_of(src), ctx.stream)
    assert(stg != 0 && cuda_rt::stream_sync(ctx.stream) == 0)
    cuda_rt::staging_free(stg)
}

trusted fn readback_u32s(ctx: const DeviceContext&, buf: const GpuBuf<u32>&, dst: u32[:]) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0 && dst.len <= buf.len)
    assert(ctx.backend == buf.backend && ctx.ctx == buf.ctx)
    if dst.len == 0 { return }
    if buf.backend == Backend.CpuEmu {
        emu_read_u32s(buf.emu_id, dst)
        return
    }
    if buf.backend == Backend.Vulkan {
        assert(vk_rt::download_u32(ctx.ctx, buf.dptr, dst) == 0)
        return
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    assert(cuda_rt::dtoh_sync_u32(buf.dptr, dst, ctx.stream) == 0)
}

trusted fn readback_f32s(ctx: const DeviceContext&, buf: const GpuBuf<f32>&, dst: f32[:]) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0 && dst.len <= buf.len)
    assert(ctx.backend == buf.backend && ctx.ctx == buf.ctx)
    if dst.len == 0 { return }
    if buf.backend == Backend.CpuEmu {
        emu_read_f32s(buf.emu_id, dst)
        return
    }
    if buf.backend == Backend.Vulkan {
        assert(vk_rt::download_f32(ctx.ctx, buf.dptr, dst) == 0)
        return
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let nb = dst.len * 4
    let stg = cuda_rt::dtoh_async_staged(buf.dptr, nb, ctx.stream)
    assert(stg != 0 && cuda_rt::stream_sync(ctx.stream) == 0)
    assert(cuda_rt::staging_finish_f32(stg, nb, dst) == 0)
}

trusted fn readback_u64s(ctx: const DeviceContext&, buf: const GpuBuf<u64>&, dst: u64[:]) {
    assert(ctx.ctx != 0 && ctx.stream != 0 && buf.dptr != 0 && dst.len <= buf.len)
    assert(ctx.backend == buf.backend && ctx.ctx == buf.ctx)
    if dst.len == 0 { return }
    if buf.backend == Backend.CpuEmu {
        emu_read_u64s(buf.emu_id, dst)
        return
    }
    if buf.backend == Backend.Vulkan {
        assert(vk_rt::download_u64(ctx.ctx, buf.dptr, dst) == 0)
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
    assert(ctx.backend == buf.backend && ctx.ctx == buf.ctx)
    if buf.backend == Backend.CpuEmu {
        emu_write_u64_at(buf.emu_id, idx, val)
        return
    }
    let one: u64[1] = [val]
    if buf.backend == Backend.Vulkan {
        assert(vk_rt::upload_bytes(ctx.ctx, buf.dptr, idx * 8, bytes_of(one[..])) == 0)
        return
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let stg = cuda_rt::htod_async_staged(buf.dptr + ((idx * 8) as u64), bytes_of(one[..]), ctx.stream)
    assert(stg != 0 && cuda_rt::stream_sync(ctx.stream) == 0)
    cuda_rt::staging_free(stg)
}

trusted fn empty_kernel(b: Backend) -> linear Kernel {
    let m: u8[64] = [0; 64]
    return Kernel { ctx: 0, mod_h: 0, fn_h: 0, backend: b, block_x: 256, block_y: 1, block_z: 1, flags: 0, meta: m, meta_len: 0 }
}

trusted fn load_ptx(ctx: const DeviceContext&, ptx: const u8[:], entry: const u8[:],
                    bx: u32 = 0, by: u32 = 0, bz: u32 = 0, bflags: u8 = 0) -> linear Kernel, bool {
    assert(ctx.ctx != 0 && ctx.stream != 0)
    let m0: u8[64] = [0; 64]
    if ctx.backend == Backend.CpuEmu {
        let ok = ptx.len > 0 && entry.len > 0 && find_bytes(ptx, ".version") >= 0 && find_bytes(ptx, entry) >= 0
        return Kernel { ctx: ctx.ctx, mod_h: if ok { 1 } else { 0 }, fn_h: if ok { 1 } else { 0 }, backend: Backend.CpuEmu, block_x: bx, block_y: by, block_z: bz, flags: bflags, meta: m0, meta_len: 0 }, ok
    }
    if ctx.backend != Backend.Cuda { return empty_kernel(ctx.backend), false }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let m = cuda_rt::module_load_ptx(ptx)
    if m == 0 { return empty_kernel(Backend.Cuda), false }
    let f = cuda_rt::module_get_fn(m, entry)
    if f == 0 {
        cuda_rt::module_unload(m)
        return empty_kernel(Backend.Cuda), false
    }
    return Kernel { ctx: ctx.ctx, mod_h: m, fn_h: f, backend: Backend.Cuda, block_x: bx, block_y: by, block_z: bz, flags: bflags, meta: m0, meta_len: 0 }, true
}

// Stage 50B: CUDA driver version + SM arch key for `tla_cubin1` L2 SASS CAS (`(ptx_blake3, sm_arch, driver_ver)`).
fn cuda_driver_sig(ctx: const DeviceContext&, out: u8[>..]&) {
    out.clear()
    if ctx.backend != Backend.Cuda {
        out.append("non_cuda")
        return
    }
    let drv = cuda_rt::driver_version()
    format(out, "sm_", ctx.sm_major, ctx.sm_minor, "_drv_", drv)
}

// Links PTX into device-native CUBIN bytes via `cuLinkComplete` for `tla_cubin1` L2 caching.
fn ptx_to_cubin(ctx: const DeviceContext&, ptx: const u8[:], out: u8[>..]&) -> bool {
    out.clear()
    if ctx.backend != Backend.Cuda || ptx.len == 0 { return false }
    assert(ctx.ctx != 0 && cuda_rt::ctx_bind(ctx.ctx) == 0)
    return cuda_rt::ptx_to_cubin(ptx, out) > 0
}

// Loads pre-linked CUBIN directly via `cuModuleLoadDataEx` (0.8-2 ms, skipping PTX JIT).
trusted fn compile_cubin(ctx: const DeviceContext&, cubin: const u8[:], entry: const u8[:],
                 bx: u32 = 256, by: u32 = 1, bz: u32 = 1) -> linear Kernel, bool {
    assert(ctx.ctx != 0 && ctx.stream != 0)
    let m0: u8[64] = [0; 64]
    if ctx.backend == Backend.CpuEmu {
        let ok = cubin.len > 0 && entry.len > 0
        return Kernel { ctx: ctx.ctx, mod_h: if ok { 1 } else { 0 }, fn_h: if ok { 1 } else { 0 }, backend: Backend.CpuEmu, block_x: bx, block_y: by, block_z: bz, flags: 0, meta: m0, meta_len: 0 }, ok
    }
    if ctx.backend != Backend.Cuda || cubin.len == 0 { return empty_kernel(ctx.backend), false }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let m = cuda_rt::module_load_cubin(cubin)
    if m == 0 { return empty_kernel(Backend.Cuda), false }
    let f = cuda_rt::module_get_fn(m, entry)
    if f == 0 {
        cuda_rt::module_unload(m)
        return empty_kernel(Backend.Cuda), false
    }
    return Kernel { ctx: ctx.ctx, mod_h: m, fn_h: f, backend: Backend.Cuda, block_x: bx, block_y: by, block_z: bz, flags: 0, meta: m0, meta_len: 0 }, true
}

trusted fn load_spirv(ctx: const DeviceContext&, gshd: const u8[:], meta_tags: const u8[:], bflags: u8 = 0) -> linear Kernel, bool {
    assert(ctx.ctx != 0 && ctx.stream != 0)
    var m0: u8[64] = [0; 64]
    if meta_tags.len > 64 { return empty_kernel(ctx.backend), false }
    for i in 0..meta_tags.len { m0[i] = meta_tags[i] }
    let bx = if gshd.len >= 20 { binary::u32le(gshd, 8) } else { 256 as u32 }
    let by = if gshd.len >= 20 { binary::u32le(gshd, 12) } else { 1 as u32 }
    let bz = if gshd.len >= 20 { binary::u32le(gshd, 16) } else { 1 as u32 }
    if ctx.backend == Backend.CpuEmu {
        let ok = gshd.len >= 56 && gshd[0] == 'G' && gshd[1] == 'S' && gshd[2] == 'H' && gshd[3] == 'D'
        return Kernel { ctx: ctx.ctx, mod_h: if ok { 1 } else { 0 }, fn_h: if ok { 1 } else { 0 }, backend: Backend.CpuEmu, block_x: bx, block_y: by, block_z: bz, flags: bflags, meta: m0, meta_len: meta_tags.len as! u8 }, ok
    }
    if ctx.backend != Backend.Vulkan { return empty_kernel(ctx.backend), false }
    let pipe = vk_rt::pipe_create(ctx.ctx, gshd)
    if pipe == 0 { return empty_kernel(Backend.Vulkan), false }
    return Kernel { ctx: ctx.ctx, mod_h: pipe, fn_h: pipe, backend: Backend.Vulkan, block_x: bx, block_y: by, block_z: bz, flags: bflags, meta: m0, meta_len: meta_tags.len as! u8 }, true
}

pure fn bundle_is_pure_elementwise(bundle: const u8[:]) -> bool {
    if bundle.len < 44 || bundle[0] != 'G' || bundle[1] != 'B' || bundle[2] != 'D' || bundle[3] != 'L' { return false }
    return (bundle[6] & BUNDLE_FLAG_PURE_ELEMENTWISE) != 0
}

// Unified portable kernel loader for `gpu_bundle(fn)` (`GBDL` v1): dispatches cleanly to CUDA PTX,
// Vulkan SPIR-V (`GSHD`), or `Backend.CpuEmu` from one single embedded blob!
trusted fn load_bundle(ctx: const DeviceContext&, bundle: const u8[:], entry: const u8[:]) -> linear Kernel, bool {
    if bundle.len < 44 || bundle[0] != 'G' || bundle[1] != 'B' || bundle[2] != 'D' || bundle[3] != 'L' {
        return empty_kernel(ctx.backend), false
    }
    let ver = binary::u16le(bundle, 4)
    if ver != 1 { return empty_kernel(ctx.backend), false }
    let bflags   = bundle[6]
    let bx       = binary::u32le(bundle, 8)
    let by       = binary::u32le(bundle, 12)
    let bz       = binary::u32le(bundle, 16)
    let ptx_off  = binary::u32le(bundle, 20) as i64
    let ptx_len  = binary::u32le(bundle, 24) as i64
    let gshd_off = binary::u32le(bundle, 28) as i64
    let gshd_len = binary::u32le(bundle, 32) as i64
    let meta_off = binary::u32le(bundle, 36) as i64
    let meta_len = binary::u32le(bundle, 40) as i64
    if ptx_off < 0 || ptx_len < 0 || ptx_off + ptx_len > bundle.len ||
       gshd_off < 0 || gshd_len < 0 || gshd_off + gshd_len > bundle.len ||
       meta_off < 0 || meta_len < 0 || meta_off + meta_len > bundle.len {
        return empty_kernel(ctx.backend), false
    }
    if ctx.backend == Backend.Vulkan {
        if gshd_len == 0 { return empty_kernel(Backend.Vulkan), false }
        return load_spirv(ctx, bundle[gshd_off..gshd_off + gshd_len], bundle[meta_off..meta_off + meta_len], bflags)
    }
    if ptx_len == 0 { return empty_kernel(ctx.backend), false }
    return load_ptx(ctx, bundle[ptx_off..ptx_off + ptx_len], entry, bx, by, bz, bflags)
}

pure fn kernel_valid(k: const Kernel&) -> bool = k.fn_h != 0
pure fn kernel_is_pure_elementwise(k: const Kernel&) -> bool = (k.flags & BUNDLE_FLAG_PURE_ELEMENTWISE) != 0

// Axiom A1 zero-copy read-only GPU pin over immutable `SharedPage<T>`:
// Retains the SharedPage refcount and maps it directly into GPU address space via
// `VK_EXT_external_memory_host` (Vulkan) or `cuMemHostRegister` (CUDA), falling back to a safe copy.
trusted fn share_ro<T>(ctx: const DeviceContext&, page: const SharedPage<T>&) -> linear GpuSharedRo<T>, bool {
    let n = shared_len(page)
    let nb = shared_bytes(page)
    let hptr = shared_ptr(page)
    if ctx.ctx == 0 || n <= 0 || nb <= 0 || hptr == 0 {
        return GpuSharedRo<T> { ctx: 0, dptr: 0, host_ptr: 0, page_h: 0, len: 0, bytes: 0, zero_copy: false, owned_buf: false, emu_id: -1, backend: ctx.backend }, false
    }
    let ph = shared_into_raw<T>(shared_clone(page))
    if ph == 0 {
        return GpuSharedRo<T> { ctx: 0, dptr: 0, host_ptr: 0, page_h: 0, len: 0, bytes: 0, zero_copy: false, owned_buf: false, emu_id: -1, backend: ctx.backend }, false
    }
    if ctx.backend == Backend.CpuEmu {
        let eid, ep = emu_alloc_bytes(nb)
        if eid < 0 {
            shared_page_release_raw(ph)
            return GpuSharedRo<T> { ctx: 0, dptr: 0, host_ptr: 0, page_h: 0, len: 0, bytes: 0, zero_copy: false, owned_buf: false, emu_id: -1, backend: Backend.CpuEmu }, false
        }
        var tmp: u8[>..] = []
        tmp.resize(nb, 0)
        assert(shared_read_bytes(page, 0, tmp[..]))
        emu_write_raw(eid, 0, tmp[..])
        return GpuSharedRo<T> { ctx: ctx.ctx, dptr: ep, host_ptr: hptr, page_h: ph, len: n, bytes: nb, zero_copy: false, owned_buf: false, emu_id: eid, backend: Backend.CpuEmu }, true
    }
    if ctx.backend == Backend.Vulkan {
        let imp = vk_rt::import_host_ro(ctx.ctx, hptr, nb)
        if imp != 0 {
            return GpuSharedRo<T> { ctx: ctx.ctx, dptr: imp, host_ptr: hptr, page_h: ph, len: n, bytes: nb, zero_copy: true, owned_buf: true, emu_id: -1, backend: Backend.Vulkan }, true
        }
        // Portable fallback when VK_EXT_external_memory_host is not advertised on this driver.
        let vp = vk_rt::alloc(ctx.ctx, nb, 1)
        if vp == 0 {
            shared_page_release_raw(ph)
            return GpuSharedRo<T> { ctx: 0, dptr: 0, host_ptr: 0, page_h: 0, len: 0, bytes: 0, zero_copy: false, owned_buf: false, emu_id: -1, backend: Backend.Vulkan }, false
        }
        var tmp: u8[>..] = []
        tmp.resize(nb, 0)
        assert(shared_read_bytes(page, 0, tmp[..]))
        assert(vk_rt::upload_bytes(ctx.ctx, vp, 0, tmp[..]) == 0)
        return GpuSharedRo<T> { ctx: ctx.ctx, dptr: vp, host_ptr: hptr, page_h: ph, len: n, bytes: nb, zero_copy: false, owned_buf: true, emu_id: -1, backend: Backend.Vulkan }, true
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let dp = cuda_rt::host_register(hptr, nb)
    if dp != 0 {
        return GpuSharedRo<T> { ctx: ctx.ctx, dptr: dp, host_ptr: hptr, page_h: ph, len: n, bytes: nb, zero_copy: true, owned_buf: false, emu_id: -1, backend: Backend.Cuda }, true
    }
    let fb = cuda_rt::alloc(nb)
    if fb == 0 {
        shared_page_release_raw(ph)
        return GpuSharedRo<T> { ctx: 0, dptr: 0, host_ptr: 0, page_h: 0, len: 0, bytes: 0, zero_copy: false, owned_buf: false, emu_id: -1, backend: Backend.Cuda }, false
    }
    var tmp: u8[>..] = []
    tmp.resize(nb, 0)
    assert(shared_read_bytes(page, 0, tmp[..]))
    let stg = cuda_rt::htod_async_staged(fb, tmp[..], ctx.stream)
    assert(stg != 0 && cuda_rt::stream_sync(ctx.stream) == 0)
    cuda_rt::staging_free(stg)
    return GpuSharedRo<T> { ctx: ctx.ctx, dptr: fb, host_ptr: hptr, page_h: ph, len: n, bytes: nb, zero_copy: false, owned_buf: true, emu_id: -1, backend: Backend.Cuda }, true
}

trusted fn shared_ro_ptr<T>(s: const GpuSharedRo<T>&) -> u64 = s.dptr
trusted fn shared_ro_len<T>(s: const GpuSharedRo<T>&) -> i64 = s.len
trusted fn shared_ro_is_zero_copy<T>(s: const GpuSharedRo<T>&) -> bool = s.zero_copy

trusted fn unshare_ro<T>(s: linear GpuSharedRo<T>) {
    if s.backend == Backend.CpuEmu {
        if s.emu_id >= 0 { emu_free_id(s.emu_id) }
    } else if s.backend == Backend.Vulkan {
        if s.dptr != 0 { vk_rt::free(s.dptr) }
    } else if s.backend == Backend.Cuda && s.dptr != 0 {
        if s.ctx != 0 { let _ = cuda_rt::ctx_bind(s.ctx) }
        if s.owned_buf { cuda_rt::free(s.dptr) }
        else if s.host_ptr != 0 { cuda_rt::host_unregister(s.host_ptr) }
    }
    if s.page_h != 0 { shared_page_release_raw(s.page_h) }
    let _ .= s
}

trusted fn unload(k: linear Kernel) {
    if k.backend == Backend.Vulkan {
        if k.mod_h != 0 { vk_rt::pipe_destroy(k.mod_h) }
    } else if k.backend == Backend.Cuda && k.mod_h != 0 {
        if k.ctx != 0 { let _ = cuda_rt::ctx_bind(k.ctx) }
        cuda_rt::module_unload(k.mod_h)
    }
    let _ .= k
}

trusted fn begin_compute(ctx: const DeviceContext&) -> linear ComputePass {
    assert(ctx.ctx != 0 && ctx.stream != 0)
    if ctx.backend == Backend.CpuEmu {
        return ComputePass { ctx: ctx.ctx, stream: 1, start_ev: 0, end_ev: 0, backend: Backend.CpuEmu }
    }
    if ctx.backend == Backend.Vulkan {
        let vp = vk_rt::pass_begin(ctx.ctx)
        assert(vp != 0)
        return ComputePass { ctx: ctx.ctx, stream: vp, start_ev: 0, end_ev: 0, backend: Backend.Vulkan }
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
    let s = cuda_rt::event_create()
    let e = cuda_rt::event_create()
    assert(s != 0 && e != 0 && cuda_rt::event_record(s, ctx.stream) == 0)
    return ComputePass { ctx: ctx.ctx, stream: ctx.stream, start_ev: s, end_ev: e, backend: Backend.Cuda }
}

trusted fn dispatch_vk(pass: ComputePass&, k: const Kernel&,
                       gx: u32, gy: u32, gz: u32,
                       ro_bufs: const u64[:], rw_bufs: const u64[:], ubo_u32s: const u32[:]) {
    assert(pass.backend == Backend.Vulkan && k.backend == Backend.Vulkan && pass.ctx == k.ctx && k.fn_h != 0)
    assert(vk_rt::pass_dispatch(pass.stream, k.fn_h, gx, gy, gz, ro_bufs, rw_bufs, ubo_u32s) == 0)
}

trusted fn dispatch(pass: ComputePass&, k: const Kernel&,
                    gx: u32, gy: u32, gz: u32,
                    bx: u32, by: u32, bz: u32,
                    smem: u32, args: const u64[:]) {
    assert(pass.backend == k.backend && pass.ctx == k.ctx && k.fn_h != 0)
    // Validate compiled workgroup dimensions whenever known (from GBDL/GSHD) and enforce 1D grid guard.
    if k.block_x > 0 {
        assert(bx == k.block_x && by == k.block_y && bz == k.block_z)
    }
    if by == 1 && bz == 1 && (k.block_y <= 1 && k.block_z <= 1) {
        assert(gy == 1 && gz == 1)
    }
    if pass.backend == Backend.CpuEmu {
        assert(gx > 0 && gy > 0 && gz > 0 && bx > 0 && by > 0 && bz > 0)
        return
    }
    if pass.backend == Backend.Vulkan {
        // Demux flat PTX-order `args` into Vulkan Set 0 (RO SSBO), Set 1 (RW SSBO), Set 2 (UBO u32s)
        // using the `GBDL` param-tag descriptor stored in `k.meta[0..k.meta_len]`.
        var ro_bufs: u64[64] = [0; 64]
        var rw_bufs: u64[64] = [0; 64]
        var ubo_u32: u32[64] = [0; 64]
        var n_ro: i64 = 0
        var n_rw: i64 = 0
        var n_ubo: i64 = 0
        var ai: i64 = 0
        var mi: i64 = 0
        let mlen = k.meta_len as i64
        while mi < mlen {
            let tag = k.meta[mi]
            mi += 1
            if tag == 'S' {
                assert(ai < args.len && n_ubo < 64)
                ubo_u32[n_ubo] = (args[ai] & 0xffffffff) as! u32
                n_ubo += 1
                ai += 1
            } else if tag == 'G' {
                assert(n_ubo < 64)
                ubo_u32[n_ubo] = gx
                n_ubo += 1
            } else if tag == 'r' {
                assert(ai < args.len && n_ro + n_rw < 64)
                ro_bufs[n_ro] = args[ai]
                n_ro += 1
                ai += 1
            } else if tag == 'w' {
                assert(ai < args.len && n_ro + n_rw < 64)
                rw_bufs[n_rw] = args[ai]
                n_rw += 1
                ai += 1
            } else if tag == 'R' {
                assert(ai + 1 < args.len && n_ro + n_rw < 64 && n_ubo < 64)
                ro_bufs[n_ro] = args[ai]
                n_ro += 1
                ubo_u32[n_ubo] = (args[ai + 1] & 0xffffffff) as! u32
                n_ubo += 1
                ai += 2
            } else if tag == 'W' {
                assert(ai + 1 < args.len && n_ro + n_rw < 64 && n_ubo < 64)
                rw_bufs[n_rw] = args[ai]
                n_rw += 1
                ubo_u32[n_ubo] = (args[ai + 1] & 0xffffffff) as! u32
                n_ubo += 1
                ai += 2
            } else if tag == 'A' {
                assert(mi + 1 < mlen)
                let ro_flag = k.meta[mi]
                let ncols = k.meta[mi + 1] as i64
                assert((ro_flag == 0 || ro_flag == 1) && mi + 2 + ncols <= mlen)
                mi += 2 + ncols
                assert(ai + ncols < args.len && n_ubo < 64 && n_ro + n_rw + ncols <= 64)
                for c in 0..ncols {
                    if ro_flag != 0 {
                        ro_bufs[n_ro] = args[ai + c]
                        n_ro += 1
                    } else {
                        rw_bufs[n_rw] = args[ai + c]
                        n_rw += 1
                    }
                }
                ubo_u32[n_ubo] = (args[ai + ncols] & 0xffffffff) as! u32
                n_ubo += 1
                ai += ncols + 1
            } else {
                assert(false) // Unsupported 64-bit scalar tag `'Q'` on Vulkan 32-bit path
            }
        }
        assert(ai == args.len)
        dispatch_vk(pass, k, gx, gy, gz, ro_bufs[0..n_ro], rw_bufs[0..n_rw], ubo_u32[0..n_ubo])
        return
    }
    if pass.ctx != 0 { assert(cuda_rt::ctx_bind(pass.ctx) == 0) }
    let rc = cuda_rt::launch(k.fn_h, gx, gy, gz, bx, by, bz, smem, pass.stream, args)
    assert(rc == 0)
}

trusted fn submit_compute(pass: linear ComputePass) -> linear PendingCompute {
    if pass.backend == Backend.Vulkan {
        assert(vk_rt::pass_submit(pass.stream) == 0)
    } else if pass.backend == Backend.Cuda {
        if pass.ctx != 0 { assert(cuda_rt::ctx_bind(pass.ctx) == 0) }
        assert(cuda_rt::event_record(pass.end_ev, pass.stream) == 0)
    }
    let pc = PendingCompute {
        ctx: pass.ctx, stream: pass.stream, start_ev: pass.start_ev, end_ev: pass.end_ev, backend: pass.backend,
    }
    let _ .= pass
    return pc
}

trusted fn poll_compute(p: const PendingCompute&) -> bool {
    if p.backend == Backend.CpuEmu { return true }
    if p.backend == Backend.Vulkan { return vk_rt::pass_poll(p.stream) == 1 }
    if p.ctx != 0 { let _ = cuda_rt::ctx_bind(p.ctx) }
    return cuda_rt::event_query(p.end_ev) == 1
}

// Recoverable bounded-timeout compute await: returns `DeviceStatus::{Ok, Timeout, DeviceLost}`
// without crashing so `gpu_hybrid` can finish 100% of morsels on CPU AVX2 under GPU TDR.
trusted fn try_await_compute(p: linear PendingCompute, timeout_ms: i64 = 1500) -> DeviceStatus, f32 {
    if atomic_detail::cas_u64(g_fault_inject_timeout, 1, 0) == 1 {
        if p.backend == Backend.Vulkan {
            var ms_buf: f32[1] = [0.0]
            let _ = vk_rt::pass_await_status(p.stream, timeout_ms, ms_buf[..])
        } else if p.backend == Backend.Cuda {
            if p.ctx != 0 { let _ = cuda_rt::ctx_bind(p.ctx) }
            let _ = cuda_rt::event_wait_ms(p.end_ev, timeout_ms)
            cuda_rt::event_destroy(p.start_ev)
            cuda_rt::event_destroy(p.end_ev)
        }
        let _ .= p
        return DeviceStatus.Timeout, 0.0
    }
    if p.backend == Backend.CpuEmu {
        let _ .= p
        return DeviceStatus.Ok, 0.0
    }
    if p.backend == Backend.Vulkan {
        var ms_buf: f32[1] = [0.0]
        let st = vk_rt::pass_await_status(p.stream, timeout_ms, ms_buf[..])
        let _ .= p
        if st == 0 { return DeviceStatus.Ok, ms_buf[0] }
        if st == 1 { return DeviceStatus.Timeout, 0.0 }
        return DeviceStatus.DeviceLost, 0.0
    }
    if p.ctx != 0 {
        if cuda_rt::ctx_bind(p.ctx) != 0 {
            let _ .= p
            return DeviceStatus.DeviceLost, 0.0
        }
    }
    let st = cuda_rt::event_wait_ms(p.end_ev, timeout_ms)
    let ms = if st == 0 { cuda_rt::event_elapsed(p.start_ev, p.end_ev) } else { 0.0 }
    // cuEventDestroy_v2 defers resource reclamation cleanly if event is still pending.
    cuda_rt::event_destroy(p.start_ev)
    cuda_rt::event_destroy(p.end_ev)
    let _ .= p
    if st == 0 { return DeviceStatus.Ok, ms }
    if st == 1 { return DeviceStatus.Timeout, 0.0 }
    return DeviceStatus.DeviceLost, 0.0
}

trusted fn await_compute(p: linear PendingCompute) -> Synced, f32 {
    let st, ms = try_await_compute(p, 1500)
    assert(st == DeviceStatus.Ok && ms >= 0.0)
    return Synced {}, ms
}

// Kernel occupancy & Perfetto `pid="GPU"` trace bridge (Track 37C-GPU).
trusted fn kernel_regs(k: const Kernel&) -> i32 {
    if k.backend == Backend.Cuda && k.fn_h != 0 {
        if k.ctx != 0 { let _ = cuda_rt::ctx_bind(k.ctx) }
        return cuda_rt::func_attr(k.fn_h, cuda_rt::FUNC_ATTR_NUM_REGS)
    }
    return 0
}

fn record_trace_span(log: trace_ir::TraceLog&, backend_label: const u8[:], kernel_name: const u8[:],
                     start_ns: u64, gpu_ms: f32, host_overhead_us: f64, bytes_moved: i64, regs: i32 = 0) {
    let dur_ns: u64 = if gpu_ms > 0.0 && gpu_ms < 1e12 { (gpu_ms * 1000000.0) as! u64 } else { 1000 }
    let lbl = str(kernel_name, " gpu_ms=", gpu_ms, " ovh_us=", host_overhead_us,
                  " bytes=", bytes_moved, " regs=", regs)
    trace_ir::record(log, start_ns, bytes_moved as! u64, 0, 0, trace_ir::EventKind.Call,
                     backend_label, "GPU", lbl[..], 0, 0, 0, dur_ns)
}

fn pass_barriers_emitted(pass: const ComputePass&) -> i32 {
    if pass.backend == Backend.Vulkan { return vk_rt::pass_barriers(pass.stream) }
    return 0
}

trusted fn end_compute(pass: linear ComputePass) -> Synced, f32 {
    return await_compute(submit_compute(pass))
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
        return emu_read_u32_by_ptr(dptr, fallback)
    }
    var out_val: u32[1] = [fallback]
    if ctx.backend == Backend.Vulkan {
        assert(vk_rt::download_u32(ctx.ctx, dptr, out_val[..]) == 0)
        return out_val[0]
    }
    assert(cuda_rt::ctx_bind(ctx.ctx) == 0)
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
    assert(ctx.backend == buf.backend && ctx.ctx == buf.ctx &&
           ctx.backend == tmp_a.backend && ctx.ctx == tmp_a.ctx &&
           ctx.backend == tmp_b.backend && ctx.ctx == tmp_b.ctx &&
           ctx.backend == k.backend && ctx.ctx == k.ctx)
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
    assert(ctx.backend == buf.backend && ctx.ctx == buf.ctx && ctx.backend == k.backend && ctx.ctx == k.ctx)
    let v, s = reduce_raw_u32(ctx, k, buf.dptr, buf.len, identity, block_x)
    return v, s
}

trusted fn reduce_i32(ctx: const DeviceContext&, k: const Kernel&,
                      buf: const GpuBuf<i32>&, identity: i32, block_x: u32 = 256) -> i32, Synced {
    assert(ctx.backend == buf.backend && ctx.ctx == buf.ctx && ctx.backend == k.backend && ctx.ctx == k.ctx)
    let v, s = reduce_raw_u32(ctx, k, buf.dptr, buf.len, identity as u32, block_x)
    return v as i32, s
}
