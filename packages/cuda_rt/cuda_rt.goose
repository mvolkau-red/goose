// Zero-SDK CUDA Driver API bindings (runtime LoadLibrary/dlopen of nvcuda.dll / libcuda.so.1).
namespace cuda_rt;

const ATTR_MAX_THREADS_PER_BLOCK: i32 = 1;
const ATTR_MAX_SMEM_PER_BLOCK: i32 = 8;
const ATTR_MULTIPROCESSOR_COUNT: i32 = 16;
const ATTR_INTEGRATED: i32 = 18;
const ATTR_CAN_MAP_HOST_MEMORY: i32 = 19;
const ATTR_UNIFIED_ADDRESSING: i32 = 41;
const ATTR_CC_MAJOR: i32 = 75;
const ATTR_CC_MINOR: i32 = 76;
const ATTR_MANAGED_MEMORY: i32 = 83;
const ATTR_PAGEABLE_MEMORY_ACCESS: i32 = 88;
const ATTR_CONCURRENT_MANAGED_ACCESS: i32 = 89;
const ATTR_DIRECT_MANAGED_MEM_ACCESS_FROM_HOST: i32 = 101;

const FUNC_ATTR_MAX_THREADS_PER_BLOCK: i32 = 0;
const FUNC_ATTR_SHARED_SIZE_BYTES: i32 = 1;
const FUNC_ATTR_NUM_REGS: i32 = 4;

extern fn available() -> i64 = "goose_cuda_available";
extern fn last_error(out: u8[>..]&) = "goose_cuda_last_error";
extern fn device_name(dev_idx: i32, out: u8[>..]&) -> i64 = "goose_cuda_device_name";
extern fn device_attr(dev_idx: i32, attr: i32) -> i32 = "goose_cuda_device_attr";

extern fn ctx_open(dev_idx: i32) -> u64 = "goose_cuda_ctx_open";
extern fn ctx_bind(ctx: u64) -> i32 = "goose_cuda_ctx_bind";
extern fn ctx_close(dev_idx: i32, ctx: u64) = "goose_cuda_ctx_close";
extern fn staging_pool_bytes() -> i64 = "goose_cuda_staging_pool_bytes";

extern fn stream_create() -> u64 = "goose_cuda_stream_create";
extern fn stream_sync(stream: u64) -> i32 = "goose_cuda_stream_sync";
extern fn stream_destroy(stream: u64) = "goose_cuda_stream_destroy";
extern fn stream_wait_event(stream: u64, ev: u64) -> i32 = "goose_cuda_stream_wait_event";
extern fn dtod_async(dst_dptr: u64, src_dptr: u64, nbytes: i64, stream: u64) -> i32 = "goose_cuda_dtod_async";
extern fn can_access_peer(dev_a: i32, dev_b: i32) -> i32 = "goose_cuda_can_access_peer";
extern fn enable_peer_access(peer_ctx: u64) -> i32 = "goose_cuda_enable_peer_access";
extern fn peer_copy_async(dst_dptr: u64, dst_ctx: u64, src_dptr: u64, src_ctx: u64, nbytes: i64, stream: u64) -> i32 = "goose_cuda_peer_copy_async";

extern fn event_create() -> u64 = "goose_cuda_event_create";
extern fn event_record(ev: u64, stream: u64) -> i32 = "goose_cuda_event_record";
extern fn event_sync(ev: u64) -> i32 = "goose_cuda_event_sync";
extern fn event_query(ev: u64) -> i32 = "goose_cuda_event_query";
extern fn event_wait_ms(ev: u64, timeout_ms: i64) -> i32 = "goose_cuda_event_wait_ms";
extern fn event_elapsed(start_ev: u64, end_ev: u64) -> f32 = "goose_cuda_event_elapsed";
extern fn event_destroy(ev: u64) = "goose_cuda_event_destroy";

extern fn alloc(nbytes: i64) -> u64 = "goose_cuda_alloc";
extern fn alloc_managed(nbytes: i64) -> u64 = "goose_cuda_alloc_managed";
extern fn managed_read(dptr: u64, off: i64, dst: u8[:]) -> i32 = "goose_cuda_managed_read";
extern fn managed_read_u32(dptr: u64, dst: u32[:]) -> i32 = "goose_cuda_managed_read_u32";
extern fn managed_read_f32(dptr: u64, dst: f32[:]) -> i32 = "goose_cuda_managed_read_f32";
extern fn managed_write(dptr: u64, off: i64, src: const u8[:]) -> i32 = "goose_cuda_managed_write";
extern fn host_register(host_ptr: u64, nbytes: i64) -> u64 = "goose_cuda_host_register";
extern fn host_unregister(host_ptr: u64) = "goose_cuda_host_unregister";
extern fn func_attr(fn_h: u64, attr: i32) -> i32 = "goose_cuda_func_attr";
extern fn free(dptr: u64) = "goose_cuda_free";
extern fn memset_u32(dptr: u64, val: u32, count: i64, stream: u64) -> i32 = "goose_cuda_memset_u32";

extern fn htod_async_staged(dptr: u64, src: const u8[:], stream: u64) -> u64 = "goose_cuda_htod_async_staged";
extern fn dtoh_async_staged(dptr: u64, nbytes: i64, stream: u64) -> u64 = "goose_cuda_dtoh_async_staged";
extern fn staging_free(stage: u64) = "goose_cuda_staging_free";
extern fn staging_read_bytes(stage: u64, off: i64, dst: u8[:]) -> i32 = "goose_cuda_staging_read_bytes";
extern fn staging_read_u32(stage: u64, dst: u32[:]) -> i32 = "goose_cuda_staging_read_u32";
extern fn staging_read_f32(stage: u64, dst: f32[:]) -> i32 = "goose_cuda_staging_read_f32";
extern fn staging_write_bytes(stage: u64, off: i64, src: const u8[:]) -> i32 = "goose_cuda_staging_write_bytes";
extern fn staging_htod_async(dptr: u64, stage: u64, nbytes: i64, stream: u64) -> i32 = "goose_cuda_staging_htod_async";
extern fn staging_finish_image(stage: u64, nbytes: i64, out: u8[>..]&) = "goose_cuda_staging_finish_image";
extern fn staging_finish_f32(stage: u64, nbytes: i64, dst: f32[:]) -> i32 = "goose_cuda_staging_finish_f32";
extern fn staging_finish_u32(stage: u64, nbytes: i64, dst: u32[:]) -> i32 = "goose_cuda_staging_finish_u32";
extern fn staging_finish_i32(stage: u64, nbytes: i64, dst: i32[:]) -> i32 = "goose_cuda_staging_finish_i32";
extern fn staging_finish_u64(stage: u64, nbytes: i64, dst: u64[:]) -> i32 = "goose_cuda_staging_finish_u64";
extern fn dtoh_sync_u32(dptr: u64, dst: u32[:], stream: u64) -> i32 = "goose_cuda_dtoh_sync_u32";

extern fn module_load_ptx(ptx: const u8[:]) -> u64 = "goose_cuda_module_load_ptx";
extern fn driver_version() -> i32 = "goose_cuda_driver_version";
extern fn ptx_to_cubin(ptx: const u8[:], out: u8[>..]&) -> i64 = "goose_cuda_ptx_to_cubin";
extern fn module_load_cubin(cubin: const u8[:]) -> u64 = "goose_cuda_module_load_cubin";
extern fn module_unload(mod_h: u64) = "goose_cuda_module_unload";
extern fn module_get_fn(mod_h: u64, name: const u8[:]) -> u64 = "goose_cuda_module_get_fn";
extern fn launch(fn_h: u64,
                 gx: u32, gy: u32, gz: u32,
                 bx: u32, by: u32, bz: u32,
                 smem_bytes: u32, stream: u64,
                 args: const u64[:]) -> i32 = "goose_cuda_launch";
