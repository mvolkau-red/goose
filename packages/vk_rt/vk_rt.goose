// Zero-SDK Vulkan 1.1+ Compute API bindings (no Vulkan SDK headers or link libs required).
namespace vk_rt;

const DEV_INTEGRATED: i32 = 1;
const DEV_DISCRETE: i32 = 2;
const DEV_VIRTUAL: i32 = 3;
const DEV_CPU: i32 = 4;

const TIER_DISCRETE: i32 = 0;
const TIER_UNIFIED_ZEROCOPY: i32 = 1;
const TIER_UNIFIED_COHERENT: i32 = 2;

extern fn available() -> i64 = "goose_vk_available";
extern fn last_error(out: u8[>..]&) = "goose_vk_last_error";
extern fn device_name(dev_idx: i32, out: u8[>..]&) -> i64 = "goose_vk_device_name";
extern fn device_type(dev_idx: i32) -> i32 = "goose_vk_device_type";
extern fn device_memory_tier(dev_idx: i32) -> i32 = "goose_vk_device_memory_tier";

extern fn ctx_open(dev_idx: i32) -> u64 = "goose_vk_ctx_open";
extern fn ctx_close(ctx: u64) = "goose_vk_ctx_close";
extern fn ctx_memory_tier(ctx: u64) -> i32 = "goose_vk_ctx_memory_tier";
extern fn ctx_has_atomic_int64(ctx: u64) -> i32 = "goose_vk_ctx_has_atomic_int64";
extern fn ctx_has_transfer_queue(ctx: u64) -> i32 = "goose_vk_ctx_has_transfer_queue";
extern fn ctx_sync(ctx: u64) -> i32 = "goose_vk_ctx_sync";
extern fn xfer_sync(ctx: u64) -> i32 = "goose_vk_xfer_sync";
extern fn upload_bytes_async(ctx: u64, buf: u64, off: i64, src: const u8[:]) -> i32 = "goose_vk_upload_bytes_async";
extern fn set_timeout_ms(ms: i64) = "goose_vk_set_timeout_ms";

extern fn alloc(ctx: u64, nbytes: i64, shared: i32) -> u64 = "goose_vk_alloc";
extern fn import_host_ro(ctx: u64, host_ptr: u64, nbytes: i64) -> u64 = "goose_vk_import_host_ro";
extern fn free(buf: u64) = "goose_vk_free";
extern fn buf_is_mapped(buf: u64) -> i32 = "goose_vk_buf_is_mapped";
extern fn memset_u32(ctx: u64, buf: u64, val: u32, count: i64) -> i32 = "goose_vk_memset_u32";

extern fn upload_bytes(ctx: u64, buf: u64, off: i64, src: const u8[:]) -> i32 = "goose_vk_upload_bytes";
extern fn download_bytes(ctx: u64, buf: u64, off: i64, dst: u8[:]) -> i32 = "goose_vk_download_bytes";
extern fn download_image(ctx: u64, buf: u64, nbytes: i64, out: u8[>..]&) -> i32 = "goose_vk_download_image";
extern fn download_f32(ctx: u64, buf: u64, dst: f32[:]) -> i32 = "goose_vk_download_f32";
extern fn download_u32(ctx: u64, buf: u64, dst: u32[:]) -> i32 = "goose_vk_download_u32";
extern fn download_i32(ctx: u64, buf: u64, dst: i32[:]) -> i32 = "goose_vk_download_i32";
extern fn download_u64(ctx: u64, buf: u64, dst: u64[:]) -> i32 = "goose_vk_download_u64";
extern fn dtoh_async(ctx: u64, buf: u64, nbytes: i64) -> u64 = "goose_vk_dtoh_async";
extern fn dtoh_await_image(req: u64, out: u8[>..]&) -> i32 = "goose_vk_dtoh_await_image";
extern fn dtoh_await_f32(req: u64, dst: f32[:]) -> i32 = "goose_vk_dtoh_await_f32";
extern fn dtoh_await_u32(req: u64, dst: u32[:]) -> i32 = "goose_vk_dtoh_await_u32";
extern fn dtoh_await_i32(req: u64, dst: i32[:]) -> i32 = "goose_vk_dtoh_await_i32";
extern fn dtoh_await_u64(req: u64, dst: u64[:]) -> i32 = "goose_vk_dtoh_await_u64";
extern fn host_invalidate(buf: u64) -> i32 = "goose_vk_host_invalidate";
extern fn host_flush(buf: u64) -> i32 = "goose_vk_host_flush";

extern fn pipe_create(ctx: u64, gshd: const u8[:]) -> u64 = "goose_vk_pipe_create";
extern fn pipe_destroy(pipe: u64) = "goose_vk_pipe_destroy";

extern fn pass_begin(ctx: u64) -> u64 = "goose_vk_pass_begin";
extern fn pass_fill_u32(pass: u64, buf: u64, val: u32, count: i64) -> i32 = "goose_vk_pass_fill_u32";
extern fn pass_dispatch(pass: u64, pipe: u64,
                        gx: u32, gy: u32, gz: u32,
                        ro_bufs: const u64[:],
                        rw_bufs: const u64[:],
                        ubo_u32s: const u32[:]) -> i32 = "goose_vk_pass_dispatch";
extern fn pass_barriers(pass: u64) -> i32 = "goose_vk_pass_barriers";
extern fn pass_submit(pass: u64) -> i32 = "goose_vk_pass_submit";
extern fn pass_poll(pass: u64) -> i32 = "goose_vk_pass_poll";
extern fn pass_await(pass: u64) -> f32 = "goose_vk_pass_await";
extern fn pass_await_status(pass: u64, timeout_ms: i64, out_ms: f32[:]) -> i32 = "goose_vk_pass_await_status";
