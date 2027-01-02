// Shared Portable Procedural Graphics, SDF & Multi-Pass Compute Host Package (`packages/gfork_gfx/`)
// Emerged across `examples/games_pilot/` (SECTOR-09 PBR) and `examples/forky_goose/` (Anime Summer).
// All `math_sdf.goose` helpers are `pure inline fn` callable directly from `#gpu::kernel` (SPIR-V + PTX).
namespace gfork_gfx;

import gpu, math_sdf, oklab, shinkai_w2, shinkai_w2_assets, water_sim, sculpt_clay;

const PACKAGE_VERSION: const u8[:] = "0.1.0";

// Unified Multi-GPU Discovery & Vulkan-First Device Opener (folded from `gpu_host.goose`).
fn probe_gpus(has_cuda: bool&, has_igpu: bool&, igpu_idx: i64&) {
    has_cuda = gpu::device_count_for(gpu::Backend.Cuda) > 0;
    has_igpu = false;
    igpu_idx = -1;
    let vk_n = gpu::device_count_for(gpu::Backend.Vulkan);
    for i in 0..vk_n {
        let di = i as! i32;
        if !gpu::is_software_device(gpu::Backend.Vulkan, di) {
            let nm = gpu::device_name_for(gpu::Backend.Vulkan, di);
            if gpu::gpu_has_ci_sub(nm[..], "intel") || gpu::gpu_has_ci_sub(nm[..], "uhd") || gpu::gpu_has_ci_sub(nm[..], "radeon(tm) graphics") {
                has_igpu = true;
                igpu_idx = i;
                break;
            }
        }
    }
}

fn open_best_gpu(use_igpu: bool, has_igpu: bool, igpu_idx: i64, use_cuda: bool) -> linear gpu::DeviceContext, bool {
    if use_igpu && has_igpu && igpu_idx >= 0 { return gpu::open_backend(igpu_idx as! i32, gpu::Backend.Vulkan); }
    if use_cuda { return gpu::open_backend(0, gpu::Backend.Cuda); }
    let vk, ok_vk = gpu::open_backend(0, gpu::Backend.Vulkan);
    if ok_vk { return vk, true; }
    gpu::close(vk);
    return gpu::open_best();
}

fn open_vulkan_or_best() -> linear gpu::DeviceContext, bool {
    return open_best_gpu(false, false, -1, false);
}
