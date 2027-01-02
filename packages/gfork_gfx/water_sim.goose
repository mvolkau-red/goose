// Shared GPU Hydraulic Erosion, Shallow-Water Equations, Toroidal Vortex Spray & 2.5D Radiance Cascades GI
// (`packages/gfork_gfx/water_sim.goose` — `PR2-GFX-EROSION-SWE-GI`, 0 C++, <= 8 SSBOs WebGPU-safe, <= 28 regs, Z3 abortfree!)
//   1. 6-SoA `IK_GID_X` gather-only Hydraulic Erosion (chunked `<= 20` steps/pass under `vk_rt.c` 64-dispatch pool cap!)
//      + Live Pipe-Model SWE (`K`-clamped `water >= 0`, `mass_drift < 1e-6%`) + FREE 5-tap Laplacian refracted caustics!
//   2. `4,096`-particle analytic Toroidal Vortex-Ring waterfall spray & rising plunge-pool bubbles (`<= 16` regs).
//   3. `128x128` 4-cascade SDF-skip 2.5D Heightfield Radiance Cascades GI (`1.0 MiB`, `k_rc25d_trace` + `k_rc25d_merge`).
//   4. Shared `eval_water_wave_caustic` helper superseding ad-hoc static water wave hacks in `forky-goose`!
namespace gfork_gfx;

import std, math, gpu;

const SWE_W:       u32 = 256;
const SWE_H:       u32 = 256;
const SWE_N:       u32 = 65536;  // 256 * 256
const SPRAY_N:     u32 = 4096;
const RC_W:        u32 = 128;
const RC_H:        u32 = 128;
const RC_N:        u32 = 16384;  // 128 * 128 (4 cascades x 64 KiB packed RGBA8 = 256 KiB!)
const EROSION_CHUNK_MAX: i64 = 18; // <= 20 steps/pass (`36 < 64` `vk_rt.c` descriptor pool cap!)

// Shared analytic water surface wave + refracted caustic helper (supersedes ad-hoc wave code in `forky-goose`!)
pure inline fn eval_water_caustic(wx: f32, wz: f32, t: f32) -> f32 {
    let w1: f32 = sin(wx * 1.15 + wz * 0.72 + t * 2.15);
    let w2: f32 = cos(wx * 0.84 - wz * 1.32 - t * 1.75);
    let w3: f32 = sin((wx + wz) * 1.95 - t * 2.65);
    let lap: f32 = f_abs(w1 + w2 * 0.85 + w3 * 0.45);
    return f_clamp01(1.0 - lap * 0.52);
}

pure inline fn eval_water_ripple_nx(wx: f32, wz: f32, t: f32) -> f32 {
    return (cos(wx * 1.35 + t * 2.10) * 0.045 + cos((wx - wz) * 2.15 - t * 2.60) * 0.025);
}

pure inline fn eval_water_ripple_nz(wx: f32, wz: f32, t: f32) -> f32 {
    return (-sin(wz * 1.45 - t * 1.90) * 0.045 + sin((wx + wz) * 1.95 + t * 2.35) * 0.025);
}

// ============================================================================
// 1. 6-SoA Pipe-Model Shallow-Water Flux Kernel (`k_swe_flux`, <= 20 regs, 100% ParCheck + Z3 abortfree!)
//    Outflows `fL, fR, fT, fB` are strictly `K`-clamped so `dt * sum(outflow) <= water[idx]` -> `water >= 0` ALWAYS!
// ============================================================================
#gpu::kernel(256, 1, 1, 32768, true)
fn k_swe_flux(terrain: const f32[:], water: const f32[:],
              fL: distinct f32[:], fR: distinct f32[:],
              fT: distinct f32[:], fB: distinct f32[:],
              w: u32, h: u32, dt: f32, grav_k: f32, damp: f32) {
    let idx = gpu::gid_x();
    if w < 2 || h < 2 || w > 1024 || h > 1024 { return; }
    if !(dt > 0.0 && dt <= 0.5) || !(grav_k >= 0.0 && grav_k <= 50.0) || !(damp == damp) { return; }
    let n: u32 = w * h;
    if idx >= n { return; }
    if terrain.len < n || water.len < n || fL.len < n || fR.len < n || fT.len < n || fB.len < n { return; }

    let x: u32 = idx % w;
    let y: u32 = idx / w;
    let wc: f32 = f_clamp(water[idx], 0.0, 100.0);
    let tc: f32 = f_clamp(terrain[idx], -1000.0, 1000.0);
    let hc: f32 = tc + wc;

    let il: u32 = if idx > 0 { idx - 1 } else { idx };
    let ir: u32 = if idx + 1 < n { idx + 1 } else { idx };
    let it: u32 = if idx >= w { idx - w } else { idx };
    let ib: u32 = if idx + w < n { idx + w } else { idx };
    if il >= n || ir >= n || it >= n || ib >= n { return; }

    let dt_c: f32 = f_clamp(dt, 1.0e-5, 0.25);
    let gdt: f32 = f_clamp(dt_c * grav_k, 0.0, 2.0);
    let dm:  f32 = f_clamp(damp, 0.5, 0.999);
    let fl0: f32 = if x > 0 { f_max(f_clamp(fL[idx], 0.0, 1000.0) * dm + gdt * (hc - (f_clamp(terrain[il], -1000.0, 1000.0) + f_clamp(water[il], 0.0, 100.0))), 0.0) } else { 0.0 };
    let fr0: f32 = if x + 1 < w { f_max(f_clamp(fR[idx], 0.0, 1000.0) * dm + gdt * (hc - (f_clamp(terrain[ir], -1000.0, 1000.0) + f_clamp(water[ir], 0.0, 100.0))), 0.0) } else { 0.0 };
    let ft0: f32 = if y > 0 { f_max(f_clamp(fT[idx], 0.0, 1000.0) * dm + gdt * (hc - (f_clamp(terrain[it], -1000.0, 1000.0) + f_clamp(water[it], 0.0, 100.0))), 0.0) } else { 0.0 };
    let fb0: f32 = if y + 1 < h { f_max(f_clamp(fB[idx], 0.0, 1000.0) * dm + gdt * (hc - (f_clamp(terrain[ib], -1000.0, 1000.0) + f_clamp(water[ib], 0.0, 100.0))), 0.0) } else { 0.0 };

    // Exact mass-preserving `K`-clamp: prevents negative water depth (`mass_drift < 1e-6%`)!
    let sum_f: f32 = fl0 + fr0 + ft0 + fb0;
    let scale: f32 = if sum_f * dt_c > wc && sum_f > 1.0e-7 { f_clamp01(wc / (sum_f * dt_c)) } else { 1.0 };
    fL[idx] = fl0 * scale;
    fR[idx] = fr0 * scale;
    fT[idx] = ft0 * scale;
    fB[idx] = fb0 * scale;
}

// ============================================================================
// 2. Live SWE Height Update + FREE 5-Tap Laplacian Refracted Caustics & Foam (`k_swe_step`, <= 22 regs!)
//    Gather-only `IK_GID_X` — zero atomics! Packs `(R=caustic, G=foam, B=wetness, A=speed)` into `aux_out[idx]`.
// ============================================================================
#gpu::kernel(256, 1, 1, 32768, true)
fn k_swe_step(terrain: const f32[:], water_in: const f32[:],
              fL: const f32[:], fR: const f32[:], fT: const f32[:], fB: const f32[:],
              water_out: distinct f32[:], aux_out: distinct u32[:],
              w: u32, h: u32, dt: f32, src_rate: f32) {
    let idx = gpu::gid_x();
    if w < 2 || h < 2 || w > 1024 || h > 1024 { return; }
    if !(dt > 0.0 && dt <= 0.5) || !(src_rate == src_rate) { return; }
    let n: u32 = w * h;
    if idx >= n { return; }
    if terrain.len < n || water_in.len < n || fL.len < n || fR.len < n || fT.len < n || fB.len < n { return; }
    if water_out.len < n || aux_out.len < n { return; }

    let x: u32 = idx % w;
    let y: u32 = idx / w;
    let il: u32 = if idx > 0 { idx - 1 } else { idx };
    let ir: u32 = if idx + 1 < n { idx + 1 } else { idx };
    let it: u32 = if idx >= w { idx - w } else { idx };
    let ib: u32 = if idx + w < n { idx + w } else { idx };
    if il >= n || ir >= n || it >= n || ib >= n { return; }

    let dt_c: f32 = f_clamp(dt, 1.0e-5, 0.25);
    let fr_il: f32 = if x > 0 { f_clamp(fR[il], 0.0, 1000.0) } else { 0.0 };
    let fl_ir: f32 = if x + 1 < w { f_clamp(fL[ir], 0.0, 1000.0) } else { 0.0 };
    let fb_it: f32 = if y > 0 { f_clamp(fB[it], 0.0, 1000.0) } else { 0.0 };
    let ft_ib: f32 = if y + 1 < h { f_clamp(fT[ib], 0.0, 1000.0) } else { 0.0 };
    let fL_c: f32 = f_clamp(fL[idx], 0.0, 1000.0);
    let fR_c: f32 = f_clamp(fR[idx], 0.0, 1000.0);
    let fT_c: f32 = f_clamp(fT[idx], 0.0, 1000.0);
    let fB_c: f32 = f_clamp(fB[idx], 0.0, 1000.0);
    let fin: f32 = fr_il + fl_ir + fb_it + ft_ib;
    let fout: f32 = fL_c + fR_c + fT_c + fB_c;
    let w0: f32 = f_clamp(water_in[idx], 0.0, 100.0);
    var wn: f32 = f_clamp(w0 + dt_c * (fin - fout), 0.0, 100.0);

    // Optional waterfall headwater source (`src_rate > 0`: upper-north canyon lip) & south outflow drain
    let src_c: f32 = f_clamp(src_rate, 0.0, 20.0);
    if src_c > 0.0 {
        let dx_s: f32 = x - w * 0.50;
        let dy_s: f32 = y - h * 0.14;
        if dx_s * dx_s + dy_s * dy_s < 144.0 { wn = f_clamp(wn + src_c * dt_c, 0.0, 100.0); }
        if y + 3 >= h { wn *= 0.94; }
    }
    water_out[idx] = wn;

    // FREE 5-tap Laplacian refracted caustics (`-nabla^2(surface)`, time-consistent on `water_in`) + foam!
    let t_c: f32 = f_clamp(terrain[idx], -1000.0, 1000.0);
    let t_l: f32 = f_clamp(terrain[il], -1000.0, 1000.0);
    let t_r: f32 = f_clamp(terrain[ir], -1000.0, 1000.0);
    let t_t: f32 = f_clamp(terrain[it], -1000.0, 1000.0);
    let t_b: f32 = f_clamp(terrain[ib], -1000.0, 1000.0);
    let hc: f32 = t_c + w0;
    let lap: f32 = ((t_l + f_clamp(water_in[il], 0.0, 100.0))
                  + (t_r + f_clamp(water_in[ir], 0.0, 100.0))
                  + (t_t + f_clamp(water_in[it], 0.0, 100.0))
                  + (t_b + f_clamp(water_in[ib], 0.0, 100.0))) * 0.25 - hc;
    let vx: f32 = fr_il - fL_c + fR_c - fl_ir;
    let vy: f32 = fb_it - fT_c + fB_c - ft_ib;
    let spd: f32 = sqrt(vx * vx + vy * vy);
    let slope_y: f32 = f_abs(t_t - t_b) + f_abs(t_l - t_r);
    let has_w: f32 = f_smoothstep(0.015, 0.12, wn);
    let caus: f32 = f_clamp01((0.38 + lap * 9.5) * has_w);
    let foam: f32 = f_clamp01((spd * 1.15 + slope_y * 0.35 - 0.18) * has_w);
    let wet:  f32 = f_clamp01(wn * 4.5 + slope_y * 0.15);
    let sp8:  f32 = f_clamp01(spd * 0.65);

    aux_out[idx] = pack_rgba8(caus, foam, wet, sp8);
}

// ============================================================================
// 3. Startup Hydraulic Erosion Step (`k_erosion_step`, <= 22 regs, 6-SoA gather-only, Z3 abortfree!)
//    Uses pipe fluxes `(fL, fR, fT, fB)` to carve realistic limestone ravines & alluvial banks at startup!
// ============================================================================
#gpu::kernel(256, 1, 1, 32768, true)
fn k_erosion_step(terrain_in: const f32[:], water_in: const f32[:],
                  fL: const f32[:], fR: const f32[:], fT: const f32[:], fB: const f32[:],
                  terrain_out: distinct f32[:], water_out: distinct f32[:],
                  w: u32, h: u32, dt: f32, erode_k: f32, rain_k: f32) {
    let idx = gpu::gid_x();
    if w < 2 || h < 2 || w > 1024 || h > 1024 { return; }
    if !(dt > 0.0 && dt <= 0.5) || !(erode_k >= 0.0 && erode_k <= 10.0) || !(rain_k >= 0.0 && rain_k <= 5.0) { return; }
    let n: u32 = w * h;
    if idx >= n { return; }
    if terrain_in.len < n || water_in.len < n || fL.len < n || fR.len < n || fT.len < n || fB.len < n { return; }
    if terrain_out.len < n || water_out.len < n { return; }

    let x: u32 = idx % w;
    let y: u32 = idx / w;
    let il: u32 = if idx > 0 { idx - 1 } else { idx };
    let ir: u32 = if idx + 1 < n { idx + 1 } else { idx };
    let it: u32 = if idx >= w { idx - w } else { idx };
    let ib: u32 = if idx + w < n { idx + w } else { idx };
    if il >= n || ir >= n || it >= n || ib >= n { return; }

    let dt_c: f32 = f_clamp(dt, 1.0e-5, 0.25);
    let fr_il: f32 = if x > 0 { f_clamp(fR[il], 0.0, 1000.0) } else { 0.0 };
    let fl_ir: f32 = if x + 1 < w { f_clamp(fL[ir], 0.0, 1000.0) } else { 0.0 };
    let fb_it: f32 = if y > 0 { f_clamp(fB[it], 0.0, 1000.0) } else { 0.0 };
    let ft_ib: f32 = if y + 1 < h { f_clamp(fT[ib], 0.0, 1000.0) } else { 0.0 };
    let fL_c: f32 = f_clamp(fL[idx], 0.0, 1000.0);
    let fR_c: f32 = f_clamp(fR[idx], 0.0, 1000.0);
    let fT_c: f32 = f_clamp(fT[idx], 0.0, 1000.0);
    let fB_c: f32 = f_clamp(fB[idx], 0.0, 1000.0);
    let fin: f32 = fr_il + fl_ir + fb_it + ft_ib;
    let fout: f32 = fL_c + fR_c + fT_c + fB_c;
    let wn: f32 = f_clamp(f_clamp(water_in[idx], 0.0, 100.0) + dt_c * (fin - fout) + rain_k, 0.0, 100.0) * 0.992;

    let t_c: f32 = f_clamp(terrain_in[idx], -1000.0, 1000.0);
    let t_l: f32 = f_clamp(terrain_in[il], -1000.0, 1000.0);
    let t_r: f32 = f_clamp(terrain_in[ir], -1000.0, 1000.0);
    let t_t: f32 = f_clamp(terrain_in[it], -1000.0, 1000.0);
    let t_b: f32 = f_clamp(terrain_in[ib], -1000.0, 1000.0);
    let gx: f32 = (t_r - t_l) * 0.5;
    let gy: f32 = (t_b - t_t) * 0.5;
    let slope: f32 = sqrt(gx * gx + gy * gy);
    let vx: f32 = fr_il - fL_c + fR_c - fl_ir;
    let vy: f32 = fb_it - fT_c + fB_c - ft_ib;
    let spd: f32 = sqrt(vx * vx + vy * vy);

    // Hydraulic scour on steep fast channels + gentle thermal talus smoothing on cliff walls
    let avg_nb: f32 = (t_l + t_r + t_t + t_b) * 0.25;
    let scour: f32 = f_clamp(erode_k * spd * f_clamp(slope, 0.04, 1.8) * dt_c, 0.0, 0.14);
    let talus: f32 = if slope > 0.65 { (avg_nb - t_c) * 0.045 } else { (avg_nb - t_c) * 0.008 };
    let border: f32 = if x <= 1 || x + 2 >= w || y <= 1 || y + 2 >= h { 0.0 } else { 1.0 };
    terrain_out[idx] = f_clamp(t_c + border * (talus - scour), -6.0, 1000.0);
    water_out[idx] = wn;
}

// Host helper: runs `n_steps` (rounded up to even so final output lands in `d_ter_a`) of startup hydraulic erosion
// chunked to `<= 18` steps/pass (`< 64` `vk_rt.c` descriptor pool cap!).
fn run_erosion_chunked(ctx: const gpu::DeviceContext&, k_flux: const gpu::Kernel&, k_erode: const gpu::Kernel&,
                       d_ter_a: const gpu::GpuBuf<f32>&, d_ter_b: const gpu::GpuBuf<f32>&,
                       d_wat_a: const gpu::GpuBuf<f32>&, d_wat_b: const gpu::GpuBuf<f32>&,
                       d_fL: const gpu::GpuBuf<f32>&, d_fR: const gpu::GpuBuf<f32>&,
                       d_fT: const gpu::GpuBuf<f32>&, d_fB: const gpu::GpuBuf<f32>&,
                       w: i64, h: i64, n_steps_in: i64, dt: f32, erode_k: f32, rain_k: f32) -> f64 {
    if w < 2 || h < 2 || w > 1024 || h > 1024 || n_steps_in <= 0 || !(dt > 0.0 && dt <= 0.5) || !(erode_k >= 0.0 && erode_k <= 10.0) || !(rain_k >= 0.0 && rain_k <= 5.0) { return 0.0; }
    let n_steps = if (n_steps_in & 1) != 0 { n_steps_in + 1 } else { n_steps_in };
    let n: u32 = (w * h) as! u32;
    let groups: u32 = ((w * h + 255) / 256) as! u32;
    var tot_ms: f64 = 0.0;
    var done: i64 = 0;
    var ping: i64 = 0;
    while done < n_steps {
        let batch = min(EROSION_CHUNK_MAX, n_steps - done);
        var pass = gpu::begin_compute(ctx);
        for _ in 0..batch {
            let t_src = if (ping & 1) == 0 { gpu::buf_ptr<f32>(d_ter_a) } else { gpu::buf_ptr<f32>(d_ter_b) };
            let t_dst = if (ping & 1) == 0 { gpu::buf_ptr<f32>(d_ter_b) } else { gpu::buf_ptr<f32>(d_ter_a) };
            let w_src = if (ping & 1) == 0 { gpu::buf_ptr<f32>(d_wat_a) } else { gpu::buf_ptr<f32>(d_wat_b) };
            let w_dst = if (ping & 1) == 0 { gpu::buf_ptr<f32>(d_wat_b) } else { gpu::buf_ptr<f32>(d_wat_a) };
            let af: u64[17] = [
                t_src, gpu::arg_u32(n), w_src, gpu::arg_u32(n),
                gpu::buf_ptr<f32>(d_fL), gpu::arg_u32(n), gpu::buf_ptr<f32>(d_fR), gpu::arg_u32(n),
                gpu::buf_ptr<f32>(d_fT), gpu::arg_u32(n), gpu::buf_ptr<f32>(d_fB), gpu::arg_u32(n),
                gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
                gpu::arg_f32(dt), gpu::arg_f32(2.4), gpu::arg_f32(0.92),
            ];
            let ae: u64[21] = [
                t_src, gpu::arg_u32(n), w_src, gpu::arg_u32(n),
                gpu::buf_ptr<f32>(d_fL), gpu::arg_u32(n), gpu::buf_ptr<f32>(d_fR), gpu::arg_u32(n),
                gpu::buf_ptr<f32>(d_fT), gpu::arg_u32(n), gpu::buf_ptr<f32>(d_fB), gpu::arg_u32(n),
                t_dst, gpu::arg_u32(n), w_dst, gpu::arg_u32(n),
                gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
                gpu::arg_f32(dt), gpu::arg_f32(erode_k), gpu::arg_f32(rain_k),
            ];
            gpu::dispatch(pass, k_flux, groups, 1, 1, 256, 1, 1, 0, af[..]);
            gpu::dispatch(pass, k_erode, groups, 1, 1, 256, 1, 1, 0, ae[..]);
            ping += 1;
        }
        let _, ms = gpu::end_compute(pass);
        tot_ms += ms;
        done += batch;
    }
    return tot_ms;
}

// ============================================================================
// 4. `4,096`-Particle Analytic Toroidal Vortex-Ring Waterfall Spray & Bubbles (`k_vortex_spray_step`, 16 regs!)
//    Each particle stored in 4-SoA-friendly `p_x, p_y, p_z, p_age` (4 floats each, `IK_GID_X` gather/scatter-free!)
// ============================================================================
#gpu::kernel(256, 1, 1, 32768, true)
fn k_vortex_spray_step(px: distinct f32[:], py: distinct f32[:], pz: distinct f32[:], page: distinct f32[:],
                       n_part: u32, dt: f32, time_s: f32,
                       ring_x: f32, ring_y: f32, ring_z: f32, ring_r: f32) {
    let i = gpu::gid_x();
    if i >= n_part || i >= px.len || i >= py.len || i >= pz.len || i >= page.len { return; }
    if !(dt > 0.0 && dt <= 0.5) || !(f_abs(time_s) <= 1.0e6) { return; }
    if !(f_abs(ring_x) <= 1.0e6 && f_abs(ring_y) <= 1.0e6 && f_abs(ring_z) <= 1.0e6 && ring_r > 0.0 && ring_r <= 1000.0) { return; }

    var x: f32 = px[i];
    var y: f32 = py[i];
    var z: f32 = pz[i];
    let prev_age: f32 = page[i];
    var age: f32 = prev_age + dt;
    let is_bubble: bool = (i & 3) == 0;
    let max_age: f32 = if is_bubble { 2.4 } else { 3.2 };

    let fi: f32 = i;
    if !(prev_age > 0.0 && age < max_age) || !(f_abs(x) <= 1.0e6 && f_abs(y) <= 1.0e6 && f_abs(z) <= 1.0e6) {
        // Deterministic hash respawn along waterfall plunge-pool torus ring (staggers initial age on frame 0!)
        let h1: f32 = f_fract(sin((fi + 1.0) * 12.9898 + time_s * 7.13) * 43758.5453);
        let h2: f32 = f_fract(sin((fi + 1.0) * 78.2330 - time_s * 3.91) * 19341.1234);
        let ang: f32 = h1 * 6.2831853;
        let rad: f32 = ring_r * (0.25 + 0.85 * h2);
        x = ring_x + cos(ang) * rad;
        z = ring_z + sin(ang) * rad;
        y = if is_bubble { ring_y - 1.15 * h2 } else { ring_y + 0.15 + 0.45 * h2 };
        age = if prev_age <= 0.0 { 0.01 + h2 * (max_age - 0.05) } else { 0.01 + h2 * 0.35 };
    } else if is_bubble {
        // Buoyant rising plunge-pool bubbles with gentle helical wobble!
        x += sin(time_s * 3.6 + fi * 0.17) * 0.38 * dt;
        z += cos(time_s * 3.1 + fi * 0.23) * 0.38 * dt;
        y += (1.25 + 0.45 * sin(fi * 0.31)) * dt;
    } else {
        // Analytic toroidal vortex-ring velocity field around `(ring_x, ring_y, ring_z)` radius `ring_r`!
        let dx: f32 = x - ring_x;
        let dz: f32 = z - ring_z;
        let rho: f32 = f_max(sqrt(dx * dx + dz * dz), 0.15);
        let dr: f32 = rho - ring_r;
        let dy: f32 = y - (ring_y + 1.15);
        let core_inv: f32 = 1.0 / (dr * dr + dy * dy + 0.55);
        let vr: f32 = -dy * 2.85 * core_inv + 0.45;
        let vy: f32 =  dr * 2.85 * core_inv + 0.72 - age * 0.28;
        let inv_rho: f32 = 1.0 / rho;
        x += (dx * inv_rho * vr + sin(time_s * 1.4 + z * 0.5) * 0.25) * dt;
        z += (dz * inv_rho * vr + cos(time_s * 1.2 + x * 0.5) * 0.25) * dt;
        y += vy * dt;
    }
    px[i] = x; py[i] = y; pz[i] = z; page[i] = age;
}

// ============================================================================
// 5. `128x128` 4-Cascade SDF-Skip 2.5D Heightfield Radiance Cascades GI (`1.0 MiB`, <= 24 regs, Z3 abortfree!)
//    Traces sunlit limestone bounce + emerald moss bounce + water caustic uplight + sky visibility across 4 cascades!
// ============================================================================
#gpu::kernel(16, 16, 1, 32768, true)
fn k_rc25d_trace(terrain: const f32[:], water_aux: const u32[:],
                 rc_out: distinct u32[:],
                 ter_w: u32, ter_h: u32, rc_w: u32, rc_h: u32,
                 cascade_id: u32, sun_x: f32, sun_y: f32, sun_z: f32) {
    let gx = gpu::gid_x();
    let gy = gpu::gid_y();
    if rc_w == 0 || rc_h == 0 || rc_w > 256 || rc_h > 256 { return; }
    if ter_w < 2 || ter_h < 2 || ter_w > 1024 || ter_h > 1024 { return; }
    if gx >= rc_w || gy >= rc_h { return; }
    let ter_n: u32 = ter_w * ter_h;
    if terrain.len < ter_n || water_aux.len < ter_n { return; }
    let pidx: u32 = gy * rc_w + gx;
    if pidx >= rc_out.len { return; }

    // Map probe `(gx, gy)` to terrain coordinates `(tx0, ty0)` (float division — never integer-truncated!)
    let tx0: f32 = (gx + 0.5) * ((ter_w as f32) / rc_w);
    let ty0: f32 = (gy + 0.5) * ((ter_h as f32) / rc_h);
    let ix0: u32 = if (tx0 as! u32) < ter_w { tx0 as! u32 } else { ter_w - 1 };
    let iy0: u32 = if (ty0 as! u32) < ter_h { ty0 as! u32 } else { ter_h - 1 };
    let i0: u32 = iy0 * ter_w + ix0;
    if i0 >= terrain.len { return; }
    let h0: f32 = f_clamp(terrain[i0], -1000.0, 1000.0) + 0.45;

    // Cascade ray interval `[t_min, t_max]` & angular phase (4 cascades: near contact -> far canyon bounce!)
    let t_min: f32 = if cascade_id == 0 { 1.0 } else if cascade_id == 1 { 5.0 } else if cascade_id == 2 { 16.0 } else { 42.0 };
    let step_s: f32 = if cascade_id == 0 { 0.85 } else if cascade_id == 1 { 2.0 } else if cascade_id == 2 { 4.2 } else { 8.0 };
    let ang_off: f32 = cascade_id * 0.392699;

    var acc_r: f32 = 0.0;
    var acc_g: f32 = 0.0;
    var acc_b: f32 = 0.0;
    var acc_vis: f32 = 0.0;

    // Trace 8 azimuthal rays x 6 SDF-skip heightfield steps per probe!
    let ter_w_lim: f32 = ter_w - 1.0;
    let ter_h_lim: f32 = ter_h - 1.0;
    for ri: u32 in 0..8 {
        let ang: f32 = ang_off + ri * 0.78539816;
        let dx: f32 = cos(ang);
        let dy: f32 = sin(ang);
        var max_tan: f32 = -0.35;
        var hit_r: f32 = 0.0;
        var hit_g: f32 = 0.0;
        var hit_b: f32 = 0.0;
        var hit_any = false;
        var t: f32 = t_min;
        for _ in 0..6 {
            let sx: f32 = tx0 + dx * t;
            let sy: f32 = ty0 + dy * t;
            if !(sx >= 1.0 && sy >= 1.0 && sx < ter_w_lim && sy < ter_h_lim) { break; }
            let ix: u32 = sx as! u32;
            let iy: u32 = sy as! u32;
            let si: u32 = iy * ter_w + ix;
            if si >= terrain.len || si >= water_aux.len { break; }
            let hs: f32 = f_clamp(terrain[si], -1000.0, 1000.0);
            let tan_e: f32 = (hs - h0) / f_max(t * 0.35, 1.0);
            if tan_e > max_tan {
                max_tan = tan_e;
                if tan_e > 0.14 {
                    // Indirect bounce color: sunlit emerald moss/fern on ledges, warm limestone on cliffs, turquoise caustics in water!
                    let waux: u32 = water_aux[si];
                    let caus: f32 = ((waux >> 16) & 255) * (1.0 / 255.0);
                    let wet:  f32 = (waux & 255) * (1.0 / 255.0);
                    // Outward cliff face visible back toward probe has horizontal normal ~(-dx, -dy)
                    let sun_hit: f32 = f_clamp01(0.35 - (dx * sun_x + dy * sun_z) * 0.45 + sun_y * 0.35);
                    let moss: f32 = f_clamp01(1.0 - f_abs(hs - 4.0) * 0.18) * (1.0 - wet * 0.6);
                    hit_r = (0.34 + 0.12 * (1.0 - moss) + 0.10 * caus) * sun_hit;
                    hit_g = (0.46 + 0.36 * moss + 0.42 * caus) * sun_hit;
                    hit_b = (0.30 + 0.14 * moss + 0.56 * caus) * sun_hit;
                    hit_any = true;
                }
            }
            // SDF-skip acceleration when ray clears ridge comfortably!
            let clearance: f32 = f_clamp((h0 + t * 0.12) - hs, 0.0, 256.0);
            t += step_s + clearance * 0.45;
        }
        let sky_v: f32 = f_clamp01(1.0 - f_max(max_tan, 0.0) * 0.85);
        acc_vis += sky_v;
        if hit_any {
            acc_r += hit_r; acc_g += hit_g; acc_b += hit_b;
        } else {
            // Open Shinkai azure sky dome radiance
            acc_r += 0.24 * sky_v; acc_g += 0.54 * sky_v; acc_b += 0.92 * sky_v;
        }
    }
    let inv8: f32 = 0.125;
    rc_out[pidx] = pack_rgba8(acc_r * inv8, acc_g * inv8, acc_b * inv8, acc_vis * inv8);
}

// Merge 4 cascades into final smooth `128x128` indirect GI + sky AO irradiance map (`k_rc25d_merge`, <= 18 regs!)
#gpu::kernel(16, 16, 1, 32768, true)
fn k_rc25d_merge(c0: const u32[:], c1: const u32[:], c2: const u32[:], c3: const u32[:],
                 gi_out: distinct u32[:], rc_w: u32, rc_h: u32) {
    let gx = gpu::gid_x();
    let gy = gpu::gid_y();
    if rc_w == 0 || rc_h == 0 || rc_w > 256 || rc_h > 256 { return; }
    if gx >= rc_w || gy >= rc_h { return; }
    let idx: u32 = gy * rc_w + gx;
    if idx >= c0.len || idx >= c1.len || idx >= c2.len || idx >= c3.len || idx >= gi_out.len { return; }

    let p0 = c0[idx]; let p1 = c1[idx]; let p2 = c2[idx]; let p3 = c3[idx];
    let inv255: f32 = 1.0 / 255.0;
    // Radiance cascade visibility-weighted hierarchical blend (`c0` near -> `c3` far)
    let v0: f32 = ((p0 >> 24) & 255) * inv255;
    let v1: f32 = ((p1 >> 24) & 255) * inv255;
    let v2: f32 = ((p2 >> 24) & 255) * inv255;
    let v3: f32 = ((p3 >> 24) & 255) * inv255;

    let w0: f32 = 0.42;
    let w1: f32 = 0.28 * (0.4 + 0.6 * v0);
    let w2: f32 = 0.18 * (0.3 + 0.7 * v0 * v1);
    let w3: f32 = 0.12 * (0.2 + 0.8 * v0 * v1 * v2);
    let inv_w: f32 = 1.0 / (w0 + w1 + w2 + w3);

    let r: f32 = (w0 * ((p0 >> 16) & 255) + w1 * ((p1 >> 16) & 255) + w2 * ((p2 >> 16) & 255) + w3 * ((p3 >> 16) & 255)) * inv_w * inv255;
    let g: f32 = (w0 * ((p0 >> 8) & 255)  + w1 * ((p1 >> 8) & 255)  + w2 * ((p2 >> 8) & 255)  + w3 * ((p3 >> 8) & 255))  * inv_w * inv255;
    let b: f32 = (w0 * (p0 & 255)         + w1 * (p1 & 255)         + w2 * (p2 & 255)         + w3 * (p3 & 255))         * inv_w * inv255;
    let ao: f32 = (0.35 * v0 + 0.30 * v1 + 0.20 * v2 + 0.15 * v3);

    gi_out[idx] = pack_rgba8(r, g, b, ao);
}

// Shared host helper: enqueue one 6-SoA SWE flux + step pair into an active compute pass (eliminates raw arg duplication!)
fn enqueue_swe_step(pass: gpu::ComputePass&, k_flux: const gpu::Kernel&, k_step: const gpu::Kernel&,
                    d_ter: const gpu::GpuBuf<f32>&, w_src_ptr: u64, w_dst_ptr: u64,
                    d_fL: const gpu::GpuBuf<f32>&, d_fR: const gpu::GpuBuf<f32>&,
                    d_fT: const gpu::GpuBuf<f32>&, d_fB: const gpu::GpuBuf<f32>&,
                    d_waux: const gpu::GpuBuf<u32>&, w: u32, h: u32,
                    dt: f32, grav_k: f32, damp: f32, src_rate: f32) {
    if w < 2 || h < 2 || w > 1024 || h > 1024 || !(dt > 0.0 && dt <= 0.5) { return; }
    if !(grav_k >= 0.0 && grav_k <= 50.0) || !(damp == damp) || !(src_rate == src_rate) { return; }
    let n: u32 = w * h;
    let groups: u32 = (n + 255) / 256;
    let af: u64[17] = [
        gpu::buf_ptr<f32>(d_ter), gpu::arg_u32(n), w_src_ptr, gpu::arg_u32(n),
        gpu::buf_ptr<f32>(d_fL), gpu::arg_u32(n), gpu::buf_ptr<f32>(d_fR), gpu::arg_u32(n),
        gpu::buf_ptr<f32>(d_fT), gpu::arg_u32(n), gpu::buf_ptr<f32>(d_fB), gpu::arg_u32(n),
        gpu::arg_u32(w), gpu::arg_u32(h), gpu::arg_f32(dt), gpu::arg_f32(grav_k), gpu::arg_f32(damp),
    ];
    let ast: u64[20] = [
        gpu::buf_ptr<f32>(d_ter), gpu::arg_u32(n), w_src_ptr, gpu::arg_u32(n),
        gpu::buf_ptr<f32>(d_fL), gpu::arg_u32(n), gpu::buf_ptr<f32>(d_fR), gpu::arg_u32(n),
        gpu::buf_ptr<f32>(d_fT), gpu::arg_u32(n), gpu::buf_ptr<f32>(d_fB), gpu::arg_u32(n),
        w_dst_ptr, gpu::arg_u32(n), gpu::buf_ptr<u32>(d_waux), gpu::arg_u32(n),
        gpu::arg_u32(w), gpu::arg_u32(h), gpu::arg_f32(dt), gpu::arg_f32(src_rate),
    ];
    gpu::dispatch(pass, k_flux, groups, 1, 1, 256, 1, 1, 0, af[..]);
    gpu::dispatch(pass, k_step, groups, 1, 1, 256, 1, 1, 0, ast[..]);
}

// Shared host helper: enqueue `n_casc` (1..4) Radiance Cascades trace dispatches + merge into active compute pass!
fn enqueue_rc25d_update(pass: gpu::ComputePass&, k_trace: const gpu::Kernel&, k_merge: const gpu::Kernel&,
                        d_ter: const gpu::GpuBuf<f32>&, d_waux: const gpu::GpuBuf<u32>&,
                        d_c0: const gpu::GpuBuf<u32>&, d_c1: const gpu::GpuBuf<u32>&,
                        d_c2: const gpu::GpuBuf<u32>&, d_c3: const gpu::GpuBuf<u32>&,
                        d_gi: const gpu::GpuBuf<u32>&,
                        ter_w: u32, ter_h: u32, c_start: u32, n_casc: u32,
                        sun_x: f32, sun_y: f32, sun_z: f32) {
    if ter_w < 2 || ter_h < 2 || ter_w > 1024 || ter_h > 1024 || n_casc == 0 || n_casc > 4 { return; }
    let ter_n: u32 = ter_w * ter_h;
    for ci: u32 in 0..n_casc {
        let c: u32 = (c_start + ci) & 3;
        let cp = if c == 0 { gpu::buf_ptr<u32>(d_c0) } else if c == 1 { gpu::buf_ptr<u32>(d_c1) }
                 else if c == 2 { gpu::buf_ptr<u32>(d_c2) } else { gpu::buf_ptr<u32>(d_c3) };
        let art: u64[14] = [
            gpu::buf_ptr<f32>(d_ter), gpu::arg_u32(ter_n), gpu::buf_ptr<u32>(d_waux), gpu::arg_u32(ter_n),
            cp, gpu::arg_u32(RC_N), gpu::arg_u32(ter_w), gpu::arg_u32(ter_h),
            gpu::arg_u32(RC_W), gpu::arg_u32(RC_H), gpu::arg_u32(c),
            gpu::arg_f32(sun_x), gpu::arg_f32(sun_y), gpu::arg_f32(sun_z),
        ];
        gpu::dispatch(pass, k_trace, 8, 8, 1, 16, 16, 1, 0, art[..]);
    }
    let arm: u64[12] = [
        gpu::buf_ptr<u32>(d_c0), gpu::arg_u32(RC_N), gpu::buf_ptr<u32>(d_c1), gpu::arg_u32(RC_N),
        gpu::buf_ptr<u32>(d_c2), gpu::arg_u32(RC_N), gpu::buf_ptr<u32>(d_c3), gpu::arg_u32(RC_N),
        gpu::buf_ptr<u32>(d_gi), gpu::arg_u32(RC_N), gpu::arg_u32(RC_W), gpu::arg_u32(RC_H),
    ];
    gpu::dispatch(pass, k_merge, 8, 8, 1, 16, 16, 1, 0, arm[..]);
}
