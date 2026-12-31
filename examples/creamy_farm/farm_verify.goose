// CREAMY FARM: 98/2 Mechanical Verification Gate (`examples/creamy_farm/farm_verify.goose`)
// Proves ALL sculpted-clay, Muon Gelato LUT9, shared ReplayTape & SquadTrmBrain gates on GTX 1050 Ti + Intel UHD 630:
//   1. `GATE_FARM_SIM`: 600-tick all-4-hero BLAKE3 replay + live craters/mounds/paints + SquadTrmBrain Banach + Titans + M1!
//   2. `GATE_FARM_TAPE`: Shared `gfork_ui::ReplayTape` record/save/load/seek bit-exact BLAKE3 sim+clay parity + NaN-input guard!
//   3. `GATE_FARM_AUDIO`: Individual `SFX_CROW`/`SFX_PIE_SPLAT`/`SFX_WOOL_BOING` RMS + distinct BLAKE3 + NaN-safe reverb!
//   4. `GATE_FARM_GPU` (dGPU & iGPU): 32 live SPHERE/BOX/ELLIPSOID CPU/GPU edits (`< 0.002 m`) + M2 shift mutant + M3 grazing
//      sky-hole check + fused Muon Gelato `K=4 9^3` LUT9 (`changed_px > 300k`) + `>= 60 FPS` @ `960x540` + `0` det diffs + `I12`!
import std, math, fs, blake3, gpu, gfork_opt;
import gfork_gfx from "../../packages/gfork_gfx";
import gfork_ui from "../../packages/gfork_ui";
import gfork_win from "../../packages/gfork_win";
import farm_world, farm_sim, farm_gpu, farm_lut9;

fn verify_sim_and_ai() {
    var v1: u32[>..] = []; v1.resize(gfork_gfx::CLAY_N as i64, 0);
    var v2: u32[>..] = []; v2.resize(gfork_gfx::CLAY_N as i64, 0);
    var s1 = farm_sim::FarmSim {};
    var s2 = farm_sim::FarmSim {};
    farm_sim::sim_init(s1, v1[..], 54321);
    farm_sim::sim_init(s2, v2[..], 54321);
    var d1_120: u8[32] = [0; 32];
    for t in 0..600 {
        let i1 = farm_sim::demo_input(s1);
        let i2 = farm_sim::demo_input(s2);
        farm_sim::sim_step(s1, v1[..], i1);
        farm_sim::sim_step(s2, v2[..], i2);
        if t == 119 { d1_120 = farm_sim::sim_digest(s1); }
    }
    let d1 = farm_sim::sim_digest(s1);
    let d2 = farm_sim::sim_digest(s2);
    for i in 0..32 { assert(d1[i] == d2[i]); }
    for i in 0..(gfork_gfx::CLAY_N as i64) { assert(v1[i] == v2[i]); }
    assert(s1.actors[0].species == farm_sim::HERO_SHEEP);
    assert(s1.shots_fired >= 12 && s1.specials_used >= 4);
    assert(s1.craters_made >= 1 && s1.mounds_made >= 1 && s1.paints_made >= 1);
    assert(s1.brain.banach_norm < 1.0 && s1.brain.diverged == 0 && s1.brain.decisions >= 12);
    assert(s1.brain.fast_w.max_frob <= 1.201);

    // Live ground-height mutation + ellipsoid origin-singularity regression check!
    assert(gfork_gfx::clay_eval_prim(gfork_gfx::CLAY_PRIM_ELLIPSOID, 0.0, 0.0, 0.0, 1.2, 0.8, 1.5) < -0.75);
    let gy0 = gfork_gfx::clay_ground_y_cpu(v1[..], 0.0, 2.0, 1.0);
    gfork_gfx::clay_stamp_cpu(v1[..], gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_SUB,
                              0.0, gy0, 2.0, 1.5, 1.5, 1.5, 0.35, farm_world::mat_berry_jam());
    let gy_sub = gfork_gfx::clay_ground_y_cpu(v1[..], 0.0, 2.0, gy0);
    assert(gy_sub < gy0 - 0.55);
    gfork_gfx::clay_stamp_cpu(v1[..], gfork_gfx::CLAY_PRIM_ELLIPSOID, gfork_gfx::CLAY_OP_UNION,
                              0.0, gy0 + 0.8, 2.0, 1.6, 1.5, 1.6, 0.35, farm_world::mat_whipped());
    let gy_add = gfork_gfx::clay_ground_y_cpu(v1[..], 0.0, 2.0, gy0 + 1.5);
    assert(gy_add > gy0 + 0.70);

    // Mutant M1 (True same-tick seed sensitivity): altering seed at identical tick 120 MUST alter BLAKE3 digest!
    var s_mut = farm_sim::FarmSim {};
    farm_sim::sim_init(s_mut, v2[..], 99999);
    for _ in 0..120 { let im = farm_sim::demo_input(s_mut); farm_sim::sim_step(s_mut, v2[..], im); }
    let dm = farm_sim::sim_digest(s_mut);
    var m1_diff = false;
    for i in 0..32 { if dm[i] != d1_120[i] { m1_diff = true; break; } }
    assert(m1_diff);

    // Gate M7 (Physical Gravity & Gelato Bounce): isolate Sheep drop from `+3.5 m` -> landing squish + elastic rebound + settle!
    var sb = farm_sim::FarmSim {};
    farm_sim::sim_init(sb, v1[..], 7777);
    farm_sim::swap_player_species(sb, farm_sim::HERO_SHEEP);
    for ai in 1..farm_sim::MAX_ACTORS { sb.actors[ai].alive = false; sb.actors[ai].respawn_t = 99.0; }
    sb.actors[0].x = 0.0; sb.actors[0].z = 1.5;
    let gy_b = gfork_gfx::clay_ground_y_cpu(v1[..], 0.0, 1.5, 1.0);
    sb.actors[0].y = gy_b + 3.5; sb.actors[0].vy = 0.0; sb.actors[0].grounded = false;
    var min_sq: f32 = 0.0; var max_sq: f32 = 0.0; var max_reb_vy: f32 = 0.0; var min_cam_y: f32 = 0.0; var lifted = false;
    let idle_inp = farm_sim::FarmInput {};
    for _ in 0..260 {
        farm_sim::sim_step(sb, v1[..], idle_inp);
        if sb.actors[0].squash < min_sq { min_sq = sb.actors[0].squash; }
        if sb.actors[0].squash > max_sq { max_sq = sb.actors[0].squash; }
        if sb.actors[0].vy > max_reb_vy { max_reb_vy = sb.actors[0].vy; }
        if sb.cam_bounce_y < min_cam_y { min_cam_y = sb.cam_bounce_y; }
        if max_reb_vy > 1.35 && sb.actors[0].y > gy_b + 0.25 { lifted = true; }
    }
    assert(min_sq < -0.10 && max_reb_vy > 3.0 && max_reb_vy < 6.5 && lifted && max_sq > 0.02
           && sb.actors[0].grounded && abs(sb.actors[0].squash) < 0.03
           && min_cam_y < -0.05 && abs(sb.cam_bounce_y) < 0.02);

    print("GATE_FARM_SIM: ok=true ticks=600 shots=", s1.shots_fired, " craters=", s1.craters_made,
          " mounds=", s1.mounds_made, " paints=", s1.paints_made, " trm_dec=", s1.brain.decisions,
          " banach=", s1.brain.banach_norm, " gy_sub=", gy_sub, " gy_add=", gy_add,
          " bounce_sq=[", min_sq, ",", max_sq, "] reb_vy=", max_reb_vy, " blake3_exact=true");
}

fn verify_replay_tape(tmp_tape: const u8[:]) {
    var v_rec: u32[>..] = []; v_rec.resize(gfork_gfx::CLAY_N as i64, 0);
    var v_rep: u32[>..] = []; v_rep.resize(gfork_gfx::CLAY_N as i64, 0);
    var s_rec = farm_sim::FarmSim {};
    var s_rep = farm_sim::FarmSim {};
    var t_out = gfork_ui::ReplayTape {};
    // Exercise non-zero `meta0` (`start_hero = HERO_ROOSTER`) + forward & backward seek parity!
    farm_sim::sim_init(s_rec, v_rec[..], 54321);
    farm_sim::swap_player_species(s_rec, farm_sim::HERO_ROOSTER);
    farm_sim::farm_tape_begin(t_out, 54321, farm_sim::HERO_ROOSTER);
    var h_rec_120: u8[32] = [0; 32];
    for t in 0..360 {
        let raw_i = farm_sim::demo_input(s_rec);
        let qinp = farm_sim::farm_record_input(t_out, raw_i);
        farm_sim::sim_step(s_rec, v_rec[..], qinp);
        if t == 119 { h_rec_120 = farm_sim::sim_digest(s_rec); }
    }
    assert(gfork_ui::tape_save(tmp_tape, t_out));
    var t_in = gfork_ui::ReplayTape {};
    assert(gfork_ui::tape_load(tmp_tape, farm_sim::FARM_TAPE_M0, farm_sim::FARM_TAPE_M1,
                               farm_sim::FARM_TAPE_M2, farm_sim::FARM_TAPE_M3, t_in));
    assert(t_in.ticks.len == 360 && t_in.meta0 == (farm_sim::HERO_ROOSTER as! u32));
    assert(farm_sim::farm_seek_to(t_in, 360, v_rep[..], s_rep) == 360);
    let h_rec = farm_sim::sim_digest(s_rec);
    let h_rep = farm_sim::sim_digest(s_rep);
    for i in 0..32 { assert(h_rec[i] == h_rep[i]); }
    for i in 0..(gfork_gfx::CLAY_N as i64) { assert(v_rec[i] == v_rep[i]); }
    // Backward seek `360 -> 120` MUST match tick-120 digest bit-for-bit!
    assert(farm_sim::farm_seek_to(t_in, 120, v_rep[..], s_rep) == 120);
    let h_rep_120 = farm_sim::sim_digest(s_rep);
    for i in 0..32 { assert(h_rep_120[i] == h_rec_120[i]); }
    // NaN quantization guard + bad-magic + truncated-file rejection!
    let z0: f32 = 0.0;
    assert(gfork_ui::tape_quant_f32(z0 / z0) == 0);
    var t_bad = gfork_ui::ReplayTape {};
    assert(!gfork_ui::tape_load(tmp_tape, 'B', 'A', 'D', '!', t_bad));
    let raw_bytes, r_ok = read_file(tmp_tape);
    assert(r_ok && raw_bytes.len > 48);
    let trunc_path = str(tmp_tape, ".trunc");
    assert(write_file(trunc_path[..], raw_bytes[0..48]));
    assert(!gfork_ui::tape_load(trunc_path[..], farm_sim::FARM_TAPE_M0, farm_sim::FARM_TAPE_M1,
                                farm_sim::FARM_TAPE_M2, farm_sim::FARM_TAPE_M3, t_bad));
    let _ = delete_file(trunc_path[..]);
    let _ = delete_file(tmp_tape);
    print("GATE_FARM_TAPE: ok=true ticks=360 bytes=", 36 + 360 * 20, " back_seek120=exact trunc_rej=true nan_safe=true");
}

fn verify_one_voice(kind: i32, seed: u32) -> f64, u8[32] {
    var a1 = gfork_win::ProcSynth {};
    var a2 = gfork_win::ProcSynth {};
    gfork_win::synth_init(a1, seed, 0.0, 0.0, 0.0);
    gfork_win::synth_init(a2, seed, 0.0, 0.0, 0.0);
    gfork_win::synth_trigger(a1, kind, 0.80, 0.1, 1.0);
    gfork_win::synth_trigger(a2, kind, 0.80, 0.1, 1.0);
    var p1: i16[960] = [0; 960];
    var p2: i16[960] = [0; 960];
    var b1: u8[>..] = []; var b2: u8[>..] = [];
    var sum_sq: f64 = 0.0;
    for _ in 0..24 {
        assert(gfork_win::synth_render_block(a1, p1[..]) == 480);
        assert(gfork_win::synth_render_block(a2, p2[..]) == 480);
        for i in 0..960 {
            assert(p1[i] == p2[i]);
            let v: f64 = p1[i]; sum_sq += v * v;
            b1.push((p1[i] & 255) as! u8); b1.push(((p1[i] >> 8) & 255) as! u8);
            b2.push((p2[i] & 255) as! u8); b2.push(((p2[i] >> 8) & 255) as! u8);
        }
    }
    let h1 = blake3::hash_pure(b1[..]); let h2 = blake3::hash_pure(b2[..]);
    for i in 0..32 { assert(h1[i] == h2[i]); }
    return sqrt(sum_sq / (24.0 * 960.0)), h1;
}

fn verify_farm_audio() {
    let r_crow, h_crow = verify_one_voice(gfork_win::SFX_CROW, 54321);
    let r_pie,  h_pie  = verify_one_voice(gfork_win::SFX_PIE_SPLAT, 54321);
    let r_wool, h_wool = verify_one_voice(gfork_win::SFX_WOOL_BOING, 54321);
    assert(r_crow > 150.0 && r_pie > 150.0 && r_wool > 150.0);
    var d_cp = false; var d_pw = false; var d_cw = false;
    for i in 0..32 {
        if h_crow[i] != h_pie[i]  { d_cp = true; }
        if h_pie[i]  != h_wool[i] { d_pw = true; }
        if h_crow[i] != h_wool[i] { d_cw = true; }
    }
    assert(d_cp && d_pw && d_cw);
    var an = gfork_win::ProcSynth {};
    gfork_win::synth_init(an, 54321, 0.14, 0.04, 0.8);
    var pn: i16[960] = [0; 960];
    let z0: f32 = 0.0; let nan_f: f32 = z0 / z0;
    gfork_win::synth_trigger(an, gfork_win::SFX_PIE_SPLAT, nan_f, nan_f, nan_f);
    assert(gfork_win::synth_render_block(an, pn[..]) == 480);
    assert(an.rev_l[0] == an.rev_l[0] && an.rev_r[0] == an.rev_r[0]);
    print("GATE_FARM_AUDIO: ok=true crow_rms=", r_crow, " pie_rms=", r_pie, " wool_rms=", r_wool, " distinct=true nan_safe=true");
}

fn verify_farm_gpu(label: const u8[:], use_igpu: bool, has_igpu: bool, igpu_idx: i64, use_cuda: bool,
                   save_ppm: const u8[:]) {
    let ctx, ok = gfork_gfx::open_best_gpu(use_igpu, has_igpu, igpu_idx, use_cuda);
    defer gpu::close(ctx);
    assert(ok);

    let k_sky,   o0  = gpu::load_bundle(ctx, gpu_bundle(farm_gpu::k_bake_pastel_sky), "k_bake_pastel_sky");         defer gpu::unload(k_sky);
    let k_puff,  o1  = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_blend_cloud_puffs_sky), "k_blend_cloud_puffs_sky"); defer gpu::unload(k_puff);
    let k_stamp, o2  = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_clay_stamp), "k_clay_stamp");                  defer gpu::unload(k_stamp);
    let k_ml1,   o3  = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_clay_mip_l1), "k_clay_mip_l1");                defer gpu::unload(k_ml1);
    let k_mpk,   o4  = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_clay_mip_pack12), "k_clay_mip_pack12");        defer gpu::unload(k_mpk);
    let k_cone,  o5  = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_clay_cone_prepass), "k_clay_cone_prepass");    defer gpu::unload(k_cone);
    let k_gbuf,  o6  = gpu::load_bundle(ctx, gpu_bundle(farm_gpu::k_farm_gbuf), "k_farm_gbuf");                     defer gpu::unload(k_gbuf);
    let k_hsh,   o7  = gpu::load_bundle(ctx, gpu_bundle(farm_gpu::k_farm_half_shgi), "k_farm_half_shgi");           defer gpu::unload(k_hsh);
    let k_atr,   o8  = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_atrous_half), "k_atrous_half");                defer gpu::unload(k_atr);
    let k_ups,   o9  = gpu::load_bundle(ctx, gpu_bundle(farm_gpu::k_farm_upsample_shade), "k_farm_upsample_shade"); defer gpu::unload(k_ups);
    let k_neck,  o10 = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_bilat_neck_60x34), "k_bilat_neck_60x34");      defer gpu::unload(k_neck);
    let k_lut,   o11 = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_lut9_tetra_grade), "k_lut9_tetra_grade");      defer gpu::unload(k_lut);
    let k_slug,  o12 = gpu::load_bundle(ctx, gpu_bundle(gfork_ui::k_slug_draw_quad_3d), "k_slug_draw_quad_3d");     defer gpu::unload(k_slug);
    assert(o0 && o1 && o2 && o3 && o4 && o5 && o6 && o7 && o8 && o9 && o10 && o11 && o12);

    let w: i64 = 960; let h: i64 = 540;
    let tx_n = (w + 7) / 8; let ty_n = (h + 7) / 8;
    let n_hpx = (w / 2) * (h / 2);
    let d_vol,   a0  = gpu::alloc<u32>(ctx, gfork_gfx::CLAY_N);            defer gpu::free<u32>(d_vol);
    let d_l1t,   a1  = gpu::alloc<u32>(ctx, gfork_gfx::CLAY_L1_N);         defer gpu::free<u32>(d_l1t);
    let d_mip12, a2  = gpu::alloc<u32>(ctx, gfork_gfx::CLAY_MIP12_N);      defer gpu::free<u32>(d_mip12);
    let d_sky,   a3  = gpu::alloc<u32>(ctx, farm_gpu::SKY_W * farm_gpu::SKY_H); defer gpu::free<u32>(d_sky);
    let d_puff,  a4  = gpu::alloc<f32>(ctx, 896);                          defer gpu::free<f32>(d_puff);
    let d_tpack, a5  = gpu::alloc<u32>(ctx, tx_n * ty_n);                  defer gpu::free<u32>(d_tpack);
    let d_scene, a6  = gpu::alloc<f32>(ctx, 144);                          defer gpu::free<f32>(d_scene);
    let d_alb,   a7  = gpu::alloc<u32>(ctx, w * h);                        defer gpu::free<u32>(d_alb);
    let d_aux,   a8  = gpu::alloc<u32>(ctx, w * h);                        defer gpu::free<u32>(d_aux);
    let d_sh_a,  a9  = gpu::alloc<u32>(ctx, n_hpx);                        defer gpu::free<u32>(d_sh_a);
    let d_sh_b,  a10 = gpu::alloc<u32>(ctx, n_hpx);                        defer gpu::free<u32>(d_sh_b);
    let d_rgb,   a11 = gpu::alloc<u32>(ctx, w * h);                        defer gpu::free<u32>(d_rgb);
    let d_neck,  a12 = gpu::alloc<u32>(ctx, gfork_gfx::W2_NECK_LEN);       defer gpu::free<u32>(d_neck);
    let d_lut9,  a13 = gpu::alloc<u32>(ctx, gfork_gfx::W2_LUT_TOTAL);      defer gpu::free<u32>(d_lut9);
    let d_ntc,   a14 = gpu::alloc<u32>(ctx, gfork_gfx::W2_NTC_TOTAL);      defer gpu::free<u32>(d_ntc);
    let d_fb,    a15 = gpu::alloc<u32>(ctx, w * h);                        defer gpu::free<u32>(d_fb);
    assert(a0 && a1 && a2 && a3 && a4 && a5 && a6 && a7 && a8 && a9 && a10 && a11 && a12 && a13 && a14 && a15);
    gpu::upload_slice<u32>(ctx, d_lut9, farm_lut9::GELATO_LUT9_U32[..]);
    gpu::upload_slice<u32>(ctx, d_ntc,  gfork_gfx::SHINKAI_NTC64_U32[..]);

    var sfont = gfork_ui::SlugFont {};
    gfork_ui::slug_build_font(sfont);
    let d_sc, s0 = gpu::alloc<u32>(ctx, sfont.curves.len);   defer gpu::free<u32>(d_sc);
    let d_sb, s1 = gpu::alloc<u32>(ctx, sfont.bands.len);    defer gpu::free<u32>(d_sb);
    let d_sh, s2 = gpu::alloc<u32>(ctx, sfont.band_hdr.len); defer gpu::free<u32>(d_sh);
    let d_hp, s3 = gpu::alloc<f32>(ctx, 9);                  defer gpu::free<f32>(d_hp);
    let d_ch, s4 = gpu::alloc<u32>(ctx, 24);                 defer gpu::free<u32>(d_ch);
    assert(s0 && s1 && s2 && s3 && s4);
    let sign_len = farm_gpu::upload_farm_sign(ctx, sfont, d_sc, d_sb, d_sh, d_hp, d_ch);
    let _ = farm_gpu::bake_farm_sky(ctx, k_sky, k_puff, d_sky, d_puff);

    // 1. 32 live CPU/GPU clay edits across SPHERE/BOX/ELLIPSOID + M2 shift mutant!
    var vol: u32[>..] = []; vol.resize(gfork_gfx::CLAY_N as i64, 0);
    var st = farm_sim::FarmSim {};
    farm_sim::sim_init(st, vol[..], 54321);
    gpu::upload_slice<u32>(ctx, d_vol, vol[..]);

    var stamp_ms_sum: f64 = 0.0;
    for ei in 0..32 {
        let ang: f32 = ei * 0.62;
        let rad: f32 = 2.6 + (ei % 4) * 1.4;
        let cx: f32 = cos(ang) * rad;
        let cz: f32 = sin(ang) * rad - 0.5;
        let prim: u32 = (ei % 3) as! u32;
        let op: u32 = if ei < 16 { gfork_gfx::CLAY_OP_SUB }
                      else if ei < 26 { gfork_gfx::CLAY_OP_UNION }
                      else { gfork_gfx::CLAY_OP_PAINT };
        let mat16: u32 = if op == gfork_gfx::CLAY_OP_SUB { farm_world::mat_berry_jam() }
                         else if op == gfork_gfx::CLAY_OP_UNION { farm_world::mat_whipped() }
                         else { farm_world::mat_butter() };
        let rx: f32 = if op == gfork_gfx::CLAY_OP_SUB { 1.15 } else if op == gfork_gfx::CLAY_OP_UNION { 1.05 } else { 0.85 };
        let ry: f32 = if prim == gfork_gfx::CLAY_PRIM_SPHERE { rx } else { rx * 0.82 };
        let rz: f32 = if prim == gfork_gfx::CLAY_PRIM_SPHERE { rx } else { rx * 1.12 };
        gfork_gfx::clay_stamp_cpu(vol[..], prim, op, cx, 0.25, cz, rx, ry, rz, 0.42, mat16);
        stamp_ms_sum += gfork_gfx::dispatch_clay_stamp(ctx, k_stamp, d_vol, prim, op,
                                                       cx, 0.25, cz, rx, ry, rz, 0.42, mat16);
    }
    var gpu_vol: u32[>..] = []; gpu_vol.resize(gfork_gfx::CLAY_N as i64, 0);
    gpu::readback_u32s(ctx, d_vol, gpu_vol[..]);
    var max_sdf_err: f32 = 0.0;
    for i in 0..(gfork_gfx::CLAY_N as i64) {
        let e = gfork_gfx::f_abs(gfork_gfx::unpack_clay_sdf(vol[i]) - gfork_gfx::unpack_clay_sdf(gpu_vol[i]));
        if e > max_sdf_err { max_sdf_err = e; }
    }
    assert(max_sdf_err < 0.002);

    let _ = gfork_gfx::dispatch_clay_stamp(ctx, k_stamp, d_vol, gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_SUB,
                                           0.5, 0.25, 0.5, 1.2, 1.2, 1.2, 0.40, farm_world::mat_berry_jam());
    gpu::readback_u32s(ctx, d_vol, gpu_vol[..]);
    var mut_err: f32 = 0.0;
    for i in 0..(gfork_gfx::CLAY_N as i64) {
        let e = gfork_gfx::f_abs(gfork_gfx::unpack_clay_sdf(vol[i]) - gfork_gfx::unpack_clay_sdf(gpu_vol[i]));
        if e > mut_err { mut_err = e; }
    }
    assert(mut_err > 0.05);

    // 2. Stage hero diorama composition + verify fused Muon Gelato LUT9 active effect & dual-GPU >= 60 FPS!
    farm_sim::sim_init(st, vol[..], 54321);
    gfork_gfx::clay_stamp_cpu(vol[..], gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_SUB,
                              -2.4, 0.22, 1.5, 1.35, 1.35, 1.35, 0.48, farm_world::mat_berry_jam());
    gfork_gfx::clay_stamp_cpu(vol[..], gfork_gfx::CLAY_PRIM_ELLIPSOID, gfork_gfx::CLAY_OP_UNION,
                               4.4, 0.65, -2.0, 1.45, 1.25, 1.45, 0.55, farm_world::mat_whipped());
    gpu::upload_slice<u32>(ctx, d_vol, vol[..]);

    st.actors[0].x = -1.6; st.actors[0].z =  2.8; st.actors[0].yaw =  2.65;
    st.actors[1].x =  0.7; st.actors[1].z =  2.1; st.actors[1].yaw = -2.85;
    st.actors[2].x = -3.4; st.actors[2].z = -0.3; st.actors[2].yaw =  2.35;
    st.actors[3].x =  2.7; st.actors[3].z =  1.2; st.actors[3].yaw = -2.45;
    for i in 0..4 { st.actors[i].y = gfork_gfx::clay_ground_y_cpu(vol[..], st.actors[i].x, st.actors[i].z, 1.0) + 0.02; }
    st.projs[0] = farm_sim::FarmProj { active: true, kind: farm_sim::PROJ_FORK, owner: 0, x: -0.2, y: 1.55, z: 1.9, vx: 14.0, vy: 1.0, vz: -6.0, age: 0.2, bounces: 0 };
    st.projs[1] = farm_sim::FarmProj { active: true, kind: farm_sim::PROJ_PIE,  owner: 2, x: -2.2, y: 1.95, z: 0.6, vx: 8.0,  vy: 2.0, vz:  4.0, age: 0.3, bounces: 0 };
    st.projs[2] = farm_sim::FarmProj { active: true, kind: farm_sim::PROJ_WOOL, owner: 3, x:  2.0, y: 1.05, z: 1.0, vx: -9.0, vy: 1.0, vz:  5.0, age: 0.2, bounces: 0 };

    var scene_f: f32[144] = [0.0; 144];
    let ne = farm_gpu::pack_farm_scene(st, 0.2, 3.8, 9.6, -0.02, -0.22, false, scene_f[..]);
    gpu::upload_slice<f32>(ctx, d_scene, scene_f[..]);
    st.mip_dirty = true;

    var sum_ms: f64 = 0.0;
    for f in 0..34 {
        let kms = farm_gpu::dispatch_farm_frame(
            ctx, k_stamp, k_ml1, k_mpk, k_cone, k_gbuf, k_hsh, k_atr, k_ups, k_neck, k_lut, k_slug,
            d_vol, d_l1t, d_mip12, d_sky, d_tpack, d_scene, d_alb, d_aux, d_sh_a, d_sh_b, d_rgb,
            d_neck, d_lut9, d_ntc, d_fb,
            d_sc, sfont.curves.len as! u32, d_sb, sfont.bands.len as! u32, d_sh, sfont.band_hdr.len as! u32,
            d_hp, d_ch, sign_len, vol[..], st, w, h, ne, 0.72);
        if f >= 2 { sum_ms += kms; }
    }
    assert(!st.mip_dirty);
    let avg_ms = sum_ms / 32.0;

    // Gate M3 (Grazing-tile safety): lower-half ground tiles MUST have `0` false `t0 > 85.0` sky dropouts!
    var h_tp: u32[>..] = []; h_tp.resize(tx_n * ty_n, 0);
    gpu::readback_u32s(ctx, d_tpack, h_tp[..]);
    var false_sky_tiles: i64 = 0;
    for ty in (ty_n / 2)..ty_n {
        for tx in 0..tx_n {
            let t0_m: f32 = ((h_tp[ty * tx_n + tx] >> 16) & 0xFFFF) * (1.0 / 512.0);
            if t0_m > 85.0 { false_sky_tiles += 1; }
        }
    }
    assert(false_sky_tiles == 0);

    // Determinism check (`0 / 518,400`) + verify Muon Gelato LUT9 genuinely grades pixels (`changed_px > 300k`)!
    var fb_raw: u32[>..] = []; fb_raw.resize(w * h, 0);
    var fb_a:   u32[>..] = []; fb_a.resize(w * h, 0);
    var fb_b:   u32[>..] = []; fb_b.resize(w * h, 0);
    gpu::readback_u32s(ctx, d_rgb, fb_raw[..]);
    gpu::readback_u32s(ctx, d_fb, fb_a[..]);
    let _ = farm_gpu::dispatch_farm_frame(
        ctx, k_stamp, k_ml1, k_mpk, k_cone, k_gbuf, k_hsh, k_atr, k_ups, k_neck, k_lut, k_slug,
        d_vol, d_l1t, d_mip12, d_sky, d_tpack, d_scene, d_alb, d_aux, d_sh_a, d_sh_b, d_rgb,
        d_neck, d_lut9, d_ntc, d_fb,
        d_sc, sfont.curves.len as! u32, d_sb, sfont.bands.len as! u32, d_sh, sfont.band_hdr.len as! u32,
        d_hp, d_ch, sign_len, vol[..], st, w, h, ne, 0.72);
    gpu::readback_u32s(ctx, d_fb, fb_b[..]);
    var det_diff: i64 = 0;
    var lut_changed: i64 = 0;
    for i in 0..(w * h) {
        if fb_a[i] != fb_b[i] { det_diff += 1; }
        if fb_a[i] != fb_raw[i] { lut_changed += 1; }
    }
    assert(lut_changed > 300000);
    // Verify `lut_strength = 0.0` (`[C]` off) matches raw `d_rgb` outside Slug sign rect (`y < 442`)!
    let _ = farm_gpu::dispatch_farm_frame(
        ctx, k_stamp, k_ml1, k_mpk, k_cone, k_gbuf, k_hsh, k_atr, k_ups, k_neck, k_lut, k_slug,
        d_vol, d_l1t, d_mip12, d_sky, d_tpack, d_scene, d_alb, d_aux, d_sh_a, d_sh_b, d_rgb,
        d_neck, d_lut9, d_ntc, d_fb,
        d_sc, sfont.curves.len as! u32, d_sb, sfont.bands.len as! u32, d_sh, sfont.band_hdr.len as! u32,
        d_hp, d_ch, sign_len, vol[..], st, w, h, ne, 0.0);
    gpu::readback_u32s(ctx, d_fb, fb_b[..]);
    var off_diff: i64 = 0;
    for i in 0..(w * 442) { if fb_b[i] != fb_raw[i] { off_diff += 1; } }
    assert(off_diff == 0);

    // Gate M4 (Dreamy Shadow Smoothness & Contact Grounding): catches blocky shadow stepping & floating-animal regressions!
    var lap_sum: f64 = 0.0; var lap_n: i64 = 0;
    for py in 350..465 {
        for px in 300..600 {
            let c = gfork_gfx::px_g(fb_a[py * w + px]);
            let l = gfork_gfx::px_g(fb_a[py * w + px - 1]);
            let r = gfork_gfx::px_g(fb_a[py * w + px + 1]);
            let u = gfork_gfx::px_g(fb_a[(py - 1) * w + px]);
            let d = gfork_gfx::px_g(fb_a[(py + 1) * w + px]);
            lap_sum += gfork_gfx::f_abs(4.0 * c - l - r - u - d);
            lap_n += 1;
        }
    }
    let floor_rough = lap_sum / lap_n;
    var foot_lum: f64 = 0.0; var foot_n: i64 = 0;
    for py in 388..406 {
        for px in 392..424 {
            let p = fb_a[py * w + px];
            foot_lum += (gfork_gfx::px_r(p) + gfork_gfx::px_g(p) + gfork_gfx::px_b(p)) * 0.3333;
            foot_n += 1;
        }
    }
    var open_lum: f64 = 0.0; var open_n: i64 = 0;
    for py in 395..415 {
        for px in 468..500 {
            let p = fb_a[py * w + px];
            open_lum += (gfork_gfx::px_r(p) + gfork_gfx::px_g(p) + gfork_gfx::px_b(p)) * 0.3333;
            open_n += 1;
        }
    }
    let foot_contact = (open_lum / open_n) - (foot_lum / foot_n);
    assert(floor_rough < 0.0165 && foot_contact > 0.012);

    // Gate M4b (Direct A-Trous Denoise & Entity-Shadow Mutant Killers — 0 screen-box fragility!):
    //   1. Compare `d_sh_a` (post 2-pass A-Trous) vs pre-A-Trous `k_farm_half_shgi` -> roughness MUST drop >= 30% & have contrast!
    //   2. Compare `k_farm_half_shgi` with `n_ents = ne` vs `n_ents = 0` -> entity shadows MUST darken ground by > 0.15!
    let hw: u32 = (w / 2) as! u32; let hh: u32 = (h / 2) as! u32;
    let hgx: u32 = (hw + 15) / 16; let hgy: u32 = (hh + 15) / 16;
    let n_px_u: u32 = (w * h) as! u32; let n_hpx_u: u32 = hw * hh;
    var sh_post: u32[>..] = []; sh_post.resize(n_hpx, 0);
    var sh_pre:  u32[>..] = []; sh_pre.resize(n_hpx, 0);
    var sh_noen: u32[>..] = []; sh_noen.resize(n_hpx, 0);
    gpu::readback_u32s(ctx, d_sh_a, sh_post[..]);
    let a_pre: u64[15] = [
        gpu::buf_ptr<u32>(d_vol), gpu::arg_u32(gfork_gfx::CLAY_N), gpu::buf_ptr<u32>(d_mip12), gpu::arg_u32(gfork_gfx::CLAY_MIP12_N),
        gpu::buf_ptr<u32>(d_aux), gpu::arg_u32(n_px_u), gpu::buf_ptr<f32>(d_scene), gpu::arg_u32(144),
        gpu::buf_ptr<u32>(d_sh_b), gpu::arg_u32(n_hpx_u), gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32), gpu::arg_u32(hw), gpu::arg_u32(hh), gpu::arg_u32(ne),
    ];
    var p_pre = gpu::begin_compute(ctx);
    gpu::dispatch(p_pre, k_hsh, hgx, hgy, 1, 16, 16, 1, 0, a_pre[..]);
    let _, _ = gpu::end_compute(p_pre);
    gpu::readback_u32s(ctx, d_sh_b, sh_pre[..]);
    let a_noen: u64[15] = [
        gpu::buf_ptr<u32>(d_vol), gpu::arg_u32(gfork_gfx::CLAY_N), gpu::buf_ptr<u32>(d_mip12), gpu::arg_u32(gfork_gfx::CLAY_MIP12_N),
        gpu::buf_ptr<u32>(d_aux), gpu::arg_u32(n_px_u), gpu::buf_ptr<f32>(d_scene), gpu::arg_u32(144),
        gpu::buf_ptr<u32>(d_sh_b), gpu::arg_u32(n_hpx_u), gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32), gpu::arg_u32(hw), gpu::arg_u32(hh), gpu::arg_u32(0),
    ];
    var p_noen = gpu::begin_compute(ctx);
    gpu::dispatch(p_noen, k_hsh, hgx, hgy, 1, 16, 16, 1, 0, a_noen[..]);
    let _, _ = gpu::end_compute(p_noen);
    gpu::readback_u32s(ctx, d_sh_b, sh_noen[..]);
    var sh_r_pre: f64 = 0.0; var sh_r_post: f64 = 0.0;
    var sh_min: f64 = 1.0; var sh_max: f64 = 0.0; var max_ent_d: f64 = 0.0;
    var gi_min: f64 = 1.0; var gi_max: f64 = 0.0;
    let hw_i: i64 = hw;
    for hy in 140..235 {
        for hx in 100..360 {
            let i = hy * hw_i + hx;
            let sp = ((sh_post[i] >> 24) & 255) / 255.0;
            if sp < sh_min { sh_min = sp; }
            if sp > sh_max { sh_max = sp; }
            let gi_r = ((sh_post[i] >> 16) & 255) / 255.0;
            if gi_r < gi_min { gi_min = gi_r; }
            if gi_r > gi_max { gi_max = gi_r; }
            let d_en = (((sh_noen[i] >> 24) & 255) / 255.0) - (((sh_pre[i] >> 24) & 255) / 255.0);
            if d_en > max_ent_d { max_ent_d = d_en; }
            let c0 = ((sh_pre[i] >> 24) & 255) / 255.0;
            let l0 = ((sh_pre[i - 1] >> 24) & 255) / 255.0; let r0 = ((sh_pre[i + 1] >> 24) & 255) / 255.0;
            let u0 = ((sh_pre[i - hw_i] >> 24) & 255) / 255.0; let d0 = ((sh_pre[i + hw_i] >> 24) & 255) / 255.0;
            sh_r_pre += abs(4.0 * c0 - l0 - r0 - u0 - d0);
            let l1 = ((sh_post[i - 1] >> 24) & 255) / 255.0; let r1 = ((sh_post[i + 1] >> 24) & 255) / 255.0;
            let u1 = ((sh_post[i - hw_i] >> 24) & 255) / 255.0; let d1 = ((sh_post[i + hw_i] >> 24) & 255) / 255.0;
            sh_r_post += abs(4.0 * sp - l1 - r1 - u1 - d1);
        }
    }
    let atrous_ratio = sh_r_post / max(1.0e-6, sh_r_pre);
    assert(sh_r_post < sh_r_pre * 0.70 && sh_min < 0.75 && sh_max > 0.90 && max_ent_d > 0.15 && gi_min < 0.65 && gi_max > 0.30 && (gi_max - gi_min) > 0.08);

    // Gate M4c (Pond Reflection Mutant Killer) + Gate M6 (Zero Below-Horizon Silhouette Sky-Leak Mutant Killer!):
    var aux_h: u32[>..] = []; aux_h.resize(w * h, 0);
    gpu::readback_u32s(ctx, d_aux, aux_h[..]);
    var pond_n: i64 = 0; var p_r: f64 = 0.0; var p_g: f64 = 0.0; var p_b: f64 = 0.0;
    var sky_leak_px: i64 = 0;
    for i in 0..(w * h) {
        let ax = aux_h[i];
        let oid = (ax >> 26) & 63;
        let d16 = ax & 65535;
        if oid == 0 && d16 < 62500 {
            pond_n += 1;
            p_r += gfork_gfx::px_r(fb_a[i]); p_g += gfork_gfx::px_g(fb_a[i]); p_b += gfork_gfx::px_b(fb_a[i]);
        } else if oid == 0 && d16 >= 62500 && (i / w) >= 245 {
            sky_leak_px += 1;
        }
    }
    assert(pond_n > 200 && (p_b / pond_n) > (p_r / pond_n) + 0.08 && (p_g / pond_n) > (p_r / pond_n) + 0.08);
    assert(sky_leak_px == 0);

    // Gate M5 (Dirty-Only `mip12` Live-Stamp Proof): live `apply_live_stamp` MUST rebuild BOTH `L1` & `L2` (SDF + RGB555) and clear `mip_dirty`!
    let mip_n: i64 = gfork_gfx::CLAY_MIP12_N;
    var mip_before: u32[>..] = []; mip_before.resize(mip_n, 0);
    var mip_after:  u32[>..] = []; mip_after.resize(mip_n, 0);
    gpu::readback_u32s(ctx, d_mip12, mip_before[..]);
    farm_sim::apply_live_stamp(st, vol[..], gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_SUB,
                               0.0, 0.3, 0.0, 2.2, 2.2, 2.2, 0.45, farm_world::mat_berry_jam());
    assert(st.mip_dirty);
    let _ = farm_gpu::dispatch_farm_frame(
        ctx, k_stamp, k_ml1, k_mpk, k_cone, k_gbuf, k_hsh, k_atr, k_ups, k_neck, k_lut, k_slug,
        d_vol, d_l1t, d_mip12, d_sky, d_tpack, d_scene, d_alb, d_aux, d_sh_a, d_sh_b, d_rgb,
        d_neck, d_lut9, d_ntc, d_fb,
        d_sc, sfont.curves.len as! u32, d_sb, sfont.bands.len as! u32, d_sh, sfont.band_hdr.len as! u32,
        d_hp, d_ch, sign_len, vol[..], st, w, h, ne, 0.72);
    assert(!st.mip_dirty);
    gpu::readback_u32s(ctx, d_mip12, mip_after[..]);
    var l1_chg: i64 = 0; var l2_chg: i64 = 0; var l1_rgb: i64 = 0; var l2_rgb: i64 = 0;
    for i in 0..16384 {
        if mip_after[i] != mip_before[i] { l1_chg += 1; }
        if (mip_after[i] & 0xFFFF) != (mip_before[i] & 0xFFFF) { l1_rgb += 1; }
    }
    for i in 16384..mip_n {
        if mip_after[i] != mip_before[i] { l2_chg += 1; }
        if (mip_after[i] & 0xFFFF) != (mip_before[i] & 0xFFFF) { l2_rgb += 1; }
    }
    assert(l1_chg > 0 && l2_chg > 0 && l1_rgb > 0 && l2_rgb > 0);

    var rep = gfork_opt::VisualReport {};
    let th = gfork_opt::VisualThresholds {};
    let margin_db = gfork_opt::audit_spectral_aliasing(fb_a[..], w, h, 54321, 1, th, rep);
    let sp_ms = gfork_opt::vis_octave_spectrum(fb_a[..], w, h, 0, 0, w, h, 1);
    assert(sp_ms.tiles > 0 && sp_ms.grain_coh >= 0.0 && sp_ms.grain_coh <= 1.0 && sp_ms.slope_db[0] < sp_ms.slope_db[3] + 10.0);
    // Clean-room `PR2-GFX-MAPSYNTH-MAT` primitive sanity (both close-up non-zero & far band-limited zero, killing `return 0.0` mutants!):
    assert(gfork_gfx::band_keep(0.24, 0.02) > 0.99 && gfork_gfx::band_keep(0.24, 0.30) < 0.01);
    assert(gfork_gfx::leadr_rough_fold(0.25, 0.04, 0.0) > gfork_gfx::leadr_rough_fold(0.25, 0.04, 1.0) + 0.10);
    assert(gfork_gfx::leadr_rough_fold(0.25, 0.04, -2.0) == gfork_gfx::leadr_rough_fold(0.25, 0.04, 0.0));
    assert(gfork_gfx::strata_wet_rough(0.65, 0.30, 0.50) < 0.06 && gfork_gfx::strata_wet_rough(0.65, 0.70, 0.20) > 0.60);
    assert(gfork_gfx::fbm3_px(1.2, 0.4, -0.7, 0.01, 1.0) != 0.5 && gfork_gfx::fbm3_px(1.2, 0.4, -0.7, 2.0, 1.0) == 0.5);
    var glint_max: f32 = 0.0;
    for gi in 0..16 {
        let gv = gfork_gfx::micro_glint_spark(gi * 0.11, 0.3, 2.2, 0.0, 1.0, 0.0, 0.01, 0.08);
        if gv > glint_max { glint_max = gv; }
    }
    assert(glint_max > 0.0 && glint_max <= 1.0 && gfork_gfx::micro_glint_spark(1.1, 0.3, 2.2, 0.0, 1.0, 0.0, 2.0, 0.08) == 0.0);
    let st_near = gfork_gfx::strata_solid_band(1.0, 0.5, 2.0, 0.01);
    assert(abs(st_near) > 0.01 && abs(st_near) <= 1.0 && gfork_gfx::strata_solid_band(1.0, 0.5, 2.0, 2.0) == 0.0);
    if save_ppm.len > 0 { let _ = gfork_ui::write_ppm_bgra(save_ppm, fb_a[..], w, h); }

    print("GATE_FARM_GPU[", label, "]: backend=", gpu::backend(ctx), " avg_gpu_ms=", avg_ms,
          " fps=", 1000.0 / max(0.1, avg_ms), " stamp32_avg_ms=", stamp_ms_sum / 32.0,
          " cpu_gpu_sdf_err=", max_sdf_err, " lut_changed=", lut_changed,
          " floor_rough=", floor_rough, " foot_contact=", foot_contact,
          " atrous_ratio=", atrous_ratio, " ent_sh_d=", max_ent_d, " pond_n=", pond_n, " sky_leak=", sky_leak_px,
          " mip_chg=", l1_chg, "/", l2_chg, " rgb=", l1_rgb, "/", l2_rgb,
          " det_diff=", det_diff, " alias_db=", rep.alias_ratio_db, " margin_db=", margin_db);
    assert(avg_ms <= 16.67 && det_diff == 0 && margin_db >= 0.0);
}

fn main() {
    var save_ppm: u8[>..] = [];
    var tmp_tape: u8[>..] = [];
    tmp_tape.append("creamy_farm_verify_tmp.grec");
    let av = args();
    var ai: i64 = 1;
    while ai < av.len {
        if av[ai] == "--save-ppm" && ai + 1 < av.len {
            save_ppm.clear(); save_ppm.append(av[ai + 1]);
            ai += 1;
        } else if av[ai] == "--tmp-tape" && ai + 1 < av.len {
            tmp_tape.clear(); tmp_tape.append(av[ai + 1]);
            ai += 1;
        }
        ai += 1;
    }
    verify_sim_and_ai();
    verify_replay_tape(tmp_tape[..]);
    verify_farm_audio();
    var has_cuda = false; var has_igpu = false; var igpu_idx: i64 = -1;
    gfork_gfx::probe_gpus(has_cuda, has_igpu, igpu_idx);
    verify_farm_gpu("dGPU_VK", false, has_igpu, igpu_idx, false, save_ppm[..]);
    if has_igpu { verify_farm_gpu("UHD630_VK", true, has_igpu, igpu_idx, false, ""); }
    print("CREAMY_FARM_VERIFY_ALL_PASS");
}
