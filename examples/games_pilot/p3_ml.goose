// SECTOR-09: Strictly BLACK-BOX EmbyAd-Class P3 Livestream Ad Translator (`examples/games_pilot/p3_ml.goose`)
// ARCHITECTURAL FIREWALL: This module NEVER imports `world`, `gsim`, or `render_gpu`!
// `p3_translate_stream_frame` accepts ONLY raw livestream pixels (`raw_fb: const u32[:]`) — ZERO game hooks,
// ZERO camera matrices, ZERO 3D quads, ZERO bot coordinates, ZERO depth/G-buffer!
//
// Core Gfork Stack:
//   - Zero-annotation Futamura `gfork_ml::bake` (`P3SurfDet_infer` 16->16->3, `P3OccMlp_infer` 16->16->2,
//     Stage-2 Outward-Rounded IBP + BLAKE3 content-pin + `checkfree` + `#assert !Alloc && !Blocking`)
//   - Trained 4-bit T-MAC SIMD 32-px tile screener (`vsimd::tmac_shift_lut4_i8` + `vsimd::tmac_gemv32_i8`)
//   - `#sm::machine struct AdSlotMachine` + Z3-proved `sealed struct VerifiedAdSlot` (0 B harness in `--release`)
//   - Immutable `linear SharedPage<u8>` external consumer ad bank (static + 16-frame animated video + moving bot-back ads)
//   - `AtomicSnap<Homog8>`, `OneEuro`, `gfork_opt::CrcCalibrator`, `gfork_opt::DtAciGuard`, `ilp::CreditWindow`
//   - Pure-pixel physical relighting (local shadow ratio + border temp + dark-channel Blade Runner mist veil!)
namespace p3_ml;

import std, math, time, fs, vsimd, ilp, comptime, app, gfork_ml, gfork_opt, gfork_sm;
import gfork_ui from "../../packages/gfork_ui";
import percept;

#import_file "p3_surf_det.gfm" as P3_SURF_GFM;
#import_file "p3_occ_mlp.gfm" as P3_OCC_GFM;
// Inlined 128-B packed int4 T-MAC weights (folded from `p3_tmac_w.bin`, 0 extra binary file!)
const P3_TMAC_W: u8[128] = [
    0xAF, 0x3B, 0xAF, 0x3B, 0xAD, 0x32, 0xAD, 0x32, 0x52, 0x41, 0x52, 0x41, 0x1B, 0x35, 0x1B, 0x35,
    0x5B, 0x01, 0x5B, 0x01, 0x83, 0xF2, 0x83, 0xF2, 0x53, 0x01, 0x53, 0x01, 0x18, 0xC2, 0x18, 0xC2,
    0xC0, 0x0B, 0xC0, 0x0B, 0x1B, 0xCB, 0x1B, 0xCB, 0x8F, 0x2E, 0x8F, 0x2E, 0x66, 0x5F, 0x66, 0x5F,
    0xE0, 0x32, 0xE0, 0x32, 0x5B, 0x03, 0x5B, 0x03, 0x18, 0x7A, 0x18, 0x7A, 0x52, 0x41, 0x52, 0x41,
    0xAF, 0x3B, 0xAF, 0x3B, 0xAD, 0x32, 0xAD, 0x32, 0x52, 0x41, 0x52, 0x41, 0x1B, 0x35, 0x1B, 0x35,
    0x5B, 0x01, 0x5B, 0x01, 0x83, 0xF2, 0x83, 0xF2, 0x53, 0x01, 0x53, 0x01, 0x18, 0xC2, 0x18, 0xC2,
    0xC0, 0x0B, 0xC0, 0x0B, 0x1B, 0xCB, 0x1B, 0xCB, 0x8F, 0x2E, 0x8F, 0x2E, 0x66, 0x5F, 0x66, 0x5F,
    0xE0, 0x32, 0xE0, 0x32, 0x5B, 0x03, 0x5B, 0x03, 0x18, 0x7A, 0x18, 0x7A, 0x52, 0x41, 0x52, 0x41,
];
#insert #run emit(gfork_ml::bake_f32x8(P3_SURF_GFM, "P3SurfDet")[..]);
#insert #run emit(gfork_ml::bake_f32x8(P3_OCC_GFM, "P3OccMlp")[..]);
#insert #run app::wire([sm::p()], "run", "fused");

const AD_W:         i64 = 256;
const AD_H:         i64 = 128;
const BOT_AD_W:     i64 = 128;
const BOT_AD_H:     i64 = 96;
const VIDEO_FRAMES: i64 = 16;
const BOT_FRAMES:   i64 = 8;
const MAX_SLOTS:    i64 = 15;

// ============================================================================
// 1. Z3-Proved `sealed struct VerifiedAdSlot` + `#sm::machine struct AdSlotMachine`
//    Safety laws statically proved across EVERY state transition:
//      1. `opacity_milli` always stays within `[0, 1000]`.
//      2. Idle (0) & Cooldown (4) slots ALWAYS have `opacity_milli == 0`.
//      3. When `bleed_alarm` (CRC/DtACI risk breach) is active, `opacity_milli <= 250`!
// ============================================================================
enum AdSlotPhase {
    Idle,
    Acquiring,
    Locked,
    Occluded,
    Cooldown,
}

#sm::machine
struct AdSlotMachine {
    #pk id: i64 = 0,
    phase:         AdSlotPhase = AdSlotPhase.Idle,
    phase_code:    i64         = 0,
    opacity_milli: i64         = 0,
    bleed_alarm:   bool        = false,
    lock_frames:   i64         = 0,
}

sealed struct VerifiedAdSlot
    invariant self.opacity_milli >= 0 && self.opacity_milli <= 1000
           && (self.phase_code != 0 || self.opacity_milli == 0)
           && (self.phase_code != 4 || self.opacity_milli == 0)
           && (!self.bleed_alarm || self.opacity_milli <= 250)
{
    phase_code:    i64  = 0,
    opacity_milli: i64  = 0,
    bleed_alarm:   bool = false,
}

pure fn phase_from_code(c: i64) -> AdSlotPhase {
    if c == 1 { return AdSlotPhase.Acquiring; }
    if c == 2 { return AdSlotPhase.Locked; }
    if c == 3 { return AdSlotPhase.Occluded; }
    if c == 4 { return AdSlotPhase.Cooldown; }
    return AdSlotPhase.Idle;
}

pure fn clamp_milli(v: i64) -> i64
    ensures result >= 0 && result <= 1000
{
    if v < 0 { return 0; }
    if v > 1000 { return 1000; }
    return v;
}

// Pure Z3-proved transition kernel constructing `VerifiedAdSlot` unconditionally!
@z3::opaque
pure fn ad_slot_kernel(cur: VerifiedAdSlot, detected: bool, high_occ: bool, bleed_alarm: bool) -> VerifiedAdSlot {
    if !detected {
        if cur.phase_code == 2 || cur.phase_code == 3 {
            return VerifiedAdSlot { phase_code: 4, opacity_milli: 0, bleed_alarm: bleed_alarm };
        }
        return VerifiedAdSlot { phase_code: 0, opacity_milli: 0, bleed_alarm: bleed_alarm };
    }
    if bleed_alarm {
        if cur.opacity_milli == 0 {
            return VerifiedAdSlot { phase_code: 3, opacity_milli: 0, bleed_alarm: true };
        }
        let safe_op = if cur.opacity_milli > 250 { 250 } else { cur.opacity_milli };
        let next_op = clamp_milli(if safe_op > 180 { safe_op - 40 } else { 180 });
        let capped = if next_op > 250 { 250 } else { next_op };
        return VerifiedAdSlot { phase_code: 3, opacity_milli: capped, bleed_alarm: true };
    }
    if high_occ {
        let next_op = clamp_milli(if cur.opacity_milli > 550 { cur.opacity_milli - 80 } else { 550 });
        return VerifiedAdSlot { phase_code: 3, opacity_milli: next_op, bleed_alarm: false };
    }
    if cur.phase_code == 0 || cur.phase_code == 4 {
        return VerifiedAdSlot { phase_code: 1, opacity_milli: 480, bleed_alarm: false };
    }
    let ramped = clamp_milli(cur.opacity_milli + 220);
    let final_op = if ramped > 940 { 940 } else { ramped };
    return VerifiedAdSlot { phase_code: 2, opacity_milli: final_op, bleed_alarm: false };
}

struct AdSlotCmd {
    detected:    bool = false,
    high_occ:    bool = false,
    bleed_alarm: bool = false,
}

struct AdSlotOut {
    next_phase:    AdSlotPhase = AdSlotPhase.Idle,
    next_code:     i64         = 0,
    opacity_milli: i64         = 0,
    bleed_alarm:   bool        = false,
    accepted:      bool        = true,
}

@z3::opaque
pure fn make_verified_slot(pc: i64, op_raw: i64, ba: bool) -> VerifiedAdSlot {
    let op = clamp_milli(op_raw);
    if pc == 0 || pc == 4 || pc < 0 || pc > 4 {
        let code = if pc == 4 { 4 } else { 0 };
        return VerifiedAdSlot { phase_code: code, opacity_milli: 0, bleed_alarm: ba };
    }
    if ba {
        let capped = if op > 250 { 250 } else { op };
        return VerifiedAdSlot { phase_code: pc, opacity_milli: capped, bleed_alarm: true };
    }
    return VerifiedAdSlot { phase_code: pc, opacity_milli: op, bleed_alarm: false };
}

@z3::opaque
pure fn decide(s: const AdSlotMachine&, cmd: AdSlotCmd) -> AdSlotOut {
    let cur_v = make_verified_slot(s.phase_code, s.opacity_milli, s.bleed_alarm);
    let nxt_v = ad_slot_kernel(cur_v, cmd.detected, cmd.high_occ, cmd.bleed_alarm);
    return AdSlotOut {
        next_phase:    phase_from_code(nxt_v.phase_code),
        next_code:     nxt_v.phase_code,
        opacity_milli: nxt_v.opacity_milli,
        bleed_alarm:   nxt_v.bleed_alarm,
        accepted:      true,
    };
}

pure fn evolve(s: AdSlotMachine, out: AdSlotOut) -> AdSlotMachine {
    if !out.accepted { return s; }
    return AdSlotMachine {
        id:            s.id,
        phase:         out.next_phase,
        phase_code:    out.next_code,
        opacity_milli: out.opacity_milli,
        bleed_alarm:   out.bleed_alarm,
        lock_frames:   if out.next_code == 2 { s.lock_frames + 1 } else { 0 },
    };
}

@z3::opaque
pure fn step_ad_slot_machine(s: AdSlotMachine, detected: bool, high_occ: bool, bleed_alarm: bool) -> AdSlotMachine {
    let out = decide(s, AdSlotCmd { detected: detected, high_occ: high_occ, bleed_alarm: bleed_alarm });
    return evolve(s, out);
}

// ============================================================================
// 2. Shared Lengyel Slug Vector Text (`gfork_ui::draw_text_*`) + Procedural Ad Bank
//    Packed once into immutable `linear SharedPage<u8>` (0 allocs per frame!):
//      - Static Ad 0 (`256x128`): "GFORK // Z3 GPU" (cyan/gold Blade Runner billboard)
//      - Static Ad 1 (`256x128`): "ATOMIC GFORK // #SM" (Soviet-brass crimson/gold poster)
//      - Video Ad (`16 x 256x128`): Animated waveform + cycling Gfork superpower headlines!
//      - Bot-Back Ad (`8 x 128x96`): Animated holographic armor-plate sponsor badges!
// ============================================================================
pure inline fn clamp_u8(v: i64) -> u8 {
    if v <= 0 { return 0; }
    if v >= 255 { return 255; }
    return v as! u8;
}

pure inline fn pack_bgra(r: i64, g: i64, b: i64) -> u32 {
    let cr: u32 = clamp_u8(r);
    let cg: u32 = clamp_u8(g);
    let cb: u32 = clamp_u8(b);
    return 0xFF000000 | (cr << 16) | (cg << 8) | cb;
}

// Vector text rendered directly via shared Lengyel Slug (`gfork_ui::draw_text_rgb` / `draw_text_bgra`).

struct AdCreativeSpec {
    preset:        i64    = 0, // 0=GFORK SUITE, 1=GFORK Z3, 2=ATOMIC #SM, 3=FUTAMURA LIVE, 4=MINIMAL STUDIO, 5=CUSTOM TEXT
    custom_h1:     u8[24] = [0; 24],
    custom_h1_len: i64    = 0,
    custom_h2:     u8[28] = [0; 28],
    custom_h2_len: i64    = 0,
}

fn fill_custom_ad(buf: u8[:], off: i64, spec: const AdCreativeSpec&, style: i64) {
    for y in 0..AD_H {
        for x in 0..AD_W {
            let p = off + (y * AD_W + x) * 3;
            let border = x < 4 || x >= AD_W - 4 || y < 4 || y >= AD_H - 4;
            let inner = x < 7 || x >= AD_W - 7 || y < 7 || y >= AD_H - 7;
            let grime: i64 = (((x * 73 + y * 151) ^ (x * 19)) & 11) - 5;
            let scan:  i64 = if (y & 3) == 0 { -4 } else { 0 };
            var r: i64 = 28 + (y * 10) / AD_H + grime + scan;
            var g: i64 = 32 + (x * 8) / AD_W + grime + scan;
            var b: i64 = 36 + (y * 10) / AD_H + grime + scan;
            if style == 1 { r += 22; g -= 4; b -= 10; } // Warm terracotta-slate variant
            else if style == 2 { r += 8; g += 8; b += 6; } // Architectural stone gallery variant
            if border { r = 138; g = 112; b = 74; }
            else if inner { r = 64; g = 74; b = 82; }
            buf[p] = clamp_u8(r); buf[p + 1] = clamp_u8(g); buf[p + 2] = clamp_u8(b);
        }
    }
    var h1: u8[>..] = [];
    for i in 0..min(spec.custom_h1_len, 16) { h1.push(spec.custom_h1[i]); }
    if h1.len == 0 { h1.append("YOUR BRAND"); }
    var h2: u8[>..] = [];
    for i in 0..min(spec.custom_h2_len, 22) { h2.push(spec.custom_h2[i]); }
    if h2.len == 0 { h2.append("GFORK LIVE STREAM"); }
    let sc1: i64 = if h1.len <= 10 { 3 } else { 2 };
    let x1 = max(14, (AD_W - h1.len * 6 * sc1) / 2);
    let sc2: i64 = if h2.len <= 18 { 2 } else { 1 };
    let x2 = max(14, (AD_W - h2.len * 6 * sc2) / 2);
    gfork_ui::draw_text_rgb(buf, off, AD_W, AD_H, x1, 30, sc1, h1[..], 216, 196, 152);
    gfork_ui::draw_text_rgb(buf, off, AD_W, AD_H, x2, 74, sc2, h2[..], 178, 188, 192);
}

fn fill_static_ad(buf: u8[:], off: i64, style: i64) {
    for y in 0..AD_H {
        for x in 0..AD_W {
            let p = off + (y * AD_W + x) * 3;
            let border = x < 4 || x >= AD_W - 4 || y < 4 || y >= AD_H - 4;
            let inner = x < 7 || x >= AD_W - 7 || y < 7 || y >= AD_H - 7;
            let diag = ((x + y) & 31) < 2;
            let grime: i64 = (((x * 73 + y * 151) ^ (x * 19)) & 11) - 5;
            let scan:  i64 = if (y & 3) == 0 { -5 } else { 0 };
            if style == 0 {
                // Calm Architectural Dark Anodized Slate & Brushed Brass Billboard ("GFORK Z3")
                var r: i64 = 18 + (y * 8) / AD_H + grime + scan;
                var g: i64 = 22 + (x * 8) / AD_W + grime + scan;
                var b: i64 = 26 + (y * 10) / AD_H + grime + scan;
                if diag { r += 4; g += 5; b += 6; }
                if border { r = 168; g = 138; b = 86; }
                else if inner { r = 68; g = 92; b = 98; }
                buf[p] = clamp_u8(r); buf[p + 1] = clamp_u8(g); buf[p + 2] = clamp_u8(b);
            } else if style == 2 {
                // Calm Architectural Studio Gallery Poster ("MINIMAL STUDIO")
                var r: i64 = 22 + (y * 8) / AD_H + grime;
                var g: i64 = 24 + (y * 8) / AD_H + grime;
                var b: i64 = 26 + (y * 8) / AD_H + grime;
                if border { r = 160; g = 148; b = 126; }
                else if inner { r = 62; g = 66; b = 70; }
                buf[p] = clamp_u8(r); buf[p + 1] = clamp_u8(g); buf[p + 2] = clamp_u8(b);
            } else {
                // Weathered Matte Deep-Oxblood & Ochre Industrial Poster ("ATOMIC GFORK")
                var r: i64 = 48 + (x * 14) / AD_W + grime + scan;
                var g: i64 = 24 + (y * 8) / AD_H + grime + scan;
                var b: i64 = 20 + (y * 6) / AD_H + grime + scan;
                if diag { r += 6; g += 4; b += 2; }
                if border { r = 172; g = 140; b = 86; }
                else if inner { r = 96; g = 52; b = 38; }
                buf[p] = clamp_u8(r); buf[p + 1] = clamp_u8(g); buf[p + 2] = clamp_u8(b);
            }
        }
    }
    if style == 0 {
        gfork_ui::draw_text_rgb(buf, off, AD_W, AD_H, 20, 22, 4, "GFORK Z3", 232, 210, 158);
        gfork_ui::draw_text_rgb(buf, off, AD_W, AD_H, 24, 62, 2, "PTX + SPIRV SFU", 174, 206, 210);
        gfork_ui::draw_text_rgb(buf, off, AD_W, AD_H, 24, 88, 2, "0-MALLOC GPU", 210, 214, 218);
    } else if style == 2 {
        gfork_ui::draw_text_rgb(buf, off, AD_W, AD_H, 18, 26, 3, "SECTOR-09", 232, 222, 198);
        gfork_ui::draw_text_rgb(buf, off, AD_W, AD_H, 22, 62, 2, "CALM STUDIO", 188, 198, 202);
        gfork_ui::draw_text_rgb(buf, off, AD_W, AD_H, 22, 88, 2, "GFORK ENGINE", 208, 186, 146);
    } else {
        gfork_ui::draw_text_rgb(buf, off, AD_W, AD_H, 16, 22, 4, "ATOMIC", 234, 210, 156);
        gfork_ui::draw_text_rgb(buf, off, AD_W, AD_H, 20, 62, 3, "GFORK #SM", 228, 222, 210);
        gfork_ui::draw_text_rgb(buf, off, AD_W, AD_H, 24, 94, 2, "TLA+ VERIFIED", 208, 166, 110);
    }
}

fn fill_video_ad_frame(buf: u8[:], off: i64, vf: i64) {
    let phase = (vf as f64) * (6.28318 / VIDEO_FRAMES);
    let sweep_x = (vf * AD_W) / VIDEO_FRAMES;
    for y in 0..AD_H {
        let yf = (y as f64) / AD_H;
        for x in 0..AD_W {
            let xf = (x as f64) / AD_W;
            let p = off + (y * AD_W + x) * 3;
            let border = x < 4 || x >= AD_W - 4 || y < 4 || y >= AD_H - 4;
            let wv = sin(xf * 8.0 + phase) * 0.18 + 0.54;
            let on_wave = abs(yf - wv) < 0.036;
            let on_sweep = abs(x - sweep_x) < 4;
            let grime: i64 = (((x * 59 + y * 137) ^ (y * 23)) & 9) - 4;
            let scan:  i64 = if (y & 1) == 0 { 0 } else { -4 };
            var r: i64 = 18 + ((sin(xf * 3.5 + phase) * 0.5 + 0.5) * 12.0) as! i64 + grime + scan;
            var g: i64 = 22 + ((cos(yf * 4.5 - phase) * 0.5 + 0.5) * 10.0) as! i64 + grime + scan;
            var b: i64 = 26 + ((sin((xf + yf) * 3.5 + phase) * 0.5 + 0.5) * 12.0) as! i64 + grime + scan;
            if on_wave { r = 166; g = 122; b = 68; }
            if on_sweep { r += 16; g += 20; b += 22; }
            if border { r = 136; g = 104; b = 64; }
            if y >= AD_H - 14 && y <= AD_H - 9 && x >= 12 && x <= 12 + ((vf + 1) * (AD_W - 24)) / VIDEO_FRAMES {
                r = 160; g = 130; b = 78;
            }
            buf[p] = clamp_u8(r); buf[p + 1] = clamp_u8(g); buf[p + 2] = clamp_u8(b);
        }
    }
    let seg = vf / 4;
    if seg == 0 {
        gfork_ui::draw_text_rgb(buf, off, AD_W, AD_H, 16, 22, 3, "FUTAMURA #RUN", 210, 188, 134);
        gfork_ui::draw_text_rgb(buf, off, AD_W, AD_H, 24, 58, 2, "0-MALLOC ML BAKE", 154, 182, 186);
    } else if seg == 1 {
        gfork_ui::draw_text_rgb(buf, off, AD_W, AD_H, 18, 22, 3, "T-MAC INT4", 160, 190, 192);
        gfork_ui::draw_text_rgb(buf, off, AD_W, AD_H, 24, 58, 2, "BLACK-BOX STREAM", 198, 162, 106);
    } else if seg == 2 {
        gfork_ui::draw_text_rgb(buf, off, AD_W, AD_H, 16, 22, 3, "#SM TLA+ OK", 206, 178, 128);
        gfork_ui::draw_text_rgb(buf, off, AD_W, AD_H, 24, 58, 2, "0 B RELEASE COST", 164, 186, 164);
    } else {
        gfork_ui::draw_text_rgb(buf, off, AD_W, AD_H, 16, 22, 3, "GFORK ENGINE", 208, 182, 126);
        gfork_ui::draw_text_rgb(buf, off, AD_W, AD_H, 24, 58, 2, "DUAL-GPU + AVX2", 156, 186, 190);
    }
    gfork_ui::draw_text_rgb(buf, off, AD_W, AD_H, 18, 90, 2, "LIVE VIDEO FEED", 176, 132, 82);
}

fn fill_bot_ad_frame(buf: u8[:], off: i64, bf: i64, spec: const AdCreativeSpec&) {
    let pulse: i64 = if (bf & 1) == 0 { 154 } else { 128 };
    for y in 0..BOT_AD_H {
        for x in 0..BOT_AD_W {
            let p = off + (y * BOT_AD_W + x) * 3;
            let border = x < 4 || x >= BOT_AD_W - 4 || y < 4 || y >= BOT_AD_H - 4;
            let grime: i64 = (((x * 47 + y * 97) ^ (x * 13)) & 7) - 3;
            var r: i64 = 28 + (y * 12) / BOT_AD_H + grime;
            var g: i64 = 30 + (x * 8) / BOT_AD_W + grime;
            var b: i64 = 33 + grime;
            if border { r = pulse; g = 118; b = 68; }
            buf[p] = clamp_u8(r); buf[p + 1] = clamp_u8(g); buf[p + 2] = clamp_u8(b);
        }
    }
    if spec.preset == 5 && spec.custom_h1_len > 0 {
        var b1: u8[>..] = [];
        for i in 0..min(spec.custom_h1_len, 6) { b1.push(spec.custom_h1[i]); }
        gfork_ui::draw_text_rgb(buf, off, BOT_AD_W, BOT_AD_H, 10, 22, 3, b1[..], 210, 188, 136);
        var b2: u8[>..] = [];
        for i in 0..min(spec.custom_h2_len, 9) { b2.push(spec.custom_h2[i]); }
        if b2.len > 0 { gfork_ui::draw_text_rgb(buf, off, BOT_AD_W, BOT_AD_H, 12, 58, 2, b2[..], 162, 186, 184); }
        return;
    }
    let idx = bf / 2;
    if idx == 0 {
        gfork_ui::draw_text_rgb(buf, off, BOT_AD_W, BOT_AD_H, 14, 20, 3, "GFORK", 208, 184, 126);
        gfork_ui::draw_text_rgb(buf, off, BOT_AD_W, BOT_AD_H, 18, 56, 2, "Z3 OK", 154, 186, 184);
    } else if idx == 1 {
        gfork_ui::draw_text_rgb(buf, off, BOT_AD_W, BOT_AD_H, 14, 20, 3, "0-ALC", 160, 190, 188);
        gfork_ui::draw_text_rgb(buf, off, BOT_AD_W, BOT_AD_H, 16, 56, 2, "AVX2+", 202, 174, 120);
    } else if idx == 2 {
        gfork_ui::draw_text_rgb(buf, off, BOT_AD_W, BOT_AD_H, 16, 20, 3, "T-MAC", 202, 166, 104);
        gfork_ui::draw_text_rgb(buf, off, BOT_AD_W, BOT_AD_H, 16, 56, 2, "INT4!", 194, 188, 176);
    } else {
        gfork_ui::draw_text_rgb(buf, off, BOT_AD_W, BOT_AD_H, 18, 20, 3, "#RUN!", 168, 192, 162);
        gfork_ui::draw_text_rgb(buf, off, BOT_AD_W, BOT_AD_H, 14, 56, 2, "GFORK", 208, 184, 126);
    }
}

// 3-level box-filtered mipmap pyramid (`MIP0 + MIP1 + MIP2`) inside immutable `SharedPage<u8>`:
// eliminates oblique/distant texture moire & pixel shimmer with 0 hot-loop allocations!
const AD_MIP0_BYTES:   i64 = AD_W * AD_H * 3;
const AD_MIP1_BYTES:   i64 = (AD_W / 2) * (AD_H / 2) * 3;
const AD_MIP2_BYTES:   i64 = (AD_W / 4) * (AD_H / 4) * 3;
const AD_STATIC_BYTES: i64 = AD_MIP0_BYTES + AD_MIP1_BYTES + AD_MIP2_BYTES;

const BOT_MIP0_BYTES: i64 = BOT_AD_W * BOT_AD_H * 3;
const BOT_MIP1_BYTES: i64 = (BOT_AD_W / 2) * (BOT_AD_H / 2) * 3;
const BOT_MIP2_BYTES: i64 = (BOT_AD_W / 4) * (BOT_AD_H / 4) * 3;
const AD_BOT_BYTES:   i64 = BOT_MIP0_BYTES + BOT_MIP1_BYTES + BOT_MIP2_BYTES;
const AD_BANK_BYTES:  i64 = AD_STATIC_BYTES * (2 + VIDEO_FRAMES) + AD_BOT_BYTES * BOT_FRAMES;

fn build_mip_down2(buf: u8[:], src_off: i64, dst_off: i64, sw: i64, sh: i64) {
    let dw = sw / 2; let dh = sh / 2;
    for y in 0..dh {
        let sy = y * 2;
        for x in 0..dw {
            let sx = x * 2;
            let o00 = src_off + (sy * sw + sx) * 3;
            let o10 = o00 + 3;
            let o01 = src_off + ((sy + 1) * sw + sx) * 3;
            let o11 = o01 + 3;
            let doff = dst_off + (y * dw + x) * 3;
            for c in 0..3 {
                let s: i64 = (buf[o00 + c] as i64) + buf[o10 + c] + buf[o01 + c] + buf[o11 + c];
                buf[doff + c] = ((s + 2) >> 2) as! u8;
            }
        }
    }
}

fn build_slot_mips(buf: u8[:], base: i64, w: i64, h: i64) {
    let m1 = base + w * h * 3;
    let m2 = m1 + (w / 2) * (h / 2) * 3;
    build_mip_down2(buf, base, m1, w, h);
    build_mip_down2(buf, m1, m2, w / 2, h / 2);
}

fn build_ad_bank_custom(spec: const AdCreativeSpec&) -> linear SharedPage<u8>, bool {
    return build_shared<u8>(AD_BANK_BYTES) { pb =>
        let dst = page_slice_mut<u8>(pb);
        if spec.preset == 5 {
            fill_custom_ad(dst, 0, spec, 0);
            fill_custom_ad(dst, AD_STATIC_BYTES, spec, 1);
            for vf in 0..VIDEO_FRAMES { fill_custom_ad(dst, AD_STATIC_BYTES * (2 + vf), spec, 2); }
        } else if spec.preset == 1 {
            fill_static_ad(dst, 0, 0);
            fill_static_ad(dst, AD_STATIC_BYTES, 0);
            for vf in 0..VIDEO_FRAMES { fill_static_ad(dst, AD_STATIC_BYTES * (2 + vf), 0); }
        } else if spec.preset == 2 {
            fill_static_ad(dst, 0, 1);
            fill_static_ad(dst, AD_STATIC_BYTES, 1);
            for vf in 0..VIDEO_FRAMES { fill_static_ad(dst, AD_STATIC_BYTES * (2 + vf), 1); }
        } else if spec.preset == 3 {
            fill_video_ad_frame(dst, 0, 0);
            fill_video_ad_frame(dst, AD_STATIC_BYTES, 4);
            for vf in 0..VIDEO_FRAMES { fill_video_ad_frame(dst, AD_STATIC_BYTES * (2 + vf), vf); }
        } else if spec.preset == 4 {
            fill_static_ad(dst, 0, 2);
            fill_static_ad(dst, AD_STATIC_BYTES, 2);
            for vf in 0..VIDEO_FRAMES { fill_static_ad(dst, AD_STATIC_BYTES * (2 + vf), 2); }
        } else {
            fill_static_ad(dst, 0, 0);
            fill_static_ad(dst, AD_STATIC_BYTES, 1);
            for vf in 0..VIDEO_FRAMES { fill_video_ad_frame(dst, AD_STATIC_BYTES * (2 + vf), vf); }
        }
        for s in 0..(2 + VIDEO_FRAMES) { build_slot_mips(dst, AD_STATIC_BYTES * s, AD_W, AD_H); }
        let bot_base = AD_STATIC_BYTES * (2 + VIDEO_FRAMES);
        for bf in 0..BOT_FRAMES {
            let bo = bot_base + bf * AD_BOT_BYTES;
            fill_bot_ad_frame(dst, bo, bf, spec);
            build_slot_mips(dst, bo, BOT_AD_W, BOT_AD_H);
        }
        true
    };
}

fn build_ad_bank_shared() -> linear SharedPage<u8>, bool {
    let def_spec = AdCreativeSpec {};
    return build_ad_bank_custom(def_spec);
}

// ============================================================================
// 3. 8-DOF DLT Perspective Homography (`AtomicSnap<Homog8>`) + `OneEuro` Filter
// ============================================================================
struct Homog8 {
    h:     f64[8] = [0.0; 8],
    x0:    i64    = 0,
    y0:    i64    = 0,
    x1:    i64    = 0,
    y1:    i64    = 0,
    valid: bool   = false,
}

fn solve_homog_inv(qx: const f64[4]&, qy: const f64[4]&, out: Homog8&) -> bool {
    for k in 0..4 {
        if !gfork_ml::f64_is_finite(qx[k]) || !gfork_ml::f64_is_finite(qy[k]) { return false; }
    }
    let su: f64[4] = [0.0, 1.0, 1.0, 0.0];
    let sv: f64[4] = [0.0, 0.0, 1.0, 1.0];
    var a: f64[72] = [0.0; 72];
    for k in 0..4 {
        let x = qx[k]; let y = qy[k]; let u = su[k]; let v = sv[k];
        let r0 = (k * 2) * 9;
        a[r0 + 0] = x; a[r0 + 1] = y; a[r0 + 2] = 1.0;
        a[r0 + 6] = -u * x; a[r0 + 7] = -u * y; a[r0 + 8] = u;
        let r1 = (k * 2 + 1) * 9;
        a[r1 + 3] = x; a[r1 + 4] = y; a[r1 + 5] = 1.0;
        a[r1 + 6] = -v * x; a[r1 + 7] = -v * y; a[r1 + 8] = v;
    }
    for col in 0..8 {
        var piv = col;
        var best = abs(a[col * 9 + col]);
        for r in (col + 1)..8 {
            let av = abs(a[r * 9 + col]);
            if av > best { best = av; piv = r; }
        }
        if !(best >= 1.0e-12) { return false; }
        if piv != col {
            for j in col..9 {
                let tmp = a[col * 9 + j];
                a[col * 9 + j] = a[piv * 9 + j];
                a[piv * 9 + j] = tmp;
            }
        }
        let diag = a[col * 9 + col];
        for j in col..9 { a[col * 9 + j] /= diag; }
        for r in 0..8 {
            if r == col { continue; }
            let f = a[r * 9 + col];
            if f == 0.0 { continue; }
            for j in col..9 { a[r * 9 + j] -= f * a[col * 9 + j]; }
        }
    }
    var mn_x = qx[0]; var mx_x = qx[0];
    var mn_y = qy[0]; var mx_y = qy[0];
    for k in 1..4 {
        if qx[k] < mn_x { mn_x = qx[k]; }
        if qx[k] > mx_x { mx_x = qx[k]; }
        if qy[k] < mn_y { mn_y = qy[k]; }
        if qy[k] > mx_y { mx_y = qy[k]; }
    }
    for i in 0..8 {
        let v = a[i * 9 + 8];
        if !gfork_ml::f64_is_finite(v) { return false; }
        out.h[i] = v;
    }
    out.x0 = (clamp(mn_x, -1.0e6, 1.0e6) as! i64) - 2;
    out.y0 = (clamp(mn_y, -1.0e6, 1.0e6) as! i64) - 2;
    out.x1 = (clamp(mx_x, -1.0e6, 1.0e6) as! i64) + 3;
    out.y1 = (clamp(mx_y, -1.0e6, 1.0e6) as! i64) + 3;
    out.valid = true;
    return true;
}

struct AdBlendConfig {
    // External declarative ad-blending profile inspired by `dm-style` Guided Freedom (`ad_blend.cfg`)!
    oklab_temp_match:  f64 = 0.56, // 0..1: seasonal OKLab chroma-temperature match to local biome
    apca_contrast_cap: f64 = 72.0, // 40..90: polite perceptual APCA contrast ceiling (no blinding stickers!)
    chroma_scale:      f64 = 0.88, // 0.5..1.3: OKLCH chroma harmony scaling
    mist_veil_weight:  f64 = 0.62, // 0..1: Koschmieder seasonal snow/steam/rain mist integration
    grain_weathering:  f64 = 0.20, // 0..1: subtle physical shadow/surface weathering
    opacity_max:       f64 = 0.94, // 0.5..1.0: global ad subtlety cap
}

pure fn blend_profile_preset(name: const u8[:]) -> AdBlendConfig {
    if name == "clarity" {
        return AdBlendConfig { oklab_temp_match: 0.30, apca_contrast_cap: 82.0, chroma_scale: 1.05, mist_veil_weight: 0.45, grain_weathering: 0.12, opacity_max: 0.98 };
    } else if name == "subtle" {
        return AdBlendConfig { oklab_temp_match: 0.78, apca_contrast_cap: 52.0, chroma_scale: 0.72, mist_veil_weight: 0.92, grain_weathering: 0.35, opacity_max: 0.84 };
    } else if name == "vivid" {
        return AdBlendConfig { oklab_temp_match: 0.25, apca_contrast_cap: 86.0, chroma_scale: 1.18, mist_veil_weight: 0.35, grain_weathering: 0.10, opacity_max: 0.98 };
    }
    return AdBlendConfig {}; // `cinema` default (balanced moody OKLab seasonal integration)
}

fn parse_simple_f64(s: const u8[:]) -> f64, bool {
    var i: i64 = 0;
    while i < s.len && (s[i] == ' ' || s[i] == '\t') { i += 1; }
    if i >= s.len { return 0.0, false; }
    var neg = false;
    if s[i] == '-' { neg = true; i += 1; }
    var int_p:  f64 = 0.0;
    var frac_p: f64 = 0.0;
    var frac_d: f64 = 1.0;
    var in_f = false;
    var any_d = false;
    while i < s.len {
        let c = s[i];
        if c >= '0' && c <= '9' {
            any_d = true;
            let d = (c - '0') as f64;
            if in_f { frac_d *= 10.0; frac_p += d / frac_d; }
            else { int_p = int_p * 10.0 + d; }
        } else if c == '.' && !in_f {
            in_f = true;
        } else if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
            break;
        } else {
            return 0.0, false;
        }
        i += 1;
    }
    if !any_d { return 0.0, false; }
    let v = int_p + frac_p;
    if !gfork_ml::f64_is_finite(v) { return 0.0, false; }
    return if neg { -v } else { v }, true;
}

pure fn clamp_f64_safe(v: f64, lo: f64, hi: f64) -> f64 {
    return if v >= lo && v <= hi { v } else if v > hi { hi } else { lo };
}

fn trim_ws(s: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b: i64 = s.len;
    while a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r') { a += 1; }
    while b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r') { b -= 1; }
    return s[a..b];
}

// Inlined default `dm-style` declarative ad-blend config (folded from `ad_blend.cfg`; `--blend-cfg <path>` overrides!)
const DEFAULT_AD_BLEND_CFG: const u8[:] = "profile = cinema\noklab_temp_match = 0.56\napca_contrast_cap = 72.0\nchroma_scale = 0.88\nmist_veil_weight = 0.62\ngrain_weathering = 0.20\nopacity_max = 0.94\n";

fn parse_blend_cfg(data: const u8[:], out: AdBlendConfig&) -> bool {
    var i: i64 = 0;
    while i < data.len {
        var j = i;
        while j < data.len && data[j] != '\n' { j += 1; }
        let line = trim_ws(data[i..j]);
        i = j + 1;
        if line.len == 0 || line[0] == '#' { continue; }
        var eq: i64 = -1;
        for k in 0..line.len { if line[k] == '=' { eq = k; break; } }
        if eq <= 0 { continue; }
        let key = trim_ws(line[0..eq]);
        let val = trim_ws(line[(eq + 1)..line.len]);
        if key == "profile" {
            out = blend_profile_preset(val);
        } else {
            let fv, fok = parse_simple_f64(val);
            if !fok { continue; }
            if key == "oklab_temp_match" { out.oklab_temp_match = clamp(fv, 0.0, 1.0); }
            else if key == "apca_contrast_cap" { out.apca_contrast_cap = clamp(fv, 30.0, 95.0); }
            else if key == "chroma_scale" { out.chroma_scale = clamp(fv, 0.4, 1.4); }
            else if key == "mist_veil_weight" { out.mist_veil_weight = clamp(fv, 0.0, 1.0); }
            else if key == "grain_weathering" { out.grain_weathering = clamp(fv, 0.0, 1.0); }
            else if key == "opacity_max" { out.opacity_max = clamp(fv, 0.3, 1.0); }
        }
    }
    return true;
}

fn load_default_blend_cfg(out: AdBlendConfig&) -> bool =
    parse_blend_cfg(DEFAULT_AD_BLEND_CFG, out);

// Loads external `ad_blend.cfg` key=value settings (gracefully preserves defaults if file not found).
fn load_blend_cfg(path: const u8[:], out: AdBlendConfig&) -> bool {
    let data, ok = read_file(path);
    if !ok { return false; }
    return parse_blend_cfg(data[..], out);
}

struct P3TuneConfig {
    // 54B-META-TUNER + MagSaviTest Certified Stitchless Pareto Knee (`PARETO_ND_14`: `J_stab=1.168`, `p3_ms=3.5ms`, `spans=0`!):
    grid_stride:       i64 = 2,      // {2, 3, 4} Stage-1 coarse discovery stride (catches thin column slivers & distant mirrors!)
    surf_thresh:       f64 = 0.166,  // Stage-1 P3SurfDet logit
    double_check_band: f64 = 0.98,   // Stage-4A 2nd-MLP refinement uncertainty band
    occ_bias:          f64 = 0.15,   // Stage-4A P3OccMlp foreground-protection bias (zero bleed + zero spanning!)
    carrier_min:       i64 = 7,      // Stage-4A fast carrier skip cutoff
    stat_cut:          f64 = 15.78,  // Zero-overshoot coupled centroid/shape filter smoothness
    stat_beta:         f64 = 0.95,   // MAP temporal slope prior (`lambda_s = 570`) for rock-solid edge angles!
    bot_cut:           f64 = 14.00,  // Zero-overshoot moving bot-back lockstep responsiveness
    crater_lock:       f64 = 0.72,   // Static partial-destruction / occlusion quad anchor ratio
}

pure fn default_pass2_cfg() -> P3TuneConfig {
    return P3TuneConfig {
        grid_stride: 4, surf_thresh: 0.35, double_check_band: 1.80, occ_bias: 0.0,
        carrier_min: 8, stat_cut: 1.6, stat_beta: 0.04, bot_cut: 4.5, crater_lock: 0.72,
    };
}

// ============================================================================
// 4. Black-Box P3 Engine State (0 Heap Allocs in Hot Frame Loop!)
// ============================================================================
struct TrackedSlot {
    active:    bool          = false,
    cls:       i64           = 0, // 1=static billboard, 2=moving bot-back
    ad_kind:   i64           = 0, // 0=static0, 1=video, 2=static1, 3=bot_ad
    cx:        f64           = 0.0,
    cy:        f64           = 0.0,
    area:      i64           = 0,
    peak_area: i64           = 0,
    last_span: f64           = 0.0,
    last_qx:   f64[4]        = [0.0; 4],
    last_qy:   f64[4]        = [0.0; 4],
    missed:    i64           = 0,
    hg:        Homog8        = Homog8 {},
    sm:        AdSlotMachine = AdSlotMachine {},
}

struct DetBlob {
    cls:  i64    = 0,
    area: i64    = 0,
    cx:   f64    = 0.0,
    cy:   f64    = 0.0,
    qx:   f64[4] = [0.0; 4],
    qy:   f64[4] = [0.0; 4],
}

struct P3FrameTelemetry {
    pipe_ms:         f64  = 0.0,
    static_slots:    i64  = 0,
    bot_slots:       i64  = 0,
    replaced_static: i64  = 0,
    replaced_bot:    i64  = 0,
    occluded_fg_px:  i64  = 0,
    crc_risk_hi:     f64  = 0.0,
    uv_drift_px:     f64  = 0.0,
    uv_jump:         f64  = 0.0,
    sim_lag_frames:  i64  = 0,
    sla_breach:      bool = false,
}

root struct P3StreamEngine {
    w:            i64                      = 0,
    h:            i64                      = 0,
    gw:           i64                      = 0,
    gh:           i64                      = 0,
    campaign:     i64                      = 0,
    target_ms:    f64                      = 8.5,
    cfg:          P3TuneConfig             = P3TuneConfig {},
    blend:        AdBlendConfig            = AdBlendConfig {},
    prev_fb:      u32[>..]                 = [],
    has_prev:     bool                     = false,
    grid_cls:     u8[>..]                  = [],
    grid_vis:     u8[>..]                  = [],
    bfs_q:        i32[>..]                 = [],
    comp_gx:      i32[>..]                 = [], // Pre-alloc BFS + twin-bot split scratch (0 hot allocs!)
    comp_gy:      i32[>..]                 = [],
    split_lx:     i32[>..]                 = [],
    split_ly:     i32[>..]                 = [],
    split_rx:     i32[>..]                 = [],
    split_ry:     i32[>..]                 = [],
    raw_matte:    u8[>..]                  = [],
    roi_out_px:   u32[>..]                 = [], // Pre-alloc 12-thread Stage-4B f32 blend buffer (0 hot allocs!)
    roi_out_mv:   u8[>..]                  = [],
    slot_map:     u16[>..]                 = [], // Per-pixel 1-based TrackedSlot ID for Visual-VOPR 1:1 purity!
    slots:        TrackedSlot[MAX_SLOTS]   = [TrackedSlot {}; MAX_SLOTS],
    crc:          gfork_opt::CrcCalibrator = gfork_opt::CrcCalibrator {},
    dtaci:        gfork_opt::DtAciGuard    = gfork_opt::DtAciGuard {},
    cw:           ilp::CreditWindow        = ilp::credit_new(2),
    rope:         ilp::DbrRope             = ilp::DbrRope {},
    snap_primary: AtomicSnap<Homog8>       = atomic_snap_init<Homog8>(Homog8 {}),
    total_frames: i64                      = 0,
    total_breach: i64                      = 0,
}

fn engine_reset_cfg(st: P3StreamEngine&, cfg: const P3TuneConfig&) {
    st.cfg = cfg;
    let gs = clamp(st.cfg.grid_stride, 2, 4);
    st.cfg.grid_stride = gs;
    st.gw = (st.w + gs - 1) / gs;
    st.gh = (st.h + gs - 1) / gs;
    st.has_prev = false;
    for i in 0..MAX_SLOTS {
        st.slots[i] = TrackedSlot { sm: AdSlotMachine { id: i + 1, .. }, .. };
    }
    let grid: f64[8] = [0.90, 0.94, 0.96, 0.97, 0.98, 0.985, 0.99, 0.995];
    gfork_opt::crc_init(st.crc, 0.05, 1.0, grid[..]);
    st.dtaci = gfork_opt::DtAciGuard {};
    st.cw = ilp::credit_new(2);
    st.rope = ilp::dbr_new();
    st.snap_primary = atomic_snap_init<Homog8>(Homog8 {});
    st.total_frames = 0;
    st.total_breach = 0;
}

fn engine_init(st: P3StreamEngine&, w: i64, h: i64) {
    if w <= 0 || h <= 0 || w > 8192 || h > 8192 {
        st.w = 0; st.h = 0;
        return;
    }
    st.w = w; st.h = h;
    st.target_ms = if w >= 1280 { 11.0 } else { 8.5 };
    let max_gw = (w + 1) / 2;
    let max_gh = (h + 1) / 2;
    st.prev_fb.resize(w * h, 0);
    st.grid_cls.resize(max_gw * max_gh, 0);
    st.grid_vis.resize(max_gw * max_gh, 0);
    st.bfs_q.resize(max_gw * max_gh, 0);
    st.comp_gx.resize(max_gw * max_gh, 0); st.comp_gx.clear();
    st.comp_gy.resize(max_gw * max_gh, 0); st.comp_gy.clear();
    st.split_lx.resize(max_gw * max_gh, 0); st.split_lx.clear();
    st.split_ly.resize(max_gw * max_gh, 0); st.split_ly.clear();
    st.split_rx.resize(max_gw * max_gh, 0); st.split_rx.clear();
    st.split_ry.resize(max_gw * max_gh, 0); st.split_ry.clear();
    st.raw_matte.resize(w * h, 0);
    st.roi_out_px.resize(w * h, 0);
    st.roi_out_mv.resize(w * h, 0);
    st.slot_map.resize(w * h, 0);
    let def_cfg = P3TuneConfig {};
    engine_reset_cfg(st, def_cfg);
}

// ============================================================================
// 5. STRICTLY BLACK-BOX LIVE VIDEO STREAM ENTRY POINT (`0` Game Imports!)
//    Takes ONLY raw livestream `raw_fb: const u32[:]` (as received from OBS/Twitch/Kick),
//    discovers static billboards + moving bot-back holo-plates, tracks 8-DOF homographies,
//    computes 2-stage T-MAC int4 + Futamura MLP occlusion matte, physically relights &
//    composites arbitrary static + 16-frame animated video + bot-back consumer ads!
// ============================================================================
// Koschmieder fog- & warm-sconce-invariant pixel carrier test (`cls=1` slate-teal static, `cls=2` oxblood-plum bot-back)
pure fn px_carrier_pair(p0: u32, cls: i64) -> i64, i64 {
    let r_i: i64 = (p0 >> 16) & 255;
    let g_i: i64 = (p0 >> 8) & 255;
    let b_i: i64 = p0 & 255;
    let car = if cls == 1 { (g_i + b_i) - 2 * r_i } else { (r_i + b_i) - 2 * g_i };
    let lsum = max(24, r_i + g_i + b_i);
    return car, (car * 256) / lsum;
}

pure fn px_is_warm_panel(p0: u32, cls: i64) -> bool {
    if cls != 1 { return false; }
    let r_i: i64 = (p0 >> 16) & 255;
    let g_i: i64 = (p0 >> 8) & 255;
    let b_i: i64 = p0 & 255;
    // Preserves bright warm-sconce-lit pale cyan panels while strictly rejecting gray/tan limestone walls & fireballs!
    return b_i >= 105 && (g_i + b_i) >= 230 && (g_i - r_i) >= -4 && (b_i - r_i) >= -8;
}

// Unified Stage-1 / Stage-2 BFS / Edge-Snap / Stage-4A carrier parity predicate!
// Fixes Phase-A Visual-VOPR `INST_UNDERCOV(I1)` where warm-sconce-lit banner corners failed `can_step_bfs`.
pure fn px_pass_carrier(p0: u32, cls: i64, min_car: i64, min_rel: i64) -> bool {
    let car, rel = px_carrier_pair(p0, cls);
    return car >= min_car || rel >= min_rel || px_is_warm_panel(p0, cls);
}

// Detects bright neutral or frost-tinted Winter snow (`r,g,b >= 130` & low chroma) so BFS never bridges snow walls!
pure fn px_is_neutral_snow(p0: u32) -> bool {
    let r_i: i64 = (p0 >> 16) & 255;
    let g_i: i64 = (p0 >> 8) & 255;
    let b_i: i64 = p0 & 255;
    if r_i < 125 || g_i < 130 || b_i < 135 { return false; }
    let cmax = max(r_i, max(g_i, b_i));
    let cmin = min(r_i, min(g_i, b_i));
    return (cmax - cmin) <= 28;
}

// Gradient-Barrier BFS gate: checks the exact midpoint pixel in `raw_fb` between two grid cells.
// Hard-blocks BFS across dark steel frames, bot backpack borders, or bright snow/concrete gaps so two
// adjacent bots or nearby billboards NEVER merge into one spanned ad, while preserving warm-sconce corners!
pure fn can_step_bfs(raw_fb: const u32[:], w: i64, h: i64,
                     x1: i64, y1: i64, x2: i64, y2: i64, cls: i64, allow_warm: bool) -> bool {
    let mx = clamp((x1 + x2) / 2, 0, w - 1);
    let my = clamp((y1 + y2) / 2, 0, h - 1);
    let p = raw_fb[my * w + mx];
    let car, rel = px_carrier_pair(p, cls);
    // `allow_warm` (1-cell adjacent step between two already-classified cells) allows warm-sconce pale panels
    // so lit mirror/plaza billboard corners never fracture; 2-cell bridges stay strict against snow/gaps!
    if allow_warm { return car >= 5 || rel >= 16 || px_is_warm_panel(p, cls); }
    return (car >= 7 || rel >= 18) && !px_is_neutral_snow(p);
}

pure fn cross2d(ax: f64, ay: f64, bx: f64, by: f64, cx: f64, cy: f64) -> f64 {
    return (bx - ax) * (cy - ay) - (by - ay) * (cx - ax);
}

// Temporal CW cyclic alignment: chooses the upright CW rotation (`top < bot` & `left < right`) minimizing L2 corner
// distance to previous frame so moving bots & oblique billboards NEVER flip 90/180 deg sideways!
fn align_quad_temporal(qx: f64[4]&, qy: f64[4]&, last_qx: const f64[4]&, last_qy: const f64[4]&) {
    var best_r:  i64 = 0;
    var best_d2: f64 = 1.0e30;
    for r in 0..4 {
        let top_y = 0.5 * (qy[r] + qy[(r + 1) & 3]);
        let bot_y = 0.5 * (qy[(r + 2) & 3] + qy[(r + 3) & 3]);
        let lft_x = 0.5 * (qx[r] + qx[(r + 3) & 3]);
        let rgt_x = 0.5 * (qx[(r + 1) & 3] + qx[(r + 2) & 3]);
        if top_y >= bot_y || lft_x >= rgt_x { continue; }
        var d2: f64 = 0.0;
        for k in 0..4 {
            let s = (k + r) & 3;
            let dx = qx[s] - last_qx[k];
            let dy = qy[s] - last_qy[k];
            d2 += dx * dx + dy * dy;
        }
        if d2 < best_d2 { best_d2 = d2; best_r = r; }
    }
    if best_r != 0 {
        let ox = qx; let oy = qy;
        for k in 0..4 {
            let s = (k + best_r) & 3;
            qx[k] = ox[s]; qy[k] = oy[s];
        }
    }
}

// Fits a robust outer supporting line `v = a * u + b` to sorted envelope points `(u[0..n], v[0..n])`:
//   1. Builds the 1D outer convex hull (`want_min=true`: lower-v envelope; `want_min=false`: upper-v envelope).
//   2. Evaluates all hull-vertex chords within `|slope| <= slope_cap`, maximizing inlier support & span
//      while penalizing points outside the supporting half-space (automatically bridges craters & bot notches!).
//   3. Refits with exact 1-pass OLS over all inliers within `±2.6 px` for smooth sub-pixel continuity!
fn fit_support_line(u: const f64[:], v: const f64[:], n: i64,
                    want_min: bool, slope_cap: f64) -> f64, f64, bool {
    if n < 2 || n > u.len || n > v.len {
        let fb = if n >= 1 && v.len >= 1 && gfork_ml::f64_is_finite(v[0]) { v[0] } else { 0.0 };
        return 0.0, fb, false;
    }
    var hu: f64[256] = [0.0; 256];
    var hv: f64[256] = [0.0; 256];
    var hn: i64      = 0;
    for i in 0..n {
        let ui = u[i]; let vi = v[i];
        if !gfork_ml::f64_is_finite(ui) || !gfork_ml::f64_is_finite(vi) { continue; }
        if want_min {
            // Lower-v convex envelope: keep left turns (`cross > 0`), pop `cross <= 0`
            while hn >= 2 && cross2d(hu[hn - 2], hv[hn - 2], hu[hn - 1], hv[hn - 1], ui, vi) <= 0.0 {
                hn -= 1;
            }
        } else {
            // Upper-v convex envelope: keep right turns (`cross < 0`), pop `cross >= 0`
            while hn >= 2 && cross2d(hu[hn - 2], hv[hn - 2], hu[hn - 1], hv[hn - 1], ui, vi) >= 0.0 {
                hn -= 1;
            }
        }
        if hn < 256 { hu[hn] = ui; hv[hn] = vi; hn += 1; }
    }
    if hn < 2 { return 0.0, if hn == 1 { hv[0] } else { 0.0 }, hn == 1; }
    // Evenly subsample <= 16 hull vertices spanning `[0..hn-1]` (always including endpoints 0 and hn-1!)
    var su_h: f64[16] = [0.0; 16];
    var sv_h: f64[16] = [0.0; 16];
    let h_lim = min(hn, 16);
    if hn <= 16 {
        for k in 0..hn { su_h[k] = hu[k]; sv_h[k] = hv[k]; }
    } else {
        for k in 0..16 {
            let idx = (k * (hn - 1)) / 15;
            su_h[k] = hu[idx]; sv_h[k] = hv[idx];
        }
    }
    var best_a:  f64 = 0.0;
    var best_b:  f64 = 0.0;
    var best_sc: f64 = -1.0e30;
    var found = false;
    let m_step = max(1, n / 64);
    for i in 0..h_lim {
        for j in (i + 1)..h_lim {
            let du = su_h[j] - su_h[i];
            if du < 2.0 { continue; }
            let a = (sv_h[j] - sv_h[i]) / du;
            if !gfork_ml::f64_is_finite(a) || abs(a) > slope_cap { continue; }
            let b = sv_h[i] - a * su_h[i];
            if !gfork_ml::f64_is_finite(b) { continue; }
            var inl:   i64 = 0;
            var out_n: i64 = 0;
            var u_lo:  f64 = 1.0e9;
            var u_hi:  f64 = -1.0e9;
            var m:     i64 = 0;
            while m < n {
                let pred = a * u[m] + b;
                let diff = v[m] - pred;
                if abs(diff) <= 2.4 {
                    inl += 1;
                    if u[m] < u_lo { u_lo = u[m]; }
                    if u[m] > u_hi { u_hi = u[m]; }
                } else if (want_min && diff < -2.6) || (!want_min && diff > 2.6) {
                    out_n += 1;
                }
                m += m_step;
            }
            let sp = if inl >= 2 { u_hi - u_lo } else { 0.0 };
            let sc = (inl * m_step) * 3.0 + sp * 0.35 - (out_n * m_step) * 8.0;
            if sc > best_sc {
                best_sc = sc; best_a = a; best_b = b; found = true;
            }
        }
    }
    if !found {
        var ext_v = v[0];
        for i in 1..n {
            if (want_min && v[i] < ext_v) || (!want_min && v[i] > ext_v) { ext_v = v[i]; }
        }
        return 0.0, ext_v, gfork_ml::f64_is_finite(ext_v);
    }
    // 2-pass continuous Huber-IRLS refit with gentle span-adaptive slope ridge:
    // eliminates hard-threshold OLS snapping & small-edge angle jitter while staying exact on wide billboards!
    var cur_a = best_a; var cur_b = best_b;
    for _pass in 0..2 {
        var sw:  f64 = 0.0; var su: f64 = 0.0; var sv: f64 = 0.0;
        var suu: f64 = 0.0; var suv: f64 = 0.0;
        for m in 0..n {
            let r = abs(v[m] - (cur_a * u[m] + cur_b));
            if !(r <= 4.2) { continue; }
            let wt: f64 = if r <= 1.2 { 1.0 } else { 1.2 / r };
            sw += wt; su += wt * u[m]; sv += wt * v[m];
            suu += wt * u[m] * u[m]; suv += wt * u[m] * v[m];
        }
        if sw >= 2.0 {
            let mu = su / sw; let mv = sv / sw;
            let var_u = suu - sw * mu * mu;
            // Gentle ridge (`+22.0`) damps noisy slopes on tiny `<=16 px` distant edges, `<0.1%` effect on wide edges!
            let den = var_u + 22.0;
            if den > 1.0e-3 {
                let a_ls = (suv - sw * mu * mv) / den;
                let b_ls = mv - a_ls * mu;
                if gfork_ml::f64_is_finite(a_ls) && gfork_ml::f64_is_finite(b_ls) && abs(a_ls) <= slope_cap {
                    cur_a = a_ls; cur_b = b_ls;
                }
            }
        }
    }
    return cur_a, cur_b, true;
}

// Validates strict CW convexity, non-degenerate interior angles (`sin >= min_sin`), positive all-4-corner
// Jacobian, and bounded perspective pinch (`det_max / det_min <= max_pratio`).
fn quad_geom_valid(tx: const f64[4]&, ty: const f64[4]&, min_sin: f64, max_pratio: f64) -> bool {
    for i in 0..4 {
        let j = (i + 1) & 3;
        let k = (i + 2) & 3;
        let ux = tx[j] - tx[i]; let uy = ty[j] - ty[i];
        let vx = tx[k] - tx[j]; let vy = ty[k] - ty[j];
        let cr = ux * (ty[k] - ty[i]) - uy * (tx[k] - tx[i]);
        let lu = sqrt(ux * ux + uy * uy);
        let lv = sqrt(vx * vx + vy * vy);
        if !(cr > 1.0) || !(lu >= 2.0) || !(lv >= 2.0) || !((cr / (lu * lv)) >= min_sin) { return false; }
    }
    var test_hg = Homog8 {};
    if !solve_homog_inv(tx, ty, test_hg) { return false; }
    var d_min = 1.0e30; var d_max = 0.0;
    for k in 0..4 {
        let dk = gfork_opt::vis_homog_det_j(test_hg.h, tx[k], ty[k]);
        if !(dk > 0.0) { return false; }
        if dk < d_min { d_min = dk; }
        if dk > d_max { d_max = dk; }
    }
    return d_min > 0.0 && (d_max / d_min) <= max_pratio;
}

// Extends a quad from anchor points `(ax_t, ay_t)` (top) and `(ax_b, ay_b)` (bottom) across `[nx0..nx1]` / `[nx3..nx2]`
// using perspective slopes `(mt, mb)`, accepting ONLY strictly convex non-degenerate homographies (`max_pratio` bound).
fn extend_quad_anchored_slope(ax_t: f64, ay_t: f64, ax_b: f64, ay_b: f64,
                              nx0: f64, nx1: f64, nx2: f64, nx3: f64,
                              mt:  f64, mb: f64, h: i64,
                              out_x: f64[4]&, out_y: f64[4]&, max_pratio: f64 = 26.0) -> bool {
    let max_y = (h - 1) * 1.0;
    let ny0 = clamp(ay_t + mt * (nx0 - ax_t), 0.0, max_y);
    let ny1 = clamp(ay_t + mt * (nx1 - ax_t), 0.0, max_y);
    let ny2 = clamp(ay_b + mb * (nx2 - ax_b), 0.0, max_y);
    let ny3 = clamp(ay_b + mb * (nx3 - ax_b), 0.0, max_y);
    if !(ny3 > ny0 + 6.0 && ny2 > ny1 + 6.0 && nx1 > nx0 + 6.0 && nx2 > nx3 + 6.0) { return false; }
    let cx: f64[4] = [nx0, nx1, nx2, nx3];
    let cy: f64[4] = [ny0, ny1, ny2, ny3];
    if !quad_geom_valid(cx, cy, 0.24, max_pratio) { return false; }
    out_x = cx; out_y = cy;
    return true;
}

// Extends `pri`'s top/bottom perspective lines across `[nx0, nx1]` (top) and `[nx3, nx2]` (bottom).
fn extend_quad_collinear(pri_x: const f64[4]&, pri_y: const f64[4]&,
                         nx0: f64, nx1: f64, nx2: f64, nx3: f64, h: i64,
                         out_x: f64[4]&, out_y: f64[4]&) -> bool {
    let tw = pri_x[1] - pri_x[0];
    let bw = pri_x[2] - pri_x[3];
    if !(tw >= 8.0 && bw >= 8.0) { return false; }
    return extend_quad_anchored_slope(pri_x[0], pri_y[0], pri_x[3], pri_y[3], nx0, nx1, nx2, nx3,
                                      (pri_y[1] - pri_y[0]) / tw, (pri_y[2] - pri_y[3]) / bw, h, out_x, out_y, 26.0);
}

// Joint 2-fragment OLS collinear quad fit across all 4 endpoints of `(lx, ly)` + `(rx, ry)` (`65..95 px` column gaps).
fn fit_joint_collinear_quad(lx: const f64[4]&, ly: const f64[4]&,
                            rx: const f64[4]&, ry: const f64[4]&, h: i64,
                            out_x: f64[4]&, out_y: f64[4]&) -> bool {
    let tx: f64[4] = [lx[0], lx[1], rx[0], rx[1]];
    let ty: f64[4] = [ly[0], ly[1], ry[0], ry[1]];
    let bx: f64[4] = [lx[3], lx[2], rx[3], rx[2]];
    let by: f64[4] = [ly[3], ly[2], ry[3], ry[2]];
    var stx = 0.0; var sty = 0.0; var stxx = 0.0; var stxy = 0.0;
    var sbx = 0.0; var sby = 0.0; var sbxx = 0.0; var sbxy = 0.0;
    for k in 0..4 {
        stx += tx[k]; sty += ty[k]; stxx += tx[k] * tx[k]; stxy += tx[k] * ty[k];
        sbx += bx[k]; sby += by[k]; sbxx += bx[k] * bx[k]; sbxy += bx[k] * by[k];
    }
    let dt = 4.0 * stxx - stx * stx;
    let db = 4.0 * sbxx - sbx * sbx;
    if !(dt >= 64.0 && db >= 64.0) { return false; }
    let mt = (4.0 * stxy - stx * sty) / dt;
    let bt = (sty - mt * stx) * 0.25;
    let mb = (4.0 * sbxy - sbx * sby) / db;
    let bb = (sby - mb * sbx) * 0.25;
    if !gfork_ml::f64_is_finite(mt) || !gfork_ml::f64_is_finite(mb) || abs(mt) > 1.35 || abs(mb) > 1.35 { return false; }
    return extend_quad_anchored_slope(0.0, bt, 0.0, bb, lx[0], rx[1], rx[2], lx[3], mt, mb, h, out_x, out_y, 24.0);
}

// Intersects `y = a_h * x + b_h` (top/bottom line) with `x = a_v * y + b_v` (left/right line).
pure fn intersect_hv_lines(a_h: f64, b_h: f64, a_v: f64, b_v: f64) -> f64, f64, bool {
    let den = 1.0 - a_h * a_v;
    if abs(den) < 0.12 { return 0.0, 0.0, false; }
    let y = (a_h * b_v + b_h) / den;
    let x = a_v * y + b_v;
    if !gfork_ml::f64_is_finite(x) || !gfork_ml::f64_is_finite(y) { return 0.0, 0.0, false; }
    return x, y, true;
}

// Unified 1-px outward carrier-edge march + continuous linear zero-crossing interpolation!
// Works horizontally (`horiz=true`) or vertically (`horiz=false`), moving in `dir = -1` (left/top) or `+1` (right/bottom).
pure fn march_subpx_edge(raw_fb: const u32[:], w: i64, h: i64, cls: i64,
                         start_p: i64, fixed_q: i64, horiz: bool, dir: i64, lim: i64) -> f64 {
    let lim_hi = if horiz { w } else { h };
    var p = clamp(start_p, 0, lim_hi - 1);
    for _ in 0..lim {
        let np = p + dir;
        if np < 0 || np >= lim_hi { break; }
        let idx = if horiz { fixed_q * w + np } else { np * w + fixed_q };
        if px_pass_carrier(raw_fb[idx], cls, 6, 17) { p = np; } else { break; }
    }
    let out_p = p + dir;
    if out_p >= 0 && out_p < lim_hi {
        let idx_in = if horiz { fixed_q * w + p } else { p * w + fixed_q };
        let idx_out = if horiz { fixed_q * w + out_p } else { out_p * w + fixed_q };
        let ci, _ = px_carrier_pair(raw_fb[idx_in], cls);
        let co, _ = px_carrier_pair(raw_fb[idx_out], cls);
        if ci > co {
            let frac = clamp((ci - 6.0) / max(1.0, (ci - co) as f64), if dir < 0 { 0.0 } else { 0.05 }, if dir < 0 { 0.95 } else { 1.0 });
            return if dir < 0 { p - frac } else { p + frac };
        }
    }
    return if dir < 0 { p * 1.0 } else { p + 1.0 };
}

// 4-SUPPORTING-LINE PROJECTIVE QUAD FITTER (Zero Triangular Slicing, Zero Integer Edge-Push Oscillation!):
//   1. Extracts exact 1-px refined 4-side boundary envelopes (`lx, rx` per row; `ty, by` per col) directly in `raw_fb`.
//   2. Fits the 4 supporting boundary lines (`L_T, L_B, L_L, L_R`) via outer-hull max-inlier RANSAC + Huber-IRLS refit.
//   3. Intersects pairwise to obtain canonical `(TL, TR, BR, BL)` — extrapolating corners cleanly behind
//      occluding bots/craters while eliminating 90-degree `x+y` corner-permutation flips!
fn fit_convex_quad(comp_gx: const i32[:], comp_gy: const i32[:], cnt: i64,
                   gs: i64, cls: i64, raw_fb: const u32[:], w: i64, h: i64) -> DetBlob {
    var min_gy: i64 = 1000000; var max_gy: i64 = -1000000;
    var min_gx: i64 = 1000000; var max_gx: i64 = -1000000;
    var sx:     f64 = 0.0; var sy: f64 = 0.0;
    let half_gs = gs / 2;
    for i in 0..cnt {
        let gx = comp_gx[i] as i64;
        let gy = comp_gy[i] as i64;
        if gx < min_gx { min_gx = gx; }
        if gx > max_gx { max_gx = gx; }
        if gy < min_gy { min_gy = gy; }
        if gy > max_gy { max_gy = gy; }
        sx += gx * gs + half_gs;
        sy += gy * gs + half_gs;
    }
    let span_gx = max(1, max_gx - min_gx + 1);
    let span_gy = max(1, max_gy - min_gy + 1);
    let lim_x0 = max(0.0, (w - 3) * 1.0);
    let lim_y0 = max(0.0, (h - 3) * 1.0);
    let lim_x1 = max(2.0, (w - 1) * 1.0);
    let lim_y1 = max(2.0, (h - 1) * 1.0);
    let bx0_raw = clamp((min_gx * gs) as f64, 0.0, lim_x0);
    let bx1_raw = clamp((max_gx * gs + gs) as f64, bx0_raw + 2.0, lim_x1);
    let by0_raw = clamp((min_gy * gs) as f64, 0.0, lim_y0);
    let by1_raw = clamp((max_gy * gs + gs) as f64, by0_raw + 2.0, lim_y1);
    let cell_scale_sq = (4.0 * 4.0) / ((gs * gs) as f64);
    let norm_area = max(1, (cnt / cell_scale_sq) as! i64);

    // Compact distant bot-backs / tiny fragments (`< 18 px` wide or `< 14 px` tall): sub-pixel tight rect
    // Marches outward from each extremum's OWN row/col (never a single mid-line that can hit the center crosshair!)
    if span_gx * gs < 18 || span_gy * gs < 14 || span_gx < 3 || span_gy < 3 {
        var ly_e = min_gy; var ry_e = min_gy; var tx_e = min_gx; var bx_e = min_gx;
        for i in 0..cnt {
            let gx = comp_gx[i] as i64; let gy = comp_gy[i] as i64;
            if gx == min_gx { ly_e = gy; }
            if gx == max_gx { ry_e = gy; }
            if gy == min_gy { tx_e = gx; }
            if gy == max_gy { bx_e = gx; }
        }
        let lim = gs + 2;
        let fl = march_subpx_edge(raw_fb, w, h, cls, min_gx * gs + half_gs, clamp(ly_e * gs + half_gs, 0, h - 1), true, -1, lim);
        let fr = march_subpx_edge(raw_fb, w, h, cls, max_gx * gs + half_gs, clamp(ry_e * gs + half_gs, 0, h - 1), true, 1, lim);
        let ft = march_subpx_edge(raw_fb, w, h, cls, min_gy * gs + half_gs, clamp(tx_e * gs + half_gs, 0, w - 1), false, -1, lim);
        let fb_e = march_subpx_edge(raw_fb, w, h, cls, max_gy * gs + half_gs, clamp(bx_e * gs + half_gs, 0, w - 1), false, 1, lim);
        let fx0 = clamp(fl, 0.0, lim_x0);
        let fx1 = clamp(fr, fx0 + 2.0, lim_x1);
        let fy0 = clamp(ft, 0.0, lim_y0);
        let fy1 = clamp(fb_e, fy0 + 2.0, lim_y1);
        return DetBlob {
            cls: cls, area: norm_area, cx: sx / max(1, cnt), cy: sy / max(1, cnt),
            qx:  [fx0, fx1, fx1, fx0], qy: [fy0, fy0, fy1, fy1],
        };
    }

    // Bucket row & col extrema into <= 256 slots (handles any resolution up to 4K without truncation!)
    let step_y = max(1, (span_gy + 255) / 256);
    let step_x = max(1, (span_gx + 255) / 256);
    let nb_y = min(256, (span_gy + step_y - 1) / step_y);
    let nb_x = min(256, (span_gx + step_x - 1) / step_x);
    var rmin: i64[256] = [1000000; 256];
    var rmax: i64[256] = [-1000000; 256];
    var cmin: i64[256] = [1000000; 256];
    var cmax: i64[256] = [-1000000; 256];
    for i in 0..cnt {
        let gx = comp_gx[i] as i64;
        let gy = comp_gy[i] as i64;
        let by = clamp((gy - min_gy) / step_y, 0, nb_y - 1);
        let bx = clamp((gx - min_gx) / step_x, 0, nb_x - 1);
        if gx < rmin[by] { rmin[by] = gx; }
        if gx > rmax[by] { rmax[by] = gx; }
        if gy < cmin[bx] { cmin[bx] = gy; }
        if gy > cmax[bx] { cmax[bx] = gy; }
    }

    // Exact sub-pixel continuous carrier zero-crossing boundary refinement along every sampled row & column!
    var row_y: f64[256] = [0.0; 256];
    var lx_px: f64[256] = [0.0; 256];
    var rx_px: f64[256] = [0.0; 256];
    var nr:    i64      = 0;
    let march_lim = gs + 3;
    var ref_x0: f64 = 1.0e9; var ref_x1: f64 = -1.0e9;
    for by in 0..nb_y {
        if rmin[by] > rmax[by] { continue; }
        let py = clamp((min_gy + by * step_y) * gs + half_gs, 0, h - 1);
        row_y[nr] = py + 0.5;
        lx_px[nr] = march_subpx_edge(raw_fb, w, h, cls, rmin[by] * gs + half_gs, py, true, -1, march_lim);
        rx_px[nr] = march_subpx_edge(raw_fb, w, h, cls, rmax[by] * gs + half_gs, py, true, 1, march_lim);
        if lx_px[nr] < ref_x0 { ref_x0 = lx_px[nr]; }
        if rx_px[nr] > ref_x1 { ref_x1 = rx_px[nr]; }
        nr += 1;
    }

    var col_x:  f64[256] = [0.0; 256];
    var ty_px:  f64[256] = [0.0; 256];
    var by_px:  f64[256] = [0.0; 256];
    var nc:     i64      = 0;
    var ref_y0: f64      = 1.0e9; var ref_y1: f64 = -1.0e9;
    for bx in 0..nb_x {
        if cmin[bx] > cmax[bx] { continue; }
        let px = clamp((min_gx + bx * step_x) * gs + half_gs, 0, w - 1);
        col_x[nc] = px + 0.5;
        ty_px[nc] = march_subpx_edge(raw_fb, w, h, cls, cmin[bx] * gs + half_gs, px, false, -1, march_lim);
        by_px[nc] = march_subpx_edge(raw_fb, w, h, cls, cmax[bx] * gs + half_gs, px, false, 1, march_lim);
        if ty_px[nc] < ref_y0 { ref_y0 = ty_px[nc]; }
        if by_px[nc] > ref_y1 { ref_y1 = by_px[nc]; }
        nc += 1;
    }

    let fb_x0 = clamp(if ref_x0 < ref_x1 { ref_x0 } else { bx0_raw }, 0.0, lim_x0);
    let fb_x1 = clamp(if ref_x0 < ref_x1 { ref_x1 } else { bx1_raw }, fb_x0 + 2.0, lim_x1);
    let fb_y0 = clamp(if ref_y0 < ref_y1 { ref_y0 } else { by0_raw }, 0.0, lim_y0);
    let fb_y1 = clamp(if ref_y0 < ref_y1 { ref_y1 } else { by1_raw }, fb_y0 + 2.0, lim_y1);

    // Fit all 4 supporting boundary lines (`L_T, L_B, L_L, L_R`) and intersect pairwise!
    let v_cap: f64 = if cls == 2 { 0.48 } else { 0.42 };
    let h_cap: f64 = if cls == 2 { 0.85 } else { 1.35 };
    let at, bt, okt = fit_support_line(col_x[0..nc], ty_px[0..nc], nc, true, h_cap);
    let ab, bb, okb = fit_support_line(col_x[0..nc], by_px[0..nc], nc, false, h_cap);
    let al, bl, okl = fit_support_line(row_y[0..nr], lx_px[0..nr], nr, true, v_cap);
    let ar, br, okr = fit_support_line(row_y[0..nr], rx_px[0..nr], nr, false, v_cap);

    var qx: f64[4] = [fb_x0, fb_x1, fb_x1, fb_x0];
    var qy: f64[4] = [fb_y0, fb_y0, fb_y1, fb_y1];
    if okt && okb && okl && okr {
        let x0, y0, ok0 = intersect_hv_lines(at, bt, al, bl);
        let x1, y1, ok1 = intersect_hv_lines(at, bt, ar, br);
        let x2, y2, ok2 = intersect_hv_lines(ab, bb, ar, br);
        let x3, y3, ok3 = intersect_hv_lines(ab, bb, al, bl);
        if ok0 && ok1 && ok2 && ok3 {
            let bw = max(8.0, fb_x1 - fb_x0);
            let bh = max(8.0, fb_y1 - fb_y0);
            let pad_x = max(12.0, bw * 0.55);
            let pad_y = max(12.0, bh * 0.55);
            let cx_arr: f64[4] = [x0, x1, x2, x3];
            let cy_arr: f64[4] = [y0, y1, y2, y3];
            var sane = true;
            for k in 0..4 {
                if cx_arr[k] < fb_x0 - pad_x || cx_arr[k] > fb_x1 + pad_x ||
                   cy_arr[k] < fb_y0 - pad_y || cy_arr[k] > fb_y1 + pad_y {
                    sane = false;
                }
            }
            if sane {
                var tx: f64[4] = [0.0; 4];
                var ty: f64[4] = [0.0; 4];
                for k in 0..4 {
                    tx[k] = clamp(cx_arr[k], 0.0, (w - 1) * 1.0);
                    ty[k] = clamp(cy_arr[k], 0.0, (h - 1) * 1.0);
                }
                if quad_geom_valid(tx, ty, 0.25, 24.0) {
                    qx = tx; qy = ty;
                }
            }
        }
    }
    return DetBlob {
        cls: cls, area: norm_area, cx: sx / max(1, cnt), cy: sy / max(1, cnt),
        qx:  qx, qy: qy,
    };
}

fn push_blob_top(blobs: DetBlob[MAX_SLOTS]&, n_blobs: i64&, bl: const DetBlob&) {
    if n_blobs < MAX_SLOTS {
        blobs[n_blobs] = bl; n_blobs += 1;
    } else {
        var min_i: i64 = 0;
        for k in 1..MAX_SLOTS { if blobs[k].area < blobs[min_i].area { min_i = k; } }
        if bl.area > blobs[min_i].area { blobs[min_i] = bl; }
    }
}

// 12-Thread Data-Race-Free `par for` Stage 1 Blind Surface Discovery (`P3SurfDet_infer` Futamura MLP!)
// Uses Koschmieder fog-invariant relative chromaticity pre-screen so distant banners in Winter snow /
// Summer steam / Autumn mist / Spring haze are ALWAYS discovered!
fn stage1_discover_grid(raw_fb: distinct const u32[:], prev_fb: distinct const u32[:], has_prev: bool,
                        w: i64, h: i64, gw: i64, gh: i64, gs: i64, surf_thresh: f64, grid_cls: u8[:]) {
    let half_gs = gs / 2;
    par for gi in 0..(gw * gh) {
        let gy = gi / gw;
        let gx = gi - gy * gw;
        let py = gy * gs + half_gs;
        let px = gx * gs + half_gs;
        if py >= h || px >= w {
            grid_cls[gi] = 0;
        } else {
            let idx = py * w + px;
            let p0 = raw_fb[idx];
            let r_i: i64 = (p0 >> 16) & 255;
            let g_i: i64 = (p0 >> 8) & 255;
            let b_i: i64 = p0 & 255;
            let cyan_c = (g_i + b_i) - 2 * r_i;
            let mag_c = (r_i + b_i) - 2 * g_i;
            let lsum = max(24, r_i + g_i + b_i);
            let rel_cyan = (cyan_c * 256) / lsum;
            let rel_mag = (mag_c * 256) / lsum;
            // Unified Koschmieder fog- & warm-sconce-invariant pre-screen (single source of truth via `px_is_warm_panel`!)
            let pass_c = (cyan_c >= 6 && rel_cyan >= 18) || (mag_c >= 6 && rel_mag >= 16) || px_is_warm_panel(p0, 1);
            if !pass_c {
                grid_cls[gi] = 0;
            } else {
                let td = if has_prev { percept::abs_f32(percept::px_luma_f32(p0) - percept::px_luma_f32(prev_fb[idx])) } else { 0.0 };
                let feat = percept::extract_pixel_features_f32(raw_fb, w, h, px, py, td);
                let logits = P3SurfDet_infer_f32(feat);
                let st_f32 = surf_thresh as! f32;
                var best_c: u8 = 0;
                if logits[1] > logits[0] && logits[1] >= logits[2] && logits[1] > st_f32 { best_c = 1; }
                else if logits[2] > logits[0] && logits[2] > logits[1] && logits[2] > (st_f32 - 0.08) { best_c = 2; }
                grid_cls[gi] = best_c;
            }
        }
    }
}

// Single-pixel Stage 4A occlusion classifier using `f32x8` AVX2 Futamura MLPs (`P3OccMlp_infer_f32` / `P3SurfDet_infer_f32`)!
// Uses exact `+0.5` pixel centers, carrier-gated outer UV pad (`u_pad, v_pad`) to sweep RGSS-shifted outer carrier rims,
// and a pure-carrier guard (>2.3x above every FG material) preventing `P3OccMlp` ±6px bezel-gradient false rejections.
pure fn stage4a_classify_px(raw_fb: const u32[:], prev_fb: const u32[:], has_prev: bool,
                            w:     i64, h: i64, cx: i64, py: i64,
                            h0:    f32, h1: f32, h2: f32, h3: f32, h4: f32, h5: f32, h6: f32, h7: f32,
                            u_pad: f32, v_pad: f32,
                            want_cls: i64, occ_bias_tot: f32, dc_band: f32, carrier_min: i64) -> u8 {
    let cxf: f32 = cx + 0.5; let pyf: f32 = py + 0.5;
    let wn = h6 * cxf + h7 * pyf + 1.0;
    if percept::abs_f32(wn) <= 1.0e-5 { return 0; }
    let iw: f32 = 1.0 / wn;
    let u = (h0 * cxf + h1 * pyf + h2) * iw;
    let v = (h3 * cxf + h4 * pyf + h5) * iw;
    if !(u >= -u_pad && u <= 1.0 + u_pad && v >= -v_pad && v <= 1.0 + v_pad) { return 0; }
    let in_pad = u < 0.0 || u >= 1.0 || v < 0.0 || v >= 1.0;
    let pidx = py * w + cx;
    let p0 = raw_fb[pidx];
    let carrier, rel_car = px_carrier_pair(p0, want_cls);
    if in_pad {
        if !(carrier >= max(carrier_min, 8) || rel_car >= 22) { return 0; }
    }
    let pure_carrier = (want_cls == 1 && carrier >= 75 && rel_car >= 65)
                    || (want_cls == 2 && carrier >= 65 && rel_car >= 55);
    if pure_carrier { return want_cls as! u8; }
    let strong_carrier = carrier >= carrier_min || rel_car >= 16;
    let warm_lit_panel = !strong_carrier && !in_pad && want_cls == 1 && px_is_warm_panel(p0, want_cls);
    // Koschmieder fog- & warm-sconce-invariant guard: preserves sconce-lit/shadowed banner corners while rejecting dark soot/rebar/fireballs!
    if !strong_carrier && !warm_lit_panel { return 3; }
    let td = if has_prev { percept::abs_f32(percept::px_luma_f32(p0) - percept::px_luma_f32(prev_fb[pidx])) } else { 0.0 };
    let feat = percept::extract_pixel_features_f32(raw_fb, w, h, cx, py, td);
    let o_out = P3OccMlp_infer_f32(feat);
    var is_occ = (o_out[0] + occ_bias_tot) > 0.0;
    // Always confirm ambiguous warm-lit pixels (which lacked direct cyan carrier) with P3SurfDet to kill explosion/ember rim bleed!
    if !is_occ && (warm_lit_panel || percept::abs_f32(o_out[0]) < dc_band) {
        let s_log = P3SurfDet_infer_f32(feat);
        let margin: f32 = if warm_lit_panel { 0.15 } else { 0.0 };
        let is_target = if want_cls == 1 {
            s_log[1] > s_log[0] + margin && s_log[1] >= s_log[2]
        } else {
            s_log[2] > s_log[0] && s_log[2] > s_log[1]
        };
        if !is_target { is_occ = true; }
    }
    return if is_occ { 3 } else { want_cls as! u8 };
}

// Adaptive Stage 4A ROI Occlusion: 12-Thread `par for` for large billboards (`>= 4096 px`),
// zero-overhead inline loop for compact moving bot-back plates (`< 4096 px`)!
fn stage4a_par_occ(raw_fb: distinct const u32[:], prev_fb: distinct const u32[:], has_prev: bool,
                   w:     i64, h: i64, x0: i64, y0: i64, rw: i64, rh: i64,
                   h0:    f32, h1: f32, h2: f32, h3: f32, h4: f32, h5: f32, h6: f32, h7: f32,
                   u_pad: f32, v_pad: f32,
                   want_cls: i64, occ_bias_tot: f32, dc_band: f32, carrier_min: i64, roi_matte: u8[:]) {
    let n = rw * rh;
    if n < 4096 {
        for ri in 0..n {
            let ly = ri / rw; let lx = ri - ly * rw;
            roi_matte[ri] = stage4a_classify_px(raw_fb, prev_fb, has_prev, w, h, x0 + lx, y0 + ly,
                                                h0, h1, h2, h3, h4, h5, h6, h7, u_pad, v_pad,
                                                want_cls, occ_bias_tot, dc_band, carrier_min);
        }
        return;
    }
    par for ri in 0..n {
        let ly = ri / rw; let lx = ri - ly * rw;
        roi_matte[ri] = stage4a_classify_px(raw_fb, prev_fb, has_prev, w, h, x0 + lx, y0 + ly,
                                            h0, h1, h2, h3, h4, h5, h6, h7, u_pad, v_pad,
                                            want_cls, occ_bias_tot, dc_band, carrier_min);
    }
}

pure inline fn clamp_f32(v: f32, lo: f32, hi: f32) -> f32 =
    if !(v > lo) { lo } else if !(v < hi) { hi } else { v };

// Luma-preserving opponent chroma despill (kills residual glowing cyan/magenta carrier spill on 1-px seams!).
pure fn despill_carrier_rgb(r: f32, g: f32, b: f32, cls: i64) -> f32, f32, f32 {
    let y:   f32 = 0.299 * r + 0.587 * g + 0.114 * b;
    let exc: f32 = if cls == 1 { 0.5 * (g + b) - r } else { 0.5 * (r + b) - g };
    if exc <= 0.015 { return r, g, b; }
    let ds = clamp_f32((exc - 0.015) * 4.5, 0.0, 1.0);
    return r + (y - r) * ds, g + (y - g) * ds, b + (y - b) * ds;
}

// Fast bilinear RGB sample from a single mip level inside `ad_bytes` (`0` heap allocs!)
pure fn sample_mip_rgb(ad_bytes: const u8[:], off: i64, mw: i64, mh: i64, u: f32, v: f32) -> f32, f32, f32 {
    let tx = u * (mw - 1);
    let ty = v * (mh - 1);
    let ix0 = clamp(tx as! i64, 0, mw - 1);
    let iy0 = clamp(ty as! i64, 0, mh - 1);
    let ix1 = if ix0 + 1 < mw { ix0 + 1 } else { mw - 1 };
    let iy1 = if iy0 + 1 < mh { iy0 + 1 } else { mh - 1 };
    let fx = clamp_f32(tx - ix0, 0.0, 1.0);
    let fy = clamp_f32(ty - iy0, 0.0, 1.0);
    let o00 = off + (iy0 * mw + ix0) * 3;
    let o10 = off + (iy0 * mw + ix1) * 3;
    let o01 = off + (iy1 * mw + ix0) * 3;
    let o11 = off + (iy1 * mw + ix1) * 3;
    let w00 = (1.0 - fx) * (1.0 - fy); let w10 = fx * (1.0 - fy);
    let w01 = (1.0 - fx) * fy;         let w11 = fx * fy;
    let inv255: f32 = 1.0 / 255.0;
    let r = (ad_bytes[o00] * w00 + ad_bytes[o10] * w10 + ad_bytes[o01] * w01 + ad_bytes[o11] * w11) * inv255;
    let g = (ad_bytes[o00 + 1] * w00 + ad_bytes[o10 + 1] * w10 + ad_bytes[o01 + 1] * w01 + ad_bytes[o11 + 1] * w11) * inv255;
    let b = (ad_bytes[o00 + 2] * w00 + ad_bytes[o10 + 2] * w10 + ad_bytes[o01 + 2] * w01 + ad_bytes[o11 + 2] * w11) * inv255;
    return r, g, b;
}

// Single-pixel Stage 4B Pure-`f32` Selective `n3` + 3-Level Trilinear Mipmap Warp + Physical Illumination Transfer + Soft Edge Feather!
pure fn stage4b_blend_px(raw_fb: const u32[:], raw_matte: const u8[:], ad_bytes: const u8[:],
                         w:         i64, x0: i64, y0: i64, rw: i64, rh: i64, ri: i64, want_cls: i64,
                         h0:        f32, h1: f32, h2: f32, h3: f32, h4: f32, h5: f32, h6: f32, h7: f32,
                         tex_w:     i64, tex_h: i64, tex_off: i64,
                         env_r:     f32, env_g: f32, env_b: f32,
                         tint_r:    f32, tint_g: f32, tint_b: f32,
                         panel_lum: f32, max_ad_lum: f32, mist_veil: f32,
                         grain_w: f32, chroma_s: f32, op: f32) -> u32, u8 {
    let mv = raw_matte[ri];
    if mv == 0 { return 0, 0; }
    let ly = ri / rw; let lx = ri - ly * rw;
    let px = x0 + lx; let py = y0 + ly;
    let pidx = py * w + px;
    let p0 = raw_fb[pidx];
    let car_px, rel_px = px_carrier_pair(p0, want_cls);
    let m_l: u8 = if lx > 0 { raw_matte[ri - 1] } else { 0 };
    let m_r: u8 = if lx + 1 < rw { raw_matte[ri + 1] } else { 0 };
    let m_u: u8 = if ly > 0 { raw_matte[ri - rw] } else { 0 };
    let m_d: u8 = if ly + 1 < rh { raw_matte[ri + rw] } else { 0 };
    let any_ad_nb = (m_l == 1 || m_l == 2) || (m_r == 1 || m_r == 2) || (m_u == 1 || m_u == 2) || (m_d == 1 || m_d == 2);
    let strong_panel = (mv == 1 && (car_px >= 10 || rel_px >= 20)) || (mv == 2 && (car_px >= 8 || rel_px >= 18));
    let n3 = mv == 3 || (!strong_panel && (m_l == 3 || m_r == 3 || m_u == 3 || m_d == 3));
    let rr = percept::px_r_f32(p0); let rg = percept::px_g_f32(p0); let rb = percept::px_b_f32(p0);
    if n3 {
        // 1-px AA seam despill: neutralize residual glowing cyan/magenta carrier spill on FG/bezel edge pixels without altering matte!
        if any_ad_nb && car_px >= 8 {
            let dr, dg, db = despill_carrier_rgb(rr, rg, rb, want_cls);
            return pack_bgra((dr * 255.0) as! i64, (dg * 255.0) as! i64, (db * 255.0) as! i64), 4;
        }
        return p0, 3;
    }

    let pxf: f32 = px + 0.5; let pyf: f32 = py + 0.5;
    let wn = h6 * pxf + h7 * pyf + 1.0;
    if !(percept::abs_f32(wn) > 1.0e-5) { return 0, 0; }
    let iw: f32 = 1.0 / wn;
    let u = clamp_f32((h0 * pxf + h1 * pyf + h2) * iw, 0.0, 0.999);
    let v = clamp_f32((h3 * pxf + h4 * pyf + h5) * iw, 0.0, 0.999);

    // Exact screen-space projective Jacobian footprint -> smooth 3-level trilinear mipmap selection!
    let dudx = (h0 - h6 * u) * iw * tex_w;
    let dudy = (h1 - h7 * u) * iw * tex_w;
    let dvdx = (h3 - h6 * v) * iw * tex_h;
    let dvdy = (h4 - h7 * v) * iw * tex_h;
    let foot2 = max(dudx * dudx + dvdx * dvdx, dudy * dudy + dvdy * dvdy);
    let m1_off = tex_off + tex_w * tex_h * 3;
    let m2_off = m1_off + (tex_w / 2) * (tex_h / 2) * 3;
    var ar: f32 = 0.0; var ag: f32 = 0.0; var ab: f32 = 0.0;
    if foot2 <= 1.35 {
        let r0, g0, b0 = sample_mip_rgb(ad_bytes, tex_off, tex_w, tex_h, u, v);
        ar = r0; ag = g0; ab = b0;
    } else if foot2 <= 5.5 {
        let r0, g0, b0 = sample_mip_rgb(ad_bytes, tex_off, tex_w, tex_h, u, v);
        let r1, g1, b1 = sample_mip_rgb(ad_bytes, m1_off, tex_w / 2, tex_h / 2, u, v);
        let t = clamp_f32((foot2 - 1.35) * (1.0 / 4.15), 0.0, 1.0);
        ar = r0 * (1.0 - t) + r1 * t;
        ag = g0 * (1.0 - t) + g1 * t;
        ab = b0 * (1.0 - t) + b1 * t;
    } else {
        let r1, g1, b1 = sample_mip_rgb(ad_bytes, m1_off, tex_w / 2, tex_h / 2, u, v);
        let r2, g2, b2 = sample_mip_rgb(ad_bytes, m2_off, tex_w / 4, tex_h / 4, u, v);
        let t = clamp_f32((foot2 - 5.5) * (1.0 / 12.0), 0.0, 1.0);
        ar = r1 * (1.0 - t) + r2 * t;
        ag = g1 * (1.0 - t) + g2 * t;
        ab = b1 * (1.0 - t) + b2 * t;
    }

    // Physical per-pixel illumination transfer: preserves real 3D sconce gradients, shadows, & scorch falloff!
    let lum_raw = 0.299 * rr + 0.587 * rg + 0.114 * rb;
    let rel_lit = clamp_f32(lum_raw / (if panel_lum > 0.06 { panel_lum } else { 0.06 }), 0.62, 1.32);
    let shadow_gain = clamp_f32((1.0 - grain_w * 0.55) * rel_lit + grain_w * 0.55 * (0.58 + lum_raw * 1.10), 0.58, 1.28);
    let scan: f32 = if (py & 1) == 0 { 1.0 } else { 1.0 - 0.05 * grain_w };
    let ad_y = 0.299 * ar + 0.587 * ag + 0.114 * ab;
    ar = ad_y + (ar - ad_y) * chroma_s;
    ag = ad_y + (ag - ad_y) * chroma_s;
    ab = ad_y + (ab - ad_y) * chroma_s;
    let gain_cap = if ad_y * shadow_gain > max_ad_lum { max_ad_lum / (if ad_y > 0.05 { ad_y } else { 0.05 }) } else { shadow_gain };
    let gs_c = gain_cap * scan;
    let imv: f32 = 1.0 - mist_veil;
    ar = clamp_f32(ar * gs_c * tint_r, 0.0, 1.0) * imv + env_r * mist_veil;
    ag = clamp_f32(ag * gs_c * tint_g, 0.0, 1.0) * imv + env_g * mist_veil;
    ab = clamp_f32(ab * gs_c * tint_b, 0.0, 1.0) * imv + env_b * mist_veil;

    // Stitchless edge composite: blend residual `(1 - eff_op)` against DESPILLED neutral luma (ZERO raw cyan halo!)
    var cov4: f32 = 0.0;
    if m_l == mv { cov4 += 1.0; }
    if m_r == mv { cov4 += 1.0; }
    if m_u == mv { cov4 += 1.0; }
    if m_d == mv { cov4 += 1.0; }
    let edge_a: f32 = if cov4 >= 3.5 || car_px >= 14 { 1.0 } else { 0.84 + cov4 * 0.04 };
    let eff_op = op * edge_a;
    let iop: f32 = 1.0 - eff_op;
    let dr, dg, db = despill_carrier_rgb(rr, rg, rb, want_cls);
    let fr = clamp_f32((dr * iop + ar * eff_op) * 255.0, 0.0, 255.0);
    let fg = clamp_f32((dg * iop + ag * eff_op) * 255.0, 0.0, 255.0);
    let fb_c = clamp_f32((db * iop + ab * eff_op) * 255.0, 0.0, 255.0);
    return pack_bgra(fr as! i64, fg as! i64, fb_c as! i64), mv;
}

// Adaptive 12-Thread `par for` Stage 4B Relighting & Compositing (eliminates single-thread f64 bottleneck!)
fn stage4b_par_blend(raw_fb: distinct const u32[:], raw_matte: distinct const u8[:], ad_bytes: distinct const u8[:],
                     w:         i64, x0: i64, y0: i64, rw: i64, rh: i64, want_cls: i64,
                     h0:        f32, h1: f32, h2: f32, h3: f32, h4: f32, h5: f32, h6: f32, h7: f32,
                     tex_w:     i64, tex_h: i64, tex_off: i64,
                     env_r:     f32, env_g: f32, env_b: f32,
                     tint_r:    f32, tint_g: f32, tint_b: f32,
                     panel_lum: f32, max_ad_lum: f32, mist_veil: f32,
                     grain_w:   f32, chroma_s: f32, op: f32,
                     roi_px: u32[:], roi_mv: u8[:]) {
    let n = rw * rh;
    if n < 4096 {
        for ri in 0..n {
            let px_o, mv_o = stage4b_blend_px(raw_fb, raw_matte, ad_bytes, w, x0, y0, rw, rh, ri, want_cls,
                                              h0, h1, h2, h3, h4, h5, h6, h7, tex_w, tex_h, tex_off,
                                              env_r, env_g, env_b, tint_r, tint_g, tint_b,
                                              panel_lum, max_ad_lum, mist_veil, grain_w, chroma_s, op);
            roi_px[ri] = px_o; roi_mv[ri] = mv_o;
        }
        return;
    }
    par for ri in 0..n {
        let px_o, mv_o = stage4b_blend_px(raw_fb, raw_matte, ad_bytes, w, x0, y0, rw, rh, ri, want_cls,
                                          h0, h1, h2, h3, h4, h5, h6, h7, tex_w, tex_h, tex_off,
                                          env_r, env_g, env_b, tint_r, tint_g, tint_b,
                                          panel_lum, max_ad_lum, mist_veil, grain_w, chroma_s, op);
        roi_px[ri] = px_o; roi_mv[ri] = mv_o;
    }
}

pure fn quad_diag_span(qx: const f64[4]&, qy: const f64[4]&) -> f64 {
    let d0 = sqrt((qx[2] - qx[0]) * (qx[2] - qx[0]) + (qy[2] - qy[0]) * (qy[2] - qy[0]));
    let d1 = sqrt((qx[3] - qx[1]) * (qx[3] - qx[1]) + (qy[3] - qy[1]) * (qy[3] - qy[1]));
    return 0.5 * (d0 + d1);
}

pure fn px_rgb_l1(a: u32, b: u32) -> i64 {
    let ar: i64 = (a >> 16) & 255; let ag: i64 = (a >> 8) & 255; let ab: i64 = a & 255;
    let br: i64 = (b >> 16) & 255; let bg: i64 = (b >> 8) & 255; let bb: i64 = b & 255;
    return abs(ar - br) + abs(ag - bg) + abs(ab - bb);
}

// T-Junction Bezel-vs-Column Occluder Classifier (Pure Raw Pixels, 0 Game Imports!):
// A real billboard bezel is a dark thin frame stopping at the corners; a foreground stone column
// continues smoothly with matching bright column tone ABOVE top corner AND BELOW bottom corner (+3 px outward).
pure fn edge_is_column_occluded(raw_fb: const u32[:], w: i64, h: i64, cls: i64,
                                ax: f64, ay: f64, bx: f64, by: f64) -> bool {
    let ex = bx - ax; let ey = by - ay;
    let elen = sqrt(ex * ex + ey * ey);
    if !(elen >= 14.0 && elen <= 1.0e6) { return false; }
    let nx = ey / elen; let ny = -ex / elen;
    let tx0 = if ay <= by { ax } else { bx };
    let ty0 = if ay <= by { ay } else { by };
    let bx0 = if ay <= by { bx } else { ax };
    let by0 = if ay <= by { by } else { ay };
    let dx_d = (bx0 - tx0) / elen;
    let dy_d = (by0 - ty0) / elen;
    let mx = 0.5 * (tx0 + bx0); let my = 0.5 * (ty0 + by0);
    var out_d: f64 = 3.0;
    for di in -4..11 {
        let px = (mx + nx * di + 0.5) as! i64;
        let py = (my + ny * di + 0.5) as! i64;
        if px < 0 || px >= w || py < 0 || py >= h { return false; }
        if !px_pass_carrier(raw_fb[py * w + px], cls, 6, 17) {
            out_d = di + 3.0;
            break;
        }
    }
    let pmx = (mx + nx * out_d + 0.5) as! i64;
    let pmy = (my + ny * out_d + 0.5) as! i64;
    let ptx = (tx0 - dx_d * 8.0 + nx * out_d + 0.5) as! i64;
    let pty = (ty0 - dy_d * 8.0 + ny * out_d + 0.5) as! i64;
    let pbx = (bx0 + dx_d * 8.0 + nx * out_d + 0.5) as! i64;
    let pby = (by0 + dy_d * 8.0 + ny * out_d + 0.5) as! i64;
    let pfx = (mx + nx * (out_d + 7.0) + 0.5) as! i64;
    let pfy = (my + ny * (out_d + 7.0) + 0.5) as! i64;
    // Fail closed if any T-junction probe exits the screen (prevents border clamping collapsing `p_mid == p_far`!)
    if pmx < 0 || pmx >= w || pmy < 0 || pmy >= h || ptx < 0 || ptx >= w || pty < 0 || pty >= h ||
       pbx < 0 || pbx >= w || pby < 0 || pby >= h || pfx < 0 || pfx >= w || pfy < 0 || pfy >= h {
        return false;
    }
    let p_mid = raw_fb[pmy * w + pmx];
    let p_top = raw_fb[pty * w + ptx];
    let p_bot = raw_fb[pby * w + pbx];
    let p_far = raw_fb[pfy * w + pfx];
    if px_pass_carrier(p_mid, cls, 6, 17) || px_pass_carrier(p_top, cls, 6, 17) ||
       px_pass_carrier(p_bot, cls, 6, 17) || px_pass_carrier(p_far, cls, 6, 17) {
        return false;
    }
    let lm = percept::px_luma(p_mid);
    let lt = percept::px_luma(p_top);
    let lb = percept::px_luma(p_bot);
    return lm > 0.22 && lt > 0.20 && lb > 0.20 &&
           px_rgb_l1(p_mid, p_top) <= 56 && px_rgb_l1(p_mid, p_bot) <= 56 &&
           px_rgb_l1(p_mid, p_far) <= 78;
}

// Wide-Basin Direct 1-px Edge-Normal Sub-Pixel Bezel Fitter w/ MAP Temporal Slope Prior (`0` Heap Allocs!):
// Casts `<= 40` 1-px normal probes across `[-16..+17 px]` (continuing outward to `+37 px` whenever still inside carrier)
// to locate the outermost continuous carrier-to-bezel zero-crossing, then solves 2-pass Huber-IRLS with temporal slope prior.
fn fit_edge_normal_map(raw_fb: const u32[:], w: i64, h: i64, cls: i64,
                       ax:       f64, ay: f64, bx: f64, by: f64,
                       is_horiz: bool,
                       prev_a: f64, slope_cap: f64, lambda_s: f64) -> f64, f64, bool {
    let ex = bx - ax; let ey = by - ay;
    let elen = sqrt(ex * ex + ey * ey);
    if !(elen >= 10.0 && elen <= 1.0e6) { return 0.0, 0.0, false; }
    let nx = ey / elen;
    let ny = -ex / elen;
    let n_samp = clamp((elen / 3.0) as! i64, 8, 40);
    var us: f64[40] = [0.0; 40];
    var vs: f64[40] = [0.0; 40];
    var np: i64     = 0;

    for si in 0..n_samp {
        let t = 0.07 + 0.86 * (si as f64) / max(1, n_samp - 1);
        let sx = ax + ex * t;
        let sy = ay + ey * t;
        var found_d: f64 = 100.0;
        var prev_in = false;
        var prev_ci: i64 = 0;
        // Single fused loop: scans [-16..+17] and continues outward to +37 whenever still inside carrier at di==18!
        for di in -16..38 {
            if di == 18 && !prev_in { break; }
            let px = (sx + nx * di + 0.5) as! i64;
            let py = (sy + ny * di + 0.5) as! i64;
            if px < 0 || px >= w || py < 0 || py >= h {
                if di >= 18 { break; }
                prev_in = false;
                continue;
            }
            let p = raw_fb[py * w + px];
            let ci, ri_c = px_carrier_pair(p, cls);
            let in_c = ci >= 8 || ri_c >= 20;
            if prev_in && !in_c {
                let frac = if prev_ci > ci { clamp((prev_ci - 8.0) / max(1.0, (prev_ci - ci) as f64), 0.0, 0.98) } else { 0.5 };
                found_d = (di - 1) + frac;
                if di >= 18 { break; }
            }
            prev_in = in_c;
            prev_ci = ci;
        }
        if found_d >= -15.5 && found_d <= 36.5 {
            let ex_p = sx + nx * found_d;
            let ey_p = sy + ny * found_d;
            if is_horiz { us[np] = ex_p; vs[np] = ey_p; }
            else { us[np] = ey_p; vs[np] = ex_p; }
            np += 1;
        }
    }
    if np < 4 { return 0.0, 0.0, false; }

    let safe_pa = clamp_f64_safe(prev_a, -slope_cap, slope_cap);
    var cur_a = safe_pa;
    var sum_b: f64 = 0.0;
    for i in 0..np { sum_b += vs[i] - cur_a * us[i]; }
    var cur_b = sum_b / np;
    for _pass in 0..2 {
        var sw:  f64 = 0.0; var su: f64 = 0.0; var sv: f64 = 0.0;
        var suu: f64 = 0.0; var suv: f64 = 0.0;
        for i in 0..np {
            let r = abs(vs[i] - (cur_a * us[i] + cur_b));
            if !(r <= 3.5) { continue; }
            let wt: f64 = if r <= 0.9 { 1.0 } else { 0.9 / r };
            sw += wt; su += wt * us[i]; sv += wt * vs[i];
            suu += wt * us[i] * us[i]; suv += wt * us[i] * vs[i];
        }
        if !(sw >= 2.5) { return 0.0, 0.0, false; }
        let mu = su / sw; let mv = sv / sw;
        let var_u = max(0.0, suu - sw * mu * mu);
        let cov_uv = suv - sw * mu * mv;
        let a_map = (cov_uv + lambda_s * safe_pa) / (var_u + lambda_s + 1.0e-3);
        cur_a = clamp_f64_safe(a_map, -slope_cap, slope_cap);
        cur_b = mv - cur_a * mu;
    }
    if !gfork_ml::f64_is_finite(cur_a) || !gfork_ml::f64_is_finite(cur_b) { return 0.0, 0.0, false; }
    return cur_a, cur_b, true;
}

// Broadcast-grade occlusion-aware direct 4-edge sub-pixel bezel tracker!
// Skips column-occluded vertical edges (via T-junction classifier) and extrapolates them by visible height scale
// along the freshly locked `(L_T, L_B)` perspective lines so foreground pillars NEVER shear or clip the quad!
fn refine_quad_edge_normal(raw_fb: const u32[:], w: i64, h: i64, cls: i64,
                           pred_qx:  const f64[4]&, pred_qy: const f64[4]&,
                           lambda_s: f64,
                           out_qx: f64[4]&, out_qy: f64[4]&) -> bool {
    let dx_t = pred_qx[1] - pred_qx[0]; let dx_b = pred_qx[2] - pred_qx[3];
    let dy_l = pred_qy[3] - pred_qy[0]; let dy_r = pred_qy[2] - pred_qy[1];
    if !(abs(dx_t) >= 8.0 && abs(dx_b) >= 8.0 && abs(dy_l) >= 8.0 && abs(dy_r) >= 8.0) { return false; }
    let pa_t = (pred_qy[1] - pred_qy[0]) / dx_t;
    let pa_b = (pred_qy[2] - pred_qy[3]) / dx_b;
    let pa_l = (pred_qx[3] - pred_qx[0]) / dy_l;
    let pa_r = (pred_qx[2] - pred_qx[1]) / dy_r;

    let occ_l = cls == 1 && edge_is_column_occluded(raw_fb, w, h, cls, pred_qx[3], pred_qy[3], pred_qx[0], pred_qy[0]);
    let occ_r = cls == 1 && edge_is_column_occluded(raw_fb, w, h, cls, pred_qx[1], pred_qy[1], pred_qx[2], pred_qy[2]);

    let at, bt, okt = fit_edge_normal_map(raw_fb, w, h, cls, pred_qx[0], pred_qy[0], pred_qx[1], pred_qy[1], true, pa_t, 1.35, lambda_s);
    let ab, bb, okb = fit_edge_normal_map(raw_fb, w, h, cls, pred_qx[2], pred_qy[2], pred_qx[3], pred_qy[3], true, pa_b, 1.35, lambda_s);
    var al = pa_l; var bl = pred_qx[0] - pa_l * pred_qy[0]; var okl = false;
    var ar = pa_r; var br = pred_qx[1] - pa_r * pred_qy[1]; var okr = false;
    if !occ_l {
        let al1, bl1, ok1 = fit_edge_normal_map(raw_fb, w, h, cls, pred_qx[3], pred_qy[3], pred_qx[0], pred_qy[0], false, pa_l, 0.45, lambda_s);
        if ok1 { al = al1; bl = bl1; okl = true; }
    }
    if !occ_r {
        let ar1, br1, ok1 = fit_edge_normal_map(raw_fb, w, h, cls, pred_qx[1], pred_qy[1], pred_qx[2], pred_qy[2], false, pa_r, 0.45, lambda_s);
        if ok1 { ar = ar1; br = br1; okr = true; }
    }

    let f_at = if okt { at } else { pa_t };
    let f_bt = if okt { bt } else { pred_qy[0] - pa_t * pred_qx[0] };
    let f_ab = if okb { ab } else { pa_b };
    let f_bb = if okb { bb } else { pred_qy[3] - pa_b * pred_qx[3] };
    let f_al = al; var f_bl = bl;
    let f_ar = ar; var f_br = br;

    // When ONE vertical edge is column-occluded and the other 3 edges locked cleanly, scale the occluded edge's
    // horizontal offset proportionally to the locked visible vertical edge's height change (prevents behind-column skew!).
    if okt && okb && ((occ_r && !occ_l && okl) || (occ_l && !occ_r && okr)) {
        let vis_a = if occ_r { f_al } else { f_ar };
        let vis_b = if occ_r { f_bl } else { f_br };
        let vx0, vy0, vo0 = intersect_hv_lines(f_at, f_bt, vis_a, vis_b);
        let vx1, vy1, vo1 = intersect_hv_lines(f_ab, f_bb, vis_a, vis_b);
        if vo0 && vo1 && (vy1 - vy0) > 8.0 {
            let hr = clamp((vy1 - vy0) / max(8.0, if occ_r { dy_l } else { dy_r }), 0.90, 1.15);
            let p_span = 0.5 * ((pred_qx[1] + pred_qx[2]) - (pred_qx[0] + pred_qx[3]));
            let n_vmid = 0.5 * (vx0 + vx1);
            if occ_r { f_br = (n_vmid + p_span * hr) - f_ar * (0.5 * (pred_qy[1] + pred_qy[2])); }
            else { f_bl = (n_vmid - p_span * hr) - f_al * (0.5 * (pred_qy[0] + pred_qy[3])); }
        }
    }

    let n_ok:     i64 = (if okt { 1 } else { 0 }) + (if okb { 1 } else { 0 }) + (if okl { 1 } else { 0 }) + (if okr { 1 } else { 0 });
    let min_need: i64 = if occ_l || occ_r { 2 } else { 3 };
    if n_ok < min_need { return false; }

    let x0, y0, o0 = intersect_hv_lines(f_at, f_bt, f_al, f_bl);
    let x1, y1, o1 = intersect_hv_lines(f_at, f_bt, f_ar, f_br);
    let x2, y2, o2 = intersect_hv_lines(f_ab, f_bb, f_ar, f_br);
    let x3, y3, o3 = intersect_hv_lines(f_ab, f_bb, f_al, f_bl);
    if !(o0 && o1 && o2 && o3) { return false; }
    var tx: f64[4] = [clamp(x0, 0.0, (w - 1) * 1.0), clamp(x1, 0.0, (w - 1) * 1.0), clamp(x2, 0.0, (w - 1) * 1.0), clamp(x3, 0.0, (w - 1) * 1.0)];
    var ty: f64[4] = [clamp(y0, 0.0, (h - 1) * 1.0), clamp(y1, 0.0, (h - 1) * 1.0), clamp(y2, 0.0, (h - 1) * 1.0), clamp(y3, 0.0, (h - 1) * 1.0)];
    let max_accept = clamp(quad_diag_span(pred_qx, pred_qy) * 0.22, 16.0, 36.0);
    let step_cap: f64 = 4.2;
    for k in 0..4 {
        let dx = tx[k] - pred_qx[k];
        let dy = ty[k] - pred_qy[k];
        let d = sqrt(dx * dx + dy * dy);
        if !(d <= max_accept) { return false; }
        if d > step_cap {
            let s = step_cap / d;
            tx[k] = clamp(pred_qx[k] + dx * s, 0.0, (w - 1) * 1.0);
            ty[k] = clamp(pred_qy[k] + dy * s, 0.0, (h - 1) * 1.0);
        }
    }
    if !quad_geom_valid(tx, ty, 0.24, 26.0) { return false; }
    out_qx = tx; out_qy = ty;
    return true;
}

fn p3_translate_stream_frame(raw_fb: distinct const u32[:], w: i64, h: i64, fi: i64,
                             ad_bank: const SharedPage<u8>&,
                             st:      P3StreamEngine&,
                             out_fb: u32[:], matte_out: u8[:]) -> P3FrameTelemetry {
    let t0 = clock();
    var tel = P3FrameTelemetry {};
    if w <= 0 || h <= 0 || w > 8192 || h > 8192 || w != st.w || h != st.h { return tel; }
    let npix = w * h;
    if raw_fb.len < npix || out_fb.len < npix || matte_out.len < npix || shared_len<u8>(ad_bank) < AD_BANK_BYTES { return tel; }
    if st.prev_fb.len < npix || st.raw_matte.len < npix || st.roi_out_px.len < npix || st.roi_out_mv.len < npix || st.slot_map.len < npix { return tel; }

    let gs = clamp(st.cfg.grid_stride, 2, 4);
    let gw = (w + gs - 1) / gs;
    let gh = (h + gs - 1) / gs;
    if st.grid_cls.len < gw * gh || st.grid_vis.len < gw * gh || st.bfs_q.len < gw * gh { return tel; }

    let fi_pos = max(0, fi);
    let cw_dec = ilp::credit_decide(st.cw, ilp::OverflowPolicy.CoalesceConflate, st.rope, "p3_stream", true, fi_pos as! u64);

    // Copy raw video stream to output + zero matte (0 allocs!)
    copy_from<u32>(out_fb[0..npix], raw_fb[0..npix]);
    for i in 0..npix { matte_out[i] = 0; st.slot_map[i] = 0; }

    st.gw = gw; st.gh = gh;
    let has_prev = st.has_prev;

    // ---- STAGE 1: 12-Thread Data-Race-Free `par for` Coarse Blind Surface Discovery ----
    stage1_discover_grid(raw_fb, st.prev_fb[..], has_prev, w, h, gw, gh, gs, st.cfg.surf_thresh, st.grid_cls[..]);

    // ---- STAGE 2: Gradient-Barrier BFS + Twin-Bot Splitter + 4-Supporting-Line Projective Quad Fitter ----
    for i in 0..(gw * gh) { st.grid_vis[i] = 0; }
    var blobs:   DetBlob[MAX_SLOTS] = [DetBlob {}; MAX_SLOTS];
    var n_blobs: i64                = 0;
    let half_gs = gs / 2;
    let cell_scale_sq = (4.0 * 4.0) / ((gs * gs) as f64);

    for gy in 0..gh {
        for gx in 0..gw {
            let start = gy * gw + gx;
            let cls = st.grid_cls[start];
            if cls == 0 || st.grid_vis[start] != 0 { continue; }
            var qh: i64 = 0; var qt: i64 = 0;
            st.bfs_q[qt] = start as! i32; qt += 1;
            st.grid_vis[start] = 1;
            st.comp_gx.clear(); st.comp_gy.clear();
            var min_gx: i64 = gx; var max_gx: i64 = gx;
            var min_gy: i64 = gy; var max_gy: i64 = gy;

            while qh < qt {
                let cur = st.bfs_q[qh] as i64; qh += 1;
                let cy = cur / gw; let cx = cur - cy * gw;
                st.comp_gx.push(cx as! i32);
                st.comp_gy.push(cy as! i32);
                if cx < min_gx { min_gx = cx; }
                if cx > max_gx { max_gx = cx; }
                if cy < min_gy { min_gy = cy; }
                if cy > max_gy { max_gy = cy; }
                let px1 = cx * gs + half_gs;
                let py1 = cy * gs + half_gs;

                // Strict 4-neighbor gradient-barrier flood (NEVER jumps across dark backpack rims or concrete walls!)
                // Static billboards bridge thin scanlines/bezel gaps up to ~4 px without jumping across mirror mullions!
                let step_max: i64 = if cls == 1 { 2 } else { 1 };
                for s in 1..(step_max + 1) {
                    let aw_s = s == 1;
                    if cx + s < gw {
                        let ni = cy * gw + (cx + s);
                        if st.grid_vis[ni] == 0 && st.grid_cls[ni] == cls &&
                           can_step_bfs(raw_fb, w, h, px1, py1, (cx + s) * gs + half_gs, py1, cls, aw_s) {
                            st.grid_vis[ni] = 1; st.bfs_q[qt] = ni as! i32; qt += 1;
                        }
                    }
                    if cx - s >= 0 {
                        let ni = cy * gw + (cx - s);
                        if st.grid_vis[ni] == 0 && st.grid_cls[ni] == cls &&
                           can_step_bfs(raw_fb, w, h, px1, py1, (cx - s) * gs + half_gs, py1, cls, aw_s) {
                            st.grid_vis[ni] = 1; st.bfs_q[qt] = ni as! i32; qt += 1;
                        }
                    }
                    if cy + s < gh {
                        let ni = (cy + s) * gw + cx;
                        if st.grid_vis[ni] == 0 && st.grid_cls[ni] == cls &&
                           can_step_bfs(raw_fb, w, h, px1, py1, px1, (cy + s) * gs + half_gs, cls, aw_s) {
                            st.grid_vis[ni] = 1; st.bfs_q[qt] = ni as! i32; qt += 1;
                        }
                    }
                    if cy - s >= 0 {
                        let ni = (cy - s) * gw + cx;
                        if st.grid_vis[ni] == 0 && st.grid_cls[ni] == cls &&
                           can_step_bfs(raw_fb, w, h, px1, py1, px1, (cy - s) * gs + half_gs, cls, aw_s) {
                            st.grid_vis[ni] = 1; st.bfs_q[qt] = ni as! i32; qt += 1;
                        }
                    }
                }
            }
            let cnt = st.comp_gx.len;
            let norm_area = (cnt / cell_scale_sq) as! i64;
            let min_cells: i64 = if cls == 1 { 3 } else { 1 };
            if norm_area < min_cells { continue; }

            // TWIN-BOT VERTICAL-VALLEY SPLITTER (`cls == 2`):
            // Prevents two adjacent/touching bots from EVER sharing one stretched ad across both backs!
            let span_x = max_gx - min_gx + 1;
            let span_y = max_gy - min_gy + 1;
            var did_split = false;
            if cls == 2 && span_x >= 4 && span_x * 10 > span_y * 14 {
                let n_bins = min(64, span_x);
                var col_h: i64[64] = [0; 64];
                for i in 0..cnt {
                    let c = clamp(((st.comp_gx[i] - min_gx) * n_bins) / max(1, span_x), 0, n_bins - 1);
                    col_h[c] += 1;
                }
                let lo_c = max(1, n_bins / 4);
                let hi_c = min(n_bins - 2, (n_bins * 3) / 4);
                var best_c = lo_c;
                var min_ch: i64 = 1000000;
                for c in lo_c..(hi_c + 1) {
                    if col_h[c] < min_ch { min_ch = col_h[c]; best_c = c; }
                }
                var l_pk: i64 = 0; for c in 0..best_c { if col_h[c] > l_pk { l_pk = col_h[c]; } }
                var r_pk: i64 = 0; for c in (best_c + 1)..n_bins { if col_h[c] > r_pk { r_pk = col_h[c]; } }
                let min_pk = min(l_pk, r_pk);
                if min_pk > 0 && (min_ch * 10 <= min_pk * 7 || span_x * 10 >= span_y * 18) {
                    let split_gx = min_gx + (best_c * span_x) / max(1, n_bins);
                    st.split_lx.clear(); st.split_ly.clear();
                    st.split_rx.clear(); st.split_ry.clear();
                    for i in 0..cnt {
                        let gx_i = st.comp_gx[i] as i64;
                        if gx_i < split_gx { st.split_lx.push(st.comp_gx[i]); st.split_ly.push(st.comp_gy[i]); }
                        else if gx_i > split_gx { st.split_rx.push(st.comp_gx[i]); st.split_ry.push(st.comp_gy[i]); }
                    }
                    if st.split_lx.len >= 2 && st.split_rx.len >= 2 {
                        let bl_l = fit_convex_quad(st.split_lx[..], st.split_ly[..], st.split_lx.len, gs, cls, raw_fb, w, h);
                        let bl_r = fit_convex_quad(st.split_rx[..], st.split_ry[..], st.split_rx.len, gs, cls, raw_fb, w, h);
                        push_blob_top(blobs, n_blobs, bl_l);
                        push_blob_top(blobs, n_blobs, bl_r);
                        did_split = true;
                    }
                }
            }
            if !did_split {
                let bl = fit_convex_quad(st.comp_gx[..], st.comp_gy[..], cnt, gs, cls, raw_fb, w, h);
                push_blob_top(blobs, n_blobs, bl);
            }
        }
    }

    // Stage 2B: Collinear Split-Billboard Fragment Fusion (`cls == 1`):
    // When a moving bot or blast crater splits ONE planar billboard into two horizontally separated blobs,
    // both fragments share collinear top & bottom perspective lines (`<= 6 px` residual) across a narrow gap.
    // Merging them BEFORE Stage 3 eliminates `FRAG_SPLIT` and +/-40 px split/merge temporal jitter without
    // ever spanning distinct angled billboards!
    for i in 0..n_blobs {
        if blobs[i].cls != 1 || blobs[i].area <= 0 { continue; }
        for j in (i + 1)..n_blobs {
            if blobs[j].cls != 1 || blobs[j].area <= 0 { continue; }
            // Ensure `li` is the left fragment and `ri` is the right fragment
            let li = if blobs[i].cx <= blobs[j].cx { i } else { j };
            let ri = if blobs[i].cx <= blobs[j].cx { j } else { i };
            let lx1 = max(blobs[li].qx[1], blobs[li].qx[2]);
            let rx0 = min(blobs[ri].qx[0], blobs[ri].qx[3]);
            let gap = rx0 - lx1;
            let lw = max(8.0, lx1 - min(blobs[li].qx[0], blobs[li].qx[3]));
            let rw_f = max(8.0, max(blobs[ri].qx[1], blobs[ri].qx[2]) - rx0);
            // Scale-proportional column gap limit (bridges 65..95 px splitting columns without spanning tiny mirrors!)
            let max_gap = min(max(lw, rw_f) * 2.2, w * 0.28);
            if gap < -8.0 || gap > max_gap { continue; }
            // Check vertical overlap + mutual collinearity + slope parity!
            let ly0 = min(blobs[li].qy[0], blobs[li].qy[1]);
            let ly1 = max(blobs[li].qy[2], blobs[li].qy[3]);
            let ry0 = min(blobs[ri].qy[0], blobs[ri].qy[1]);
            let ry1 = max(blobs[ri].qy[2], blobs[ri].qy[3]);
            if min(ly1, ry1) - max(ly0, ry0) < 8.0 { continue; }
            let pri = if lw >= rw_f { li } else { ri };
            let sec = if lw >= rw_f { ri } else { li };
            let tw = blobs[pri].qx[1] - blobs[pri].qx[0];
            let bw = blobs[pri].qx[2] - blobs[pri].qx[3];
            if tw < 12.0 || bw < 12.0 { continue; }
            let mt = (blobs[pri].qy[1] - blobs[pri].qy[0]) / tw;
            let mb = (blobs[pri].qy[2] - blobs[pri].qy[3]) / bw;
            let sec_tw = blobs[sec].qx[1] - blobs[sec].qx[0];
            let sec_bw = blobs[sec].qx[2] - blobs[sec].qx[3];
            let sec_wide = sec_tw >= 14.0 && sec_bw >= 14.0;
            var col_ok = false;
            if sec_wide {
                let sec_mt = (blobs[sec].qy[1] - blobs[sec].qy[0]) / sec_tw;
                let sec_mb = (blobs[sec].qy[2] - blobs[sec].qy[3]) / sec_bw;
                if abs(sec_mt - mt) <= 0.14 && abs(sec_mb - mb) <= 0.14 {
                    let p_ty0 = blobs[pri].qy[0] + mt * (blobs[sec].qx[0] - blobs[pri].qx[0]);
                    let p_ty1 = blobs[pri].qy[0] + mt * (blobs[sec].qx[1] - blobs[pri].qx[0]);
                    let p_by3 = blobs[pri].qy[3] + mb * (blobs[sec].qx[3] - blobs[pri].qx[3]);
                    let p_by2 = blobs[pri].qy[3] + mb * (blobs[sec].qx[2] - blobs[pri].qx[3]);
                    let tol_c: f64 = if gap > 48.0 { 6.5 } else { 7.5 };
                    col_ok = abs(blobs[sec].qy[0] - p_ty0) <= tol_c && abs(blobs[sec].qy[1] - p_ty1) <= tol_c
                          && abs(blobs[sec].qy[3] - p_by3) <= tol_c && abs(blobs[sec].qy[2] - p_by2) <= tol_c;
                }
            } else {
                // Thin sliver peeking past a wide stone column: check collinear center height against `pri`'s long baseline!
                let sec_cx = 0.5 * (blobs[sec].qx[0] + blobs[sec].qx[1]);
                let sec_ty = 0.5 * (blobs[sec].qy[0] + blobs[sec].qy[1]);
                let sec_by = 0.5 * (blobs[sec].qy[2] + blobs[sec].qy[3]);
                let p_ty = blobs[pri].qy[0] + mt * (sec_cx - blobs[pri].qx[0]);
                let p_by = blobs[pri].qy[3] + mb * (sec_cx - blobs[pri].qx[3]);
                col_ok = abs(sec_ty - p_ty) <= 9.0 && abs(sec_by - p_by) <= 9.0;
            }
            if col_ok {
                var fx: f64[4] = [0.0; 4]; var fy: f64[4] = [0.0; 4];
                let ok_f = (sec_wide && fit_joint_collinear_quad(blobs[li].qx, blobs[li].qy, blobs[ri].qx, blobs[ri].qy, h, fx, fy))
                        || extend_quad_collinear(blobs[pri].qx, blobs[pri].qy,
                                                 blobs[li].qx[0], blobs[ri].qx[1], blobs[ri].qx[2], blobs[li].qx[3], h, fx, fy);
                if ok_f {
                    let tot_a = blobs[li].area + blobs[ri].area;
                    blobs[li].cx = (blobs[li].cx * blobs[li].area + blobs[ri].cx * blobs[ri].area) / max(1, tot_a);
                    blobs[li].cy = (blobs[li].cy * blobs[li].area + blobs[ri].cy * blobs[ri].area) / max(1, tot_a);
                    blobs[li].area = tot_a;
                    blobs[li].qx = fx; blobs[li].qy = fy;
                    blobs[ri].area = 0; blobs[ri].cls = 0;
                    if blobs[i].area <= 0 { break; }
                }
            }
        }
    }

    // ---- STAGE 3: Temporal Slot Association + Crater-Resilient Multi-Fragment UV Anchor + Velocity Filter + 8-DOF DLT ----
    var blob_used: bool[MAX_SLOTS] = [false; MAX_SLOTS];
    let risk_hi = gfork_opt::crc_certified_risk_hi(st.crc);
    let bleed_alarm = st.total_frames >= 10 && risk_hi > 0.12;
    var drift_sum: f64 = 0.0; var drift_cnt: i64 = 0;
    var jump_sum:  f64 = 0.0; var jump_cnt: i64 = 0;

    for si in 0..MAX_SLOTS {
        if !st.slots[si].active { continue; }
        var best_bi: i64 = -1;
        let max_jump = clamp(st.slots[si].last_span * 0.95, 28.0, 88.0);
        var best_d2: f64 = max_jump * max_jump;
        for bi in 0..n_blobs {
            if blob_used[bi] || blobs[bi].cls != st.slots[si].cls { continue; }
            let dx = blobs[bi].cx - st.slots[si].cx;
            let dy = blobs[bi].cy - st.slots[si].cy;
            let d2 = dx * dx + dy * dy;
            if d2 < best_d2 { best_d2 = d2; best_bi = bi; }
        }
        if best_bi >= 0 {
            blob_used[best_bi] = true;
            var bl = blobs[best_bi];
            // Pass-5 Visual-VOPR Guided Crater/Occluder Fragment Merge (Collinear Extension, ZERO Cross-Banner Spanning!):
            // Merges secondary `cls == 1` crater fragments strictly INSIDE this slot's previous hull by extending
            // the primary fragment's perspective top/bottom lines out to the secondary fragment's outer x-extent!
            if bl.cls == 1 && st.slots[si].hg.valid {
                let prev_w = max(16.0, (st.slots[si].hg.x1 - st.slots[si].hg.x0) as f64);
                let hx0 = (st.slots[si].hg.x0 as f64) - 6.0;
                let hx1 = (st.slots[si].hg.x1 as f64) + 6.0;
                let hy0 = (st.slots[si].hg.y0 as f64) - 6.0;
                let hy1 = (st.slots[si].hg.y1 as f64) + 6.0;
                for bi2 in 0..n_blobs {
                    if blob_used[bi2] || blobs[bi2].cls != 1 { continue; }
                    let f2 = blobs[bi2];
                    if f2.cx >= hx0 && f2.cx <= hx1 && f2.cy >= hy0 && f2.cy <= hy1 {
                        let m_x0 = min(min(bl.qx[0], bl.qx[3]), min(f2.qx[0], f2.qx[3]));
                        let m_x1 = max(max(bl.qx[1], bl.qx[2]), max(f2.qx[1], f2.qx[2]));
                        if (m_x1 - m_x0) <= prev_w * 1.08 + 6.0 {
                            let nx0 = if f2.cx < bl.cx { min(bl.qx[0], f2.qx[0]) } else { bl.qx[0] };
                            let nx3 = if f2.cx < bl.cx { min(bl.qx[3], f2.qx[3]) } else { bl.qx[3] };
                            let nx1 = if f2.cx < bl.cx { bl.qx[1] } else { max(bl.qx[1], f2.qx[1]) };
                            let nx2 = if f2.cx < bl.cx { bl.qx[2] } else { max(bl.qx[2], f2.qx[2]) };
                            var fx: f64[4] = [0.0; 4]; var fy: f64[4] = [0.0; 4];
                            if extend_quad_collinear(bl.qx, bl.qy, nx0, nx1, nx2, nx3, h, fx, fy) {
                                blob_used[bi2] = true;
                                let tot_a = bl.area + f2.area;
                                bl.cx = (bl.cx * bl.area + f2.cx * f2.area) / max(1, tot_a);
                                bl.cy = (bl.cy * bl.area + f2.cy * f2.area) / max(1, tot_a);
                                bl.area = tot_a;
                                bl.qx = fx; bl.qy = fy;
                            }
                        }
                    }
                }
            }
            align_quad_temporal(bl.qx, bl.qy, st.slots[si].last_qx, st.slots[si].last_qy);
            // Pass-9 Broadcast-Grade Tracker:
            //   1. Estimates unclamped 3-DOF rigid similarity motion `(tx, ty, sc)` via 2-pass Huber-IRLS (0-lag pans!).
            //   2. On steady tracked static billboards, runs DIRECT 1-px Edge-Normal Sub-Pixel Bezel Refinement
            //      with MAP temporal slope prior (`refine_quad_edge_normal`) -> bypasses coarse-grid phase aliasing!
            //   3. Smooths with a Zero-Overshoot Coupled Centroid + Shape Filter (0 ringing, 0 opposing-corner wobble!).
            var sm_x: f64[4] = bl.qx;
            var sm_y: f64[4] = bl.qy;
            let area_drop = st.slots[si].area > 0 && bl.area * 2 < st.slots[si].area;
            if st.slots[si].hg.valid {
                let prev_cx = 0.25 * (st.slots[si].last_qx[0] + st.slots[si].last_qx[1] + st.slots[si].last_qx[2] + st.slots[si].last_qx[3]);
                let prev_cy = 0.25 * (st.slots[si].last_qy[0] + st.slots[si].last_qy[1] + st.slots[si].last_qy[2] + st.slots[si].last_qy[3]);
                let raw_cx = 0.25 * (bl.qx[0] + bl.qx[1] + bl.qx[2] + bl.qx[3]);
                let raw_cy = 0.25 * (bl.qy[0] + bl.qy[1] + bl.qy[2] + bl.qy[3]);
                let cur_sp = quad_diag_span(bl.qx, bl.qy);
                let prv_sp = max(8.0, st.slots[si].last_span);
                let s_lo: f64 = if bl.cls == 1 { 0.94 } else { 0.88 };
                let s_hi: f64 = if bl.cls == 1 { 1.06 } else { 1.12 };
                let area_dropped = bl.cls == 1 && st.slots[si].peak_area > 20 && bl.area < st.slots[si].peak_area * st.cfg.crater_lock;
                let area_growing = st.slots[si].area > 0 && bl.area >= 12 && bl.area * 100 > st.slots[si].area * 112;

                var pred_qx: f64[4] = [0.0; 4]; var pred_qy: f64[4] = [0.0; 4];
                var used_en = false;
                var one_sided_reveal = false;
                let is_expanding = cur_sp > prv_sp * 1.012 || area_growing;
                // One-Sided Column-Occlusion Reveal / Collapse Guard (`cls == 1`, unified left/right symmetry):
                // Prevents symmetric centroid-centered `(tx, sc <= 1.06)` from pushing an anchored bezel +24 px off
                // when a column-split fragment merges on the opposite side, OR collapsing width when a sliver briefly hides!
                let lam_s = clamp(st.cfg.stat_beta * 600.0, 40.0, 600.0);
                if bl.cls == 1 && !area_dropped {
                    let prev_lx = 0.5 * (st.slots[si].last_qx[0] + st.slots[si].last_qx[3]);
                    let prev_rx = 0.5 * (st.slots[si].last_qx[1] + st.slots[si].last_qx[2]);
                    let cur_lx = 0.5 * (bl.qx[0] + bl.qx[3]);
                    let cur_rx = 0.5 * (bl.qx[1] + bl.qx[2]);
                    let d_l = cur_lx - prev_lx;
                    let d_r = cur_rx - prev_rx;
                    let prev_w = max(12.0, prev_rx - prev_lx);
                    let cur_w = max(12.0, cur_rx - cur_lx);
                    let interior = prev_lx > 10.0 && prev_rx < (w - 11);
                    let rev_r = abs(d_l) <= 12.0 && d_r > 12.0;
                    let rev_l = abs(d_r) <= 12.0 && d_l < -12.0;
                    let col_r = cur_w >= 28.0 && interior && abs(d_l) <= 12.0 && d_r < -12.0;
                    let col_l = cur_w >= 28.0 && interior && abs(d_r) <= 12.0 && d_l > 12.0;
                    let is_rev = rev_r || rev_l;
                    if is_rev || col_r || col_l {
                        let big_reveal = !interior || (st.slots[si].area > 0 && bl.area * 100 > st.slots[si].area * 125);
                        if is_rev && big_reveal {
                            one_sided_reveal = true;
                            pred_qx = bl.qx; pred_qy = bl.qy;
                        } else {
                            let anchor_left = rev_r || col_r;
                            let p_tw = max(8.0, st.slots[si].last_qx[1] - st.slots[si].last_qx[0]);
                            let p_bw = max(8.0, st.slots[si].last_qx[2] - st.slots[si].last_qx[3]);
                            let c_tw = max(8.0, bl.qx[1] - bl.qx[0]);
                            let c_bw = max(8.0, bl.qx[2] - bl.qx[3]);
                            let mt_blend = 0.72 * ((st.slots[si].last_qy[1] - st.slots[si].last_qy[0]) / p_tw)
                                         + 0.28 * ((bl.qy[1] - bl.qy[0]) / c_tw);
                            let mb_blend = 0.72 * ((st.slots[si].last_qy[2] - st.slots[si].last_qy[3]) / p_bw)
                                         + 0.28 * ((bl.qy[2] - bl.qy[3]) / c_bw);
                            let tgt_w = if is_rev {
                                prev_w + min(d_r - d_l, 7.5)
                            } else {
                                let ph = max(8.0, if anchor_left { st.slots[si].last_qy[3] - st.slots[si].last_qy[0] } else { st.slots[si].last_qy[2] - st.slots[si].last_qy[1] });
                                let ch = max(8.0, if anchor_left { bl.qy[3] - bl.qy[0] } else { bl.qy[2] - bl.qy[1] });
                                prev_w * clamp(ch / ph, 0.94, 1.08)
                            };
                            let ax_t = if anchor_left { bl.qx[0] } else { bl.qx[1] };
                            let ay_t = if anchor_left { bl.qy[0] } else { bl.qy[1] };
                            let ax_b = if anchor_left { bl.qx[3] } else { bl.qx[2] };
                            let ay_b = if anchor_left { bl.qy[3] } else { bl.qy[2] };
                            let nx0 = if anchor_left { bl.qx[0] } else if is_rev { min(bl.qx[1] - 12.0, max(bl.qx[0], bl.qx[1] - tgt_w)) } else { clamp(bl.qx[1] - tgt_w, 0.0, bl.qx[0]) };
                            let nx1 = if !anchor_left { bl.qx[1] } else if is_rev { max(bl.qx[0] + 12.0, min(bl.qx[1], bl.qx[0] + tgt_w)) } else { clamp(bl.qx[0] + tgt_w, bl.qx[1], (w - 1) * 1.0) };
                            let nx2 = if !anchor_left { bl.qx[2] } else if is_rev { max(bl.qx[3] + 12.0, min(bl.qx[2], bl.qx[3] + tgt_w)) } else { clamp(bl.qx[3] + tgt_w, bl.qx[2], (w - 1) * 1.0) };
                            let nx3 = if anchor_left { bl.qx[3] } else if is_rev { min(bl.qx[2] - 12.0, max(bl.qx[3], bl.qx[2] - tgt_w)) } else { clamp(bl.qx[2] - tgt_w, 0.0, bl.qx[3]) };
                            var ex_x: f64[4] = [0.0; 4]; var ex_y: f64[4] = [0.0; 4];
                            if extend_quad_anchored_slope(ax_t, ay_t, ax_b, ay_b, nx0, nx1, nx2, nx3, mt_blend, mb_blend, h, ex_x, ex_y) {
                                bl.qx = ex_x; bl.qy = ex_y;
                                one_sided_reveal = true;
                                pred_qx = bl.qx; pred_qy = bl.qy;
                            }
                        }
                    }
                }
                if one_sided_reveal {
                    var rqx: f64[4] = [0.0; 4]; var rqy: f64[4] = [0.0; 4];
                    if refine_quad_edge_normal(raw_fb, w, h, bl.cls, pred_qx, pred_qy, lam_s, rqx, rqy) {
                        bl.qx = rqx; bl.qy = rqy;
                    }
                    used_en = true;
                } else if area_dropped {
                    var cdx: f64[4] = [0.0; 4]; var cdy: f64[4] = [0.0; 4]; var cdist: f64[4] = [0.0; 4];
                    for k in 0..4 {
                        cdx[k] = bl.qx[k] - st.slots[si].last_qx[k];
                        cdy[k] = bl.qy[k] - st.slots[si].last_qy[k];
                        cdist[k] = sqrt(cdx[k] * cdx[k] + cdy[k] * cdy[k]);
                    }
                    var i0: i64 = 0; var i1: i64 = 1;
                    if cdist[1] < cdist[0] { i0 = 1; i1 = 0; }
                    for k in 2..4 {
                        if cdist[k] < cdist[i0] { i1 = i0; i0 = k; }
                        else if cdist[k] < cdist[i1] { i1 = k; }
                    }
                    let pan_x = 0.5 * (cdx[i0] + cdx[i1]);
                    let pan_y = 0.5 * (cdy[i0] + cdy[i1]);
                    let p_d01 = sqrt((st.slots[si].last_qx[i1] - st.slots[si].last_qx[i0]) * (st.slots[si].last_qx[i1] - st.slots[si].last_qx[i0])
                                   + (st.slots[si].last_qy[i1] - st.slots[si].last_qy[i0]) * (st.slots[si].last_qy[i1] - st.slots[si].last_qy[i0]));
                    let c_d01 = sqrt((bl.qx[i1] - bl.qx[i0]) * (bl.qx[i1] - bl.qx[i0]) + (bl.qy[i1] - bl.qy[i0]) * (bl.qy[i1] - bl.qy[i0]));
                    let sc_d = if p_d01 > 10.0 { clamp(c_d01 / p_d01, 0.94, 1.07) } else { 1.0 };
                    let anch_x = 0.5 * (st.slots[si].last_qx[i0] + st.slots[si].last_qx[i1]);
                    let anch_y = 0.5 * (st.slots[si].last_qy[i0] + st.slots[si].last_qy[i1]);
                    for k in 0..4 {
                        pred_qx[k] = clamp(anch_x + pan_x + (st.slots[si].last_qx[k] - anch_x) * sc_d, 0.0, (w - 1) * 1.0);
                        pred_qy[k] = clamp(anch_y + pan_y + (st.slots[si].last_qy[k] - anch_y) * sc_d, 0.0, (h - 1) * 1.0);
                    }
                    let pan_mag_d = sqrt(pan_x * pan_x + pan_y * pan_y);
                    var rqx: f64[4] = [0.0; 4]; var rqy: f64[4] = [0.0; 4];
                    if pan_mag_d < 36.0 && prv_sp >= 26.0 &&
                       refine_quad_edge_normal(raw_fb, w, h, bl.cls, pred_qx, pred_qy, lam_s, rqx, rqy) {
                        bl.qx = rqx; bl.qy = rqy;
                        used_en = true;
                    } else if pan_mag_d < 36.0 {
                        for k in 0..4 {
                            let err = sqrt((bl.qx[k] - pred_qx[k]) * (bl.qx[k] - pred_qx[k]) + (bl.qy[k] - pred_qy[k]) * (bl.qy[k] - pred_qy[k]));
                            if err > 5.0 { bl.qx[k] = pred_qx[k] + (bl.qx[k] - pred_qx[k]) * 0.25; bl.qy[k] = pred_qy[k] + (bl.qy[k] - pred_qy[k]) * 0.25; }
                        }
                    }
                } else {
                    var tx = raw_cx - prev_cx;
                    var ty = raw_cy - prev_cy;
                    var sc = clamp(cur_sp / prv_sp, s_lo, s_hi);
                    let pan_mag = sqrt(tx * tx + ty * ty);
                    if pan_mag < 42.0 {
                        for pass in 0..2 {
                            var sw:    f64 = 0.0; var sdx: f64 = 0.0; var sdy: f64 = 0.0;
                            var s_num: f64 = 0.0; var s_den: f64 = 0.0;
                            for k in 0..4 {
                                let rx = st.slots[si].last_qx[k] - prev_cx;
                                let ry = st.slots[si].last_qy[k] - prev_cy;
                                let ex = bl.qx[k] - (prev_cx + tx + rx * sc);
                                let ey = bl.qy[k] - (prev_cy + ty + ry * sc);
                                let er = sqrt(ex * ex + ey * ey);
                                let wt: f64 = if pass == 0 { 1.0 } else if er <= 1.6 { 1.0 } else { 1.6 / er };
                                sw += wt;
                                sdx += wt * (bl.qx[k] - (prev_cx + rx * sc));
                                sdy += wt * (bl.qy[k] - (prev_cy + ry * sc));
                            }
                            if sw > 0.5 { tx = sdx / sw; ty = sdy / sw; }
                            for k in 0..4 {
                                let rx = st.slots[si].last_qx[k] - prev_cx;
                                let ry = st.slots[si].last_qy[k] - prev_cy;
                                let qx_c = bl.qx[k] - (prev_cx + tx);
                                let qy_c = bl.qy[k] - (prev_cy + ty);
                                let ex = qx_c - rx * sc; let ey = qy_c - ry * sc;
                                let er = sqrt(ex * ex + ey * ey);
                                let wt: f64 = if pass == 0 { 1.0 } else if er <= 1.6 { 1.0 } else { 1.6 / er };
                                s_num += wt * (rx * qx_c + ry * qy_c);
                                s_den += wt * (rx * rx + ry * ry);
                            }
                            if s_den > 16.0 { sc = clamp(s_num / s_den, s_lo, s_hi); }
                        }
                        var sx_p = sc; var sy_p = sc;
                        if bl.cls == 2 {
                            let pw_b = max(4.0, 0.5 * ((st.slots[si].last_qx[1] - st.slots[si].last_qx[0]) + (st.slots[si].last_qx[2] - st.slots[si].last_qx[3])));
                            let ph_b = max(4.0, 0.5 * ((st.slots[si].last_qy[3] - st.slots[si].last_qy[0]) + (st.slots[si].last_qy[2] - st.slots[si].last_qy[1])));
                            let cw_b = max(4.0, 0.5 * ((bl.qx[1] - bl.qx[0]) + (bl.qx[2] - bl.qx[3])));
                            let ch_b = max(4.0, 0.5 * ((bl.qy[3] - bl.qy[0]) + (bl.qy[2] - bl.qy[1])));
                            sx_p = clamp(cw_b / pw_b, 0.84, 1.18);
                            sy_p = clamp(ch_b / ph_b, 0.86, 1.16);
                        }
                        for k in 0..4 {
                            pred_qx[k] = clamp(prev_cx + tx + (st.slots[si].last_qx[k] - prev_cx) * sx_p, 0.0, (w - 1) * 1.0);
                            pred_qy[k] = clamp(prev_cy + ty + (st.slots[si].last_qy[k] - prev_cy) * sy_p, 0.0, (h - 1) * 1.0);
                        }
                        if bl.cls == 1 && prv_sp >= 28.0 {
                            var rqx: f64[4] = [0.0; 4]; var rqy: f64[4] = [0.0; 4];
                            if refine_quad_edge_normal(raw_fb, w, h, bl.cls, pred_qx, pred_qy, lam_s, rqx, rqy) {
                                bl.qx = rqx; bl.qy = rqy;
                                used_en = true;
                            }
                        }
                        if !used_en {
                            let alpha_nr: f64 = if bl.cls == 1 { if is_expanding { 0.45 } else { 0.24 } } else { 0.62 };
                            let max_nr:   f64 = if bl.cls == 1 { if is_expanding { clamp(prv_sp * 0.05, 2.2, 4.2) } else { 1.10 } } else { 3.20 };
                            for k in 0..4 {
                                let dx_e = bl.qx[k] - pred_qx[k]; let dy_e = bl.qy[k] - pred_qy[k];
                                let err = sqrt(dx_e * dx_e + dy_e * dy_e);
                                let step = min(err * alpha_nr, max_nr);
                                let k_s = if err > 1.0e-5 { step / err } else { 0.0 };
                                bl.qx[k] = clamp(pred_qx[k] + dx_e * k_s, 0.0, (w - 1) * 1.0);
                                bl.qy[k] = clamp(pred_qy[k] + dy_e * k_s, 0.0, (h - 1) * 1.0);
                            }
                        }
                    }
                }

                // Zero-Overshoot Coupled Centroid + Shape Exponential Filter (responsive on locked edge-normal & zoom, zero ringing!)
                let m_cx = 0.25 * (bl.qx[0] + bl.qx[1] + bl.qx[2] + bl.qx[3]);
                let m_cy = 0.25 * (bl.qy[0] + bl.qy[1] + bl.qy[2] + bl.qy[3]);
                let t_cut = clamp((st.cfg.stat_cut - 10.0) / 8.0, 0.0, 1.0);
                let a_cent: f64 = if bl.cls == 2 { 0.98 }
                                  else if used_en { 0.96 }
                                  else { 0.94 + 0.04 * t_cut };
                let a_shp: f64 = if bl.cls == 2 { clamp(0.45 + (st.cfg.bot_cut - 14.0) * 0.03, 0.42, 0.82) }
                                  else if one_sided_reveal { 0.68 }
                                  else if used_en { clamp(0.36 + 0.16 * t_cut, 0.36, 0.56) }
                                  else if is_expanding { 0.42 }
                                  else if area_dropped { 0.18 }
                                  else { 0.20 + 0.18 * t_cut };
                let f_cx = prev_cx + a_cent * (m_cx - prev_cx);
                let f_cy = prev_cy + a_cent * (m_cy - prev_cy);
                for k in 0..4 {
                    let p_rx = st.slots[si].last_qx[k] - prev_cx;
                    let p_ry = st.slots[si].last_qy[k] - prev_cy;
                    let m_rx = bl.qx[k] - m_cx;
                    let m_ry = bl.qy[k] - m_cy;
                    sm_x[k] = clamp(f_cx + p_rx + a_shp * (m_rx - p_rx), 0.0, (w - 1) * 1.0);
                    sm_y[k] = clamp(f_cy + p_ry + a_shp * (m_ry - p_ry), 0.0, (h - 1) * 1.0);
                    let ex = sm_x[k] - bl.qx[k];
                    let ey = sm_y[k] - bl.qy[k];
                    drift_sum += sqrt(ex * ex + ey * ey);
                    drift_cnt += 1;
                }
            }
            if bl.area > st.slots[si].peak_area { st.slots[si].peak_area = bl.area; }
            st.slots[si].cx = bl.cx; st.slots[si].cy = bl.cy; st.slots[si].area = bl.area; st.slots[si].missed = 0;
            var hg = Homog8 {};
            if quad_geom_valid(sm_x, sm_y, 0.24, 26.0) && solve_homog_inv(sm_x, sm_y, hg) {
                let cur_span = quad_diag_span(sm_x, sm_y);
                if bl.cls == 1 && st.slots[si].last_span > 16.0 {
                    jump_sum += abs(cur_span - st.slots[si].last_span) / st.slots[si].last_span;
                    jump_cnt += 1;
                }
                st.slots[si].last_qx = sm_x;
                st.slots[si].last_qy = sm_y;
                st.slots[si].last_span = cur_span;
                st.slots[si].hg = hg;
            }
            st.slots[si].sm = step_ad_slot_machine(st.slots[si].sm, true, area_drop, bleed_alarm);
        } else {
            st.slots[si].missed += 1;
            st.slots[si].sm = step_ad_slot_machine(st.slots[si].sm, false, false, bleed_alarm);
            if st.slots[si].missed > 2 { st.slots[si].active = false; }
        }
    }
    if drift_cnt > 0 { tel.uv_drift_px = drift_sum / drift_cnt; }
    if jump_cnt > 0 { tel.uv_jump = jump_sum / jump_cnt; }

    // Spawn new tracked slots for unmatched blobs (sticky creative assignment based on initial viewport band!)
    for bi in 0..n_blobs {
        if blob_used[bi] || blobs[bi].cls == 0 || blobs[bi].area <= 0 { continue; }
        for si in 0..MAX_SLOTS {
            if !st.slots[si].active {
                let bl = blobs[bi];
                let k_init: i64 = if bl.cx < (w * 0.42) { 1 } else if bl.cx > (w * 0.68) { 2 } else { 0 };
                st.slots[si] = TrackedSlot {
                    active:    true, cls: bl.cls,
                    ad_kind:   if bl.cls == 2 { 3 } else { (k_init + st.campaign) % 3 },
                    cx:        bl.cx, cy: bl.cy, area: bl.area, peak_area: bl.area,
                    last_span: quad_diag_span(bl.qx, bl.qy),
                    last_qx:   bl.qx, last_qy: bl.qy,
                    sm:        AdSlotMachine { id: si + 1, .. }, ..
                };
                var hg = Homog8 {};
                if solve_homog_inv(bl.qx, bl.qy, hg) { st.slots[si].hg = hg; }
                st.slots[si].sm = step_ad_slot_machine(st.slots[si].sm, true, false, bleed_alarm);
                break;
            }
        }
    }

    // Publish primary snapshot & count active slots (sticky `ad_kind` never flips mid-pan!)
    var s_idx: i64 = 0;
    for si in 0..MAX_SLOTS {
        if !st.slots[si].active || !st.slots[si].hg.valid { continue; }
        if st.slots[si].cls == 1 {
            if s_idx == 0 { let _ = atomic_snap_publish<Homog8>(st.snap_primary, st.slots[si].hg); }
            s_idx += 1;
            tel.static_slots += 1;
        } else {
            st.slots[si].ad_kind = 3;
            tel.bot_slots += 1;
        }
    }

    // ---- STAGE 4: 2-Stage Trained T-MAC `int4` + Futamura `P3OccMlp` Occlusion + Physical Relighting ----
    let ad_view_sp = shared_clone<u8>(ad_bank);
    defer shared_release<u8>(ad_view_sp);
    let ad_bytes = shared_view<u8>(ad_view_sp);
    let vf = (fi_pos / 2) % VIDEO_FRAMES;
    let bf_base = (fi_pos / 3) % BOT_FRAMES;

    for si in 0..MAX_SLOTS {
        let sl = st.slots[si];
        if !sl.active || !sl.hg.valid || sl.sm.opacity_milli <= 0 { continue; }
        let roi_pad: i64 = if sl.cls == 1 { 2 } else { 0 };
        let x0 = max(1, sl.hg.x0 - roi_pad);
        let x1 = min(w - 1, sl.hg.x1 + roi_pad);
        let y0 = max(1, sl.hg.y0 - roi_pad);
        let y1 = min(h - 1, sl.hg.y1 + roi_pad);
        if x1 <= x0 + 2 || y1 <= y0 + 2 { continue; }

        // Measure pure-pixel border color temperature & ambient luminance (skipping carrier pixels!)
        var amb_r: f64 = 0.0; var amb_g: f64 = 0.0; var amb_b: f64 = 0.0; var amb_n: i64 = 0;
        let yt = max(0, y0 - 3); let yb = min(h - 1, y1 + 2);
        var bx = x0;
        while bx < x1 {
            let pt = raw_fb[yt * w + bx]; let pb = raw_fb[yb * w + bx];
            if !px_pass_carrier(pt, sl.cls, 10, 22) {
                amb_r += percept::px_r(pt); amb_g += percept::px_g(pt); amb_b += percept::px_b(pt); amb_n += 1;
            }
            if !px_pass_carrier(pb, sl.cls, 10, 22) {
                amb_r += percept::px_r(pb); amb_g += percept::px_g(pb); amb_b += percept::px_b(pb); amb_n += 1;
            }
            bx += 6;
        }
        let env_r = if amb_n > 0 { amb_r / amb_n } else { 0.25 };
        let env_g = if amb_n > 0 { amb_g / amb_n } else { 0.25 };
        let env_b = if amb_n > 0 { amb_b / amb_n } else { 0.25 };
        // Per-Slot `dm-style` OKLab Seasonal Color-Temperature & APCA Polite Contrast Envelope (<1 us/slot!):
        let env_lab = percept::rgb_to_oklab(env_r, env_g, env_b);
        let bcfg = st.blend;
        let b_temp = clamp_f64_safe(bcfg.oklab_temp_match, 0.0, 1.0);
        let b_apca = clamp_f64_safe(bcfg.apca_contrast_cap, 30.0, 95.0);
        let b_mist = clamp_f64_safe(bcfg.mist_veil_weight, 0.0, 1.0);
        let b_grain = clamp_f64_safe(bcfg.grain_weathering, 0.0, 1.0);
        let b_chroma = clamp_f64_safe(bcfg.chroma_scale, 0.4, 1.4);
        let b_opmax = clamp_f64_safe(bcfg.opacity_max, 0.5, 1.0);
        let tint_lab = percept::OkLab {
            l: 0.78,
            a: env_lab.a * b_temp,
            b: env_lab.b * b_temp,
        };
        let tr0, tg0, tb0 = percept::oklab_to_rgb(tint_lab);
        let t_norm = max(0.25, 0.299 * tr0 + 0.587 * tg0 + 0.114 * tb0);
        let tint_r = clamp_f64_safe(tr0 / t_norm, 0.72, 1.28);
        let tint_g = clamp_f64_safe(tg0 / t_norm, 0.72, 1.28);
        let tint_b = clamp_f64_safe(tb0 / t_norm, 0.72, 1.28);
        // APCA-inspired polite brightness ceiling relative to local seasonal surround (never neon sticker glare!)
        let apca_span = clamp_f64_safe(b_apca * 0.0082, 0.28, 0.85);
        let max_ad_lum = clamp_f64_safe(env_lab.l + apca_span, 0.38, 0.92);
        // Koschmieder seasonal mist veil scaled by external `mist_veil_weight`!
        let mist_veil = clamp_f64_safe(min(env_r, min(env_g, env_b)) * 0.55 * b_mist, 0.02, 0.26);

        let h0 = sl.hg.h[0]; let h1 = sl.hg.h[1]; let h2 = sl.hg.h[2];
        let h3 = sl.hg.h[3]; let h4 = sl.hg.h[4]; let h5 = sl.hg.h[5];
        let h6 = sl.hg.h[6]; let h7 = sl.hg.h[7];
        let base_op = (sl.sm.opacity_milli as f64) * 0.001;
        let want_cls = sl.cls;

        // Pick creative buffer slice inside immutable `SharedPage<u8>`
        let is_bot = sl.ad_kind == 3;
        let tex_w: i64 = if is_bot { BOT_AD_W } else { AD_W };
        let tex_h: i64 = if is_bot { BOT_AD_H } else { AD_H };
        let tex_off: i64 = if is_bot {
            AD_STATIC_BYTES * (2 + VIDEO_FRAMES) + ((bf_base + si) % BOT_FRAMES) * AD_BOT_BYTES
        } else if sl.ad_kind == 1 {
            AD_STATIC_BYTES * (2 + vf)
        } else if sl.ad_kind == 2 {
            AD_STATIC_BYTES
        } else {
            0
        };

        // Pass 4A: Trained 16-Feature T-MAC `int4` SIMD Slot Screener + Adaptive 12-Thread `par for` `P3OccMlp_infer`!
        let rw = x1 - x0;
        let rh = y1 - y0;
        let tmac_w_sl = P3_TMAC_W[..];
        var lut_i8: i8[128] = [0; 128];
        var lut32:  u8[256] = [0; 256];
        var out32:  i32[32] = [0; 32];
        // Sample ROI center's actual 16-D multi-scale feature vector -> quantize across 8 T-MAC nibble groups!
        let mid_x = (x0 + x1) / 2;
        let mid_y = (y0 + y1) / 2;
        let mid_td = if has_prev { abs(percept::px_luma(raw_fb[mid_y * w + mid_x]) - percept::px_luma(st.prev_fb[mid_y * w + mid_x])) } else { 0.0 };
        let roi_feat = percept::extract_pixel_features(raw_fb, w, h, mid_x, mid_y, mid_td);
        for g in 0..8 {
            let goff = g * 16;
            let f0 = clamp((roi_feat[(g * 4 + 0) & 15] * 6.0) as! i64, -6, 6);
            let f1 = clamp((roi_feat[(g * 4 + 1) & 15] * 6.0) as! i64, -6, 6);
            let f2 = clamp((roi_feat[(g * 4 + 2) & 15] * 6.0) as! i64, -6, 6);
            let f3 = clamp((roi_feat[(g * 4 + 3) & 15] * 6.0) as! i64, -6, 6);
            for li in 0..16 {
                let b0: i64 = if (li & 1) != 0 { 1 } else { -1 };
                let b1: i64 = if (li & 2) != 0 { 1 } else { -1 };
                let b2: i64 = if (li & 4) != 0 { 1 } else { -1 };
                let b3: i64 = if (li & 8) != 0 { 1 } else { -1 };
                lut_i8[goff + li] = clamp(b0 * f0 + b1 * f1 + b2 * f2 + b3 * f3, -24, 24) as! i8;
            }
        }
        let bias_c, ok_l = vsimd::tmac_shift_lut4_i8(lut_i8[..], 4, lut32[..]);
        assert(ok_l);
        vsimd::tmac_gemv32_i8(lut32[..], tmac_w_sl, 4, bias_c, out32[..]);
        // Coherent ROI-wide mean vote across all 16 trained hidden neurons (zero stripe bias!)
        var tmac_sum: i64 = 0;
        for ni in 0..16 { tmac_sum += out32[ni]; }
        let tmac_slot_bias: f64 = (if tmac_sum > 384 { 0.20 } else { 0.0 }) + st.cfg.occ_bias;

        let h0f = h0 as! f32; let h1f = h1 as! f32; let h2f = h2 as! f32; let h3f = h3 as! f32;
        let h4f = h4 as! f32; let h5f = h5 as! f32; let h6f = h6 as! f32; let h7f = h7 as! f32;
        let u_pad_f = (if want_cls == 1 { clamp(1.8 / max(16.0, rw as f64), 0.008, 0.08) } else { 0.0 }) as! f32;
        let v_pad_f = (if want_cls == 1 { clamp(1.8 / max(12.0, rh as f64), 0.008, 0.08) } else { 0.0 }) as! f32;
        let rn = rw * rh;
        stage4a_par_occ(raw_fb, st.prev_fb[..], has_prev, w, h, x0, y0, rw, rh,
                        h0f, h1f, h2f, h3f, h4f, h5f, h6f, h7f, u_pad_f, v_pad_f,
                        want_cls, tmac_slot_bias as! f32,
                        st.cfg.double_check_band as! f32, st.cfg.carrier_min, st.raw_matte[0..rn]);

        // Measure average raw carrier panel luminance (for exact physical lighting/shadow transfer!)
        var plum_sum: f64 = 0.0; var plum_n: i64 = 0;
        var sy_p:     i64 = 0;
        while sy_p < rh {
            let r_off = sy_p * rw;
            let fb_r = (y0 + sy_p) * w + x0;
            var sx_p: i64 = 0;
            while sx_p < rw {
                let m_v = st.raw_matte[r_off + sx_p];
                if m_v == 1 || m_v == 2 {
                    plum_sum += percept::px_luma(raw_fb[fb_r + sx_p]);
                    plum_n += 1;
                }
                sx_p += 4;
            }
            sy_p += 4;
        }
        let panel_lum = if plum_n > 0 { clamp(plum_sum / plum_n, 0.08, 0.85) } else { 0.35 };

        // Pass 4B: 12-Thread Pure-`f32` Selective `n3` + 3-Level Mipmap Warp + Physical Illumination Transfer + Soft Edge Feather!
        let op_f32 = min(base_op, b_opmax) as! f32;
        stage4b_par_blend(raw_fb, st.raw_matte[0..rn], ad_bytes, w, x0, y0, rw, rh, want_cls,
                          h0f, h1f, h2f, h3f, h4f, h5f, h6f, h7f, tex_w, tex_h, tex_off,
                          env_r as! f32, env_g as! f32, env_b as! f32,
                          tint_r as! f32, tint_g as! f32, tint_b as! f32,
                          panel_lum as! f32, max_ad_lum as! f32, mist_veil as! f32,
                          b_grain as! f32, b_chroma as! f32, op_f32,
                          st.roi_out_px[0..rn], st.roi_out_mv[0..rn]);
        let slot_tag = (si + 1) as! u16;
        for ly in 0..rh {
            let dst_row = (y0 + ly) * w + x0;
            let src_row = ly * rw;
            for lx in 0..rw {
                let mv = st.roi_out_mv[src_row + lx];
                if mv == 0 { continue; }
                let pidx = dst_row + lx;
                let prev_m = matte_out[pidx];
                if mv == 3 || mv == 4 {
                    if mv == 4 && (prev_m == 0 || prev_m == 3) { out_fb[pidx] = st.roi_out_px[src_row + lx]; }
                    if prev_m == 0 {
                        matte_out[pidx] = 3;
                        tel.occluded_fg_px += 1;
                    }
                } else if !(want_cls == 2 && prev_m == 2 && st.slot_map[pidx] != 0) {
                    out_fb[pidx] = st.roi_out_px[src_row + lx];
                    matte_out[pidx] = mv;
                    st.slot_map[pidx] = slot_tag;
                    if prev_m != mv {
                        if prev_m == 1 { tel.replaced_static -= 1; }
                        else if prev_m == 2 { tel.replaced_bot -= 1; }
                        else if prev_m == 3 { tel.occluded_fg_px -= 1; }
                        if mv == 1 { tel.replaced_static += 1; }
                        else if mv == 2 { tel.replaced_bot += 1; }
                    }
                }
            }
        }
    }

    // Update rolling raw stream history (0 allocs! Eliminated full 518k-px matte counting scan!)
    copy_from<u32>(st.prev_fb[0..npix], raw_fb[0..npix]);
    st.has_prev = true;

    // Reference-free CRC + DtACI live latency guard
    let tot_roi = tel.replaced_static + tel.replaced_bot + tel.occluded_fg_px;
    let occ_ratio = if tot_roi > 0 { (tel.occluded_fg_px as f64) / tot_roi } else { 0.0 };
    let clean_proxy = clamp(1.0 - occ_ratio * 0.05, 0.0, 1.0);
    let _ = gfork_opt::crc_observe_step(st.crc, clean_proxy, if occ_ratio > 0.65 { 1.0 } else { 0.0 });
    tel.crc_risk_hi = gfork_opt::crc_certified_risk_hi(st.crc);
    tel.pipe_ms = (clock() - t0) * 1000.0;
    tel.sla_breach = gfork_opt::dtaci_observe(st.dtaci, tel.pipe_ms, st.target_ms);
    if tel.sla_breach { st.total_breach += 1; }
    st.total_frames += 1;
    if cw_dec == ilp::PushDecision.Admitted {
        ilp::credit_release_rope(st.cw, st.rope, 1);
    }
    return tel;
}

// ============================================================================
// 6. High-Res Stacked Video Compositor (Raw Stream ON TOP, Black-Box P3 BELOW!)
//    + Mini Live Occlusion Matte Inset + Crisp Telemetry HUD Bar!
// ============================================================================
fn compose_stacked_frame(raw_fb: const u32[:], p3_fb: const u32[:], matte: const u8[:],
                         w: i64, h: i64, fi: i64, gpu_ms: f64, tel: const P3FrameTelemetry&,
                         stacked_out: u32[:]) {
    if w <= 0 || h <= 0 || w > 8192 || h > 8192 { return; }
    let npix = w * h;
    let sh = h * 2 + 4;
    if raw_fb.len < npix || p3_fb.len < npix || matte.len < npix || stacked_out.len < w * sh { return; }
    // Moody slate-amber 4-px separator bar between Top (Raw) and Bottom (Black-Box P3)!
    copy_from<u32>(stacked_out[0..npix], raw_fb[0..npix]);
    for y in h..(h + 4) {
        let row = y * w;
        for x in 0..w { stacked_out[row + x] = 0xFFB8843A; }
    }
    copy_from<u32>(stacked_out[((h + 4) * w)..(sh * w)], p3_fb[0..npix]);

    // Dark translucent telemetry banners at top of Panel 1 (Raw) and top of Panel 2 (Black-Box P3)
    let hdr_h = min(24, h);
    for py in 0..hdr_h {
        let r1 = py * w;
        let r2 = (h + 4 + py) * w;
        for px in 0..w {
            let p1 = stacked_out[r1 + px];
            let p2 = stacked_out[r2 + px];
            stacked_out[r1 + px] = pack_bgra(((p1 >> 16) & 255) >> 2, ((p1 >> 8) & 255) >> 2, (p1 & 255) >> 2);
            stacked_out[r2 + px] = pack_bgra(((p2 >> 16) & 255) >> 2, ((p2 >> 8) & 255) >> 2, (p2 & 255) >> 2);
        }
    }
    let safe_gms = if gfork_ml::f64_is_finite(gpu_ms) { clamp(gpu_ms, 0.0, 9999.0) } else { 0.0 };
    let safe_pms = if gfork_ml::f64_is_finite(tel.pipe_ms) { clamp(tel.pipe_ms, 0.0, 9999.0) } else { 0.0 };
    let safe_dr = if gfork_ml::f64_is_finite(tel.uv_drift_px) { clamp(tel.uv_drift_px, 0.0, 99.9) } else { 0.0 };
    let gms10 = (safe_gms * 10.0) as! i64;
    let pms10 = (safe_pms * 10.0) as! i64;
    let game_fps = clamp((1000.0 / max(0.5, safe_gms) + 0.5) as! i64, 1, 999);
    let p3_fps = clamp((1000.0 / max(0.2, safe_pms) + 0.5) as! i64, 1, 999);
    let e2e_fps = clamp((1000.0 / max(0.5, safe_gms + safe_pms) + 0.5) as! i64, 1, 999);
    let drift10 = clamp((safe_dr * 10.0 + 0.5) as! i64, 0, 999);
    let top_hdr = str("RAW GAME | ", game_fps, " FPS (", gms10 / 10, ".", gms10 % 10, "MS) | F", fi, " | HUD + DESTRUCTION");
    let bot_hdr = str("P3 | ", p3_fps, " FPS (", pms10 / 10, ".", pms10 % 10, "MS) | E2E ", e2e_fps,
                      " FPS | LAG ", tel.sim_lag_frames, "F | DRIFT ", drift10 / 10, ".", drift10 % 10, "PX | 0MB");
    gfork_ui::draw_text_bgra(stacked_out, w, sh, 10, 6, 2, top_hdr[..], 0xFFE4DDD0);
    gfork_ui::draw_text_bgra(stacked_out, w, sh, 10, h + 10, 2, bot_hdr[..], 0xFFE6BE78);

    // Crisp bottom-right Occlusion & Surface Matte Inset on Panel 2 (keeps lower-left tactical HUD 100% unobstructed!)
    let iw: i64 = 148; let ih: i64 = 84;
    if w >= iw + 12 && h >= ih + 30 {
        let ix0: i64 = w - iw - 12; let iy0: i64 = h + 30;
        for iy in 0..ih {
            let sy = (iy * h) / ih;
            for ix in 0..iw {
                let sx = (ix * w) / iw;
                let dst_i = (iy0 + iy) * w + (ix0 + ix);
                if ix < 2 || iy < 2 || ix >= iw - 2 || iy >= ih - 2 {
                    stacked_out[dst_i] = 0xFFB8843A;
                } else {
                    let mv = matte[sy * w + sx];
                    if mv == 1 { stacked_out[dst_i] = 0xFF56A8B2; }      // Static banner replaced
                    else if mv == 2 { stacked_out[dst_i] = 0xFFC47A58; } // Moving bot-back ad replaced!
                    else if mv == 3 { stacked_out[dst_i] = 0xFF68A872; } // FG occluder / crater / HUD excluded!
                    else { stacked_out[dst_i] = 0xFF10141A; }
                }
            }
        }
        gfork_ui::draw_text_bgra(stacked_out, w, sh, ix0 + 6, iy0 + 6, 1, "BLIND ML MATTE", 0xFFE6BE78);
    }
}

// ============================================================================
// Canonical Embed-Hood View Compositor, Post-Hoc G-Buf Accumulator & Visual-VOPR Slot Auditor
// (Single source of truth shared across `main`, `verify`, `visual_vopr_pilot`, & `p3_mobo`!)
// ============================================================================
// Composites Raw vs Black-Box P3 output (`mode`: 0=LIVE, 1=SPLIT, 2=MATTE, 3=OFF) into `disp_fb`.
fn compose_embed_hood(raw_fb: const u32[:], p3_fb: const u32[:], p3_matte: const u8[:],
                      w: i64, h: i64, mode: i64, disp_fb: u32[:]) {
    if w <= 0 || h <= 0 || w > 8192 || h > 8192 { return; }
    let n = w * h;
    if raw_fb.len < n || p3_fb.len < n || p3_matte.len < n || disp_fb.len < n { return; }
    if mode == 3 {
        copy_from<u32>(disp_fb[0..n], raw_fb[0..n]);
    } else if mode == 2 {
        for i in 0..n {
            let m = p3_matte[i];
            disp_fb[i] = if m == 1 { 0xFF30E8FF } else if m == 2 { 0xFFFF65E0 } else if m == 3 { 0xFF45FF78 } else { p3_fb[i] };
        }
    } else if mode == 1 {
        let mid = w / 2;
        for y in 0..h {
            let r = y * w;
            for x in 0..w {
                disp_fb[r + x] = if x == mid { 0xFFC8A464 } else if x < mid { raw_fb[r + x] } else { p3_fb[r + x] };
            }
        }
    } else {
        copy_from<u32>(disp_fb[0..n], p3_fb[0..n]);
    }
}

struct P3EvalAccum {
    gt_static:  i64 = 0,
    hit_static: i64 = 0,
    gt_bot:     i64 = 0,
    hit_bot:    i64 = 0,
    gt_fg:      i64 = 0,
    bleed_fg:   i64 = 0,
}

fn eval_gbuf_frame(gbuf: const u32[:], matte: const u8[:], npix: i64, acc: P3EvalAccum&) {
    if npix <= 0 || gbuf.len < npix || matte.len < npix { return; }
    for i in 0..npix {
        let gb = gbuf[i];
        let sid = gb & 15;
        let is_fg = (gb >> 4) & 1;
        let mv = matte[i];
        if sid >= 1 && sid <= 4 {
            acc.gt_static += 1;
            if mv == 1 { acc.hit_static += 1; }
        } else if sid >= 6 && sid <= 9 {
            acc.gt_bot += 1;
            if mv == 2 { acc.hit_bot += 1; }
        }
        if is_fg != 0 {
            acc.gt_fg += 1;
            if mv == 1 || mv == 2 { acc.bleed_fg += 1; }
        }
    }
}

// Unified Visual-VOPR slot auditor (0 game imports — takes explicit `raw_fb` + already-unpacked GT buffers!).
// `temp_mode`: `<0` = off (independent poses), `0` = all active slots, `1` = static billboards only.
fn audit_p3_visual_frame(raw_fb: const u32[:], p3_fb: const u32[:], gt_inst: const u16[:], gt_u8: const u8[:],
                         gt_v8: const u8[:], fg_m: const u8[:], p3_st: const P3StreamEngine&,
                         vts:   gfork_opt::VisualTemporalState&, th: const gfork_opt::VisualThresholds&,
                         w:     i64, h: i64, seed: u64, fi: i64, temp_mode: i64,
                         rep: gfork_opt::VisualReport&) {
    if w <= 0 || h <= 0 || w > 8192 || h > 8192 { return; }
    let npix = w * h;
    if p3_fb.len < npix || gt_inst.len < npix || gt_u8.len < npix || gt_v8.len < npix || fg_m.len < npix || p3_st.slot_map.len < npix { return; }
    let _ = gfork_opt::audit_visual_frame(p3_fb, gt_inst, p3_st.slot_map[..], fg_m, w, h, seed, fi, th, rep);
    var slot_h: f64[128] = [0.0; 128];
    var slot_v: u8[16]   = [0; 16];
    for si in 0..MAX_SLOTS {
        let stg = si + 1;
        if p3_st.slots[si].active && p3_st.slots[si].hg.valid && p3_st.slots[si].missed == 0 {
            if stg < 16 {
                slot_v[stg] = 1;
                for hi in 0..8 { slot_h[stg * 8 + hi] = p3_st.slots[si].hg.h[hi]; }
            }
            let _ = gfork_opt::audit_quad_geometry_th(stg, seed, fi,
                                                      p3_st.slots[si].last_qx, p3_st.slots[si].last_qy,
                                                      p3_st.slots[si].hg.h, th, rep);
            if temp_mode == 0 || (temp_mode == 1 && p3_st.slots[si].cls == 1) {
                let _ = gfork_opt::audit_temporal_quad(vts, stg, seed, fi,
                                                       p3_st.slots[si].last_qx, p3_st.slots[si].last_qy, th, rep);
            }
        } else if temp_mode >= 0 && stg < 16 {
            gfork_opt::reset_temporal_slot(vts, stg);
        }
    }
    let _ = gfork_opt::audit_uv_field_reprojection(gt_inst, gt_u8, gt_v8, p3_st.slot_map[..], fg_m,
                                                   slot_h[..], slot_v[..], w, h, seed, fi, th, rep);
    if raw_fb.len >= w * h {
        let _ = gfork_opt::audit_carrier_spill(raw_fb, p3_fb, gt_inst, fg_m, w, h, seed, fi, th, rep);
    }
    let _ = gfork_opt::audit_spectral_aliasing(p3_fb, w, h, seed, fi, th, rep);
}
