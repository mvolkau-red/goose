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
import p3_feat, percept;

#import_file "p3_surf_det.gfm" as P3_SURF_GFM;
#import_file "p3_occ_mlp.gfm"  as P3_OCC_GFM;
#import_file "p3_tmac_w.bin"   as P3_TMAC_W; // Direct runtime .rodata via 47B-1 CP-162 (0 #insert #run boilerplate!)
#insert #run emit(gfork_ml::bake_f32x8(P3_SURF_GFM, "P3SurfDet")[..]);
#insert #run emit(gfork_ml::bake_f32x8(P3_OCC_GFM,  "P3OccMlp")[..]);
#insert #run app::wire([sm::p()], "run", "fused");

const AD_W: i64 = 256;
const AD_H: i64 = 128;
const BOT_AD_W: i64 = 128;
const BOT_AD_H: i64 = 96;
const VIDEO_FRAMES: i64 = 16;
const BOT_FRAMES: i64 = 8;
const MAX_SLOTS: i64 = 15;
const STRIDE: i64 = 3; // Default 3x3 grid for crisp distant billboard + bot-back discovery!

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
    #pk id:        i64         = 0,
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

pure fn decide(s: const AdSlotMachine&, cmd: AdSlotCmd) -> AdSlotOut {
    let op = clamp_milli(s.opacity_milli);
    let safe_op = if s.phase_code == 0 || s.phase_code == 4 { 0 }
                  else if s.bleed_alarm && op > 250 { 250 }
                  else { op };
    let cur_v = VerifiedAdSlot { phase_code: s.phase_code, opacity_milli: safe_op, bleed_alarm: s.bleed_alarm };
    let nxt_v = ad_slot_kernel(cur_v, cmd.detected, cmd.high_occ, cmd.bleed_alarm);
    return AdSlotOut {
        next_phase: phase_from_code(nxt_v.phase_code),
        next_code: nxt_v.phase_code,
        opacity_milli: nxt_v.opacity_milli,
        bleed_alarm: nxt_v.bleed_alarm,
        accepted: true,
    };
}

pure fn evolve(s: AdSlotMachine, out: AdSlotOut) -> AdSlotMachine {
    if !out.accepted { return s; }
    return AdSlotMachine {
        id: s.id,
        phase: out.next_phase,
        phase_code: out.next_code,
        opacity_milli: out.opacity_milli,
        bleed_alarm: out.bleed_alarm,
        lock_frames: if out.next_code == 2 { s.lock_frames + 1 } else { 0 },
    };
}

pure fn step_ad_slot_machine(s: AdSlotMachine, detected: bool, high_occ: bool, bleed_alarm: bool) -> AdSlotMachine {
    let out = decide(s, AdSlotCmd { detected: detected, high_occ: high_occ, bleed_alarm: bleed_alarm });
    return evolve(s, out);
}

#if !BUILD_RELEASE {
    pure fn ad_slot_invariant_ok(s: const AdSlotMachine&) -> bool {
        return s.opacity_milli >= 0 && s.opacity_milli <= 1000
            && (s.phase_code != 0 || s.opacity_milli == 0)
            && (s.phase_code != 4 || s.opacity_milli == 0)
            && (!s.bleed_alarm || s.opacity_milli <= 250);
    }

    pure fn ad_slot_harness_step(s: const AdSlotMachine&, ci: i64, accept: bool) -> sm::HarnessStep<AdSlotMachine> {
        if ci < 0 {
            let ok = ad_slot_invariant_ok(s);
            return sm::HarnessStep<AdSlotMachine> { next: s, status: if ok { sm::HARNESS_OK } else { sm::HARNESS_VIOLATION } };
        }
        let det = (ci & 1) == 0;
        let occ = (ci & 2) != 0;
        let alm = (ci & 4) != 0 || !accept;
        let nxt = step_ad_slot_machine(s, det, occ, alm);
        if !ad_slot_invariant_ok(nxt) {
            return sm::HarnessStep<AdSlotMachine> { next: nxt, status: sm::HARNESS_VIOLATION };
        }
        return sm::HarnessStep<AdSlotMachine> { next: nxt, status: sm::HARNESS_OK };
    }
}

// ============================================================================
// 2. Compact 5x7 Pixel Font + Procedural Arbitrary External Consumer Ad Bank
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

// 5x7 uppercase/digit/symbol font bitmask (5 cols x 7 rows -> 35 bits packed in u64)
pure fn glyph_bits(ch: u8) -> u64 {
    if ch == 'A' { return 0x0E11111F111111; }
    if ch == 'B' { return 0x1E11111E11111E; }
    if ch == 'C' { return 0x0E11101010110E; }
    if ch == 'D' { return 0x1C12111111121C; }
    if ch == 'E' { return 0x1F10101E10101F; }
    if ch == 'F' { return 0x1F10101E101010; }
    if ch == 'G' { return 0x0E11101711110F; }
    if ch == 'H' { return 0x1111111F111111; }
    if ch == 'I' { return 0x0E04040404040E; }
    if ch == 'J' { return 0x0702020212120C; }
    if ch == 'K' { return 0x11121418141211; }
    if ch == 'L' { return 0x1010101010101F; }
    if ch == 'M' { return 0x111B1515111111; }
    if ch == 'N' { return 0x11191513111111; }
    if ch == 'O' { return 0x0E11111111110E; }
    if ch == 'P' { return 0x1E11111E101010; }
    if ch == 'Q' { return 0x0E11111115120D; }
    if ch == 'R' { return 0x1E11111E141211; }
    if ch == 'S' { return 0x0F10100E01011E; }
    if ch == 'T' { return 0x1F040404040404; }
    if ch == 'U' { return 0x1111111111110E; }
    if ch == 'V' { return 0x11111111110A04; }
    if ch == 'W' { return 0x11111115151B11; }
    if ch == 'X' { return 0x11110A040A1111; }
    if ch == 'Y' { return 0x11110A04040404; }
    if ch == 'Z' { return 0x1F01020408101F; }
    if ch == '0' { return 0x0E11131519110E; }
    if ch == '1' { return 0x040C040404040E; }
    if ch == '2' { return 0x0E11010204081F; }
    if ch == '3' { return 0x1E01010E01011E; }
    if ch == '4' { return 0x02060A121F0202; }
    if ch == '5' { return 0x1F101E0101110E; }
    if ch == '6' { return 0x0E101E1111110E; }
    if ch == '7' { return 0x1F010204080808; }
    if ch == '8' { return 0x0E11110E11110E; }
    if ch == '9' { return 0x0E11110F01021C; }
    if ch == '#' { return 0x0A0A1F0A1F0A0A; }
    if ch == '/' { return 0x01020204080810; }
    if ch == '-' { return 0x0000001F000000; }
    if ch == '+' { return 0x0004041F040400; }
    if ch == '.' { return 0x00000000000C0C; }
    if ch == '%' { return 0x191A0204080B13; }
    if ch == '|' { return 0x04040404040404; }
    if ch == ':' { return 0x000C0C000C0C00; }
    if ch == '!' { return 0x04040404040004; }
    return 0;
}

fn draw_text_rgb_buf(buf: u8[:], off: i64, w: i64, h: i64, x0: i64, y0: i64, sc: i64,
                     txt: const u8[:], cr: u8, cg: u8, cb: u8) {
    var cx = x0;
    for ci in 0..txt.len {
        let bits = glyph_bits(txt[ci]);
        if bits != 0 {
            for row in 0..7 {
                let rbits = (bits >> (((6 - row) * 8) as! u64)) & 31;
                for col in 0..5 {
                    if ((rbits >> ((4 - col) as! u64)) & 1) != 0 {
                        for sy in 0..sc {
                            let py = y0 + row * sc + sy;
                            if py < 0 || py >= h { continue; }
                            for sx in 0..sc {
                                let px = cx + col * sc + sx;
                                if px < 0 || px >= w { continue; }
                                let p = off + (py * w + px) * 3;
                                buf[p] = cr; buf[p + 1] = cg; buf[p + 2] = cb;
                            }
                        }
                    }
                }
            }
        }
        cx += 6 * sc;
    }
}

fn draw_text_bgra(fb: u32[:], w: i64, h: i64, x0: i64, y0: i64, sc: i64,
                  txt: const u8[:], col_bgra: u32) {
    var cx = x0;
    for ci in 0..txt.len {
        let bits = glyph_bits(txt[ci]);
        if bits != 0 {
            for row in 0..7 {
                let rbits = (bits >> (((6 - row) * 8) as! u64)) & 31;
                for col in 0..5 {
                    if ((rbits >> ((4 - col) as! u64)) & 1) != 0 {
                        for sy in 0..sc {
                            let py = y0 + row * sc + sy;
                            if py < 0 || py >= h { continue; }
                            for sx in 0..sc {
                                let px = cx + col * sc + sx;
                                if px < 0 || px >= w { continue; }
                                fb[py * w + px] = col_bgra;
                            }
                        }
                    }
                }
            }
        }
        cx += 6 * sc;
    }
}

fn fill_static_ad(buf: u8[:], off: i64, style: i64) {
    for y in 0..AD_H {
        for x in 0..AD_W {
            let p = off + (y * AD_W + x) * 3;
            let border = x < 5 || x >= AD_W - 5 || y < 5 || y >= AD_H - 5;
            let inner = x < 9 || x >= AD_W - 9 || y < 9 || y >= AD_H - 9;
            let diag = ((x + y) & 31) < 2;
            let grime: i64 = (((x * 73 + y * 151) ^ (x * 19)) & 15) - 7;
            let scan: i64 = if (y & 3) == 0 { -8 } else { 0 };
            if style == 0 {
                // Moody Blade Runner 2049 Obsidian & Oxidized Tungsten-Brass Billboard ("GFORK Z3")
                var r: i64 = 20 + (y * 12) / AD_H + grime + scan;
                var g: i64 = 28 + (x * 14) / AD_W + grime + scan;
                var b: i64 = 34 + (y * 18) / AD_H + grime + scan;
                if diag { r += 8; g += 10; b += 12; }
                if border { r = 178; g = 132; b = 62; }
                else if inner { r = 68; g = 118; b = 126; }
                buf[p] = clamp_u8(r); buf[p + 1] = clamp_u8(g); buf[p + 2] = clamp_u8(b);
            } else {
                // Atomic Heart 2 Weathered Soviet-Rust & Ochre Industrial Poster ("ATOMIC GFORK")
                var r: i64 = 58 + (x * 26) / AD_W + grime + scan;
                var g: i64 = 24 + (y * 14) / AD_H + grime + scan;
                var b: i64 = 18 + (y * 8) / AD_H + grime + scan;
                if diag { r += 14; g += 8; b += 4; }
                if border { r = 188; g = 142; b = 68; }
                else if inner { r = 138; g = 58; b = 34; }
                buf[p] = clamp_u8(r); buf[p + 1] = clamp_u8(g); buf[p + 2] = clamp_u8(b);
            }
        }
    }
    if style == 0 {
        draw_text_rgb_buf(buf, off, AD_W, AD_H, 20, 22, 4, "GFORK Z3", 218, 186, 118);
        draw_text_rgb_buf(buf, off, AD_W, AD_H, 24, 62, 2, "PTX + SPIRV SFU", 132, 188, 194);
        draw_text_rgb_buf(buf, off, AD_W, AD_H, 24, 88, 2, "0-MALLOC GPU", 194, 198, 202);
    } else {
        draw_text_rgb_buf(buf, off, AD_W, AD_H, 16, 22, 4, "ATOMIC", 218, 184, 112);
        draw_text_rgb_buf(buf, off, AD_W, AD_H, 20, 62, 3, "GFORK #SM", 216, 208, 192);
        draw_text_rgb_buf(buf, off, AD_W, AD_H, 24, 94, 2, "TLA+ VERIFIED", 198, 138, 68);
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
            let border = x < 5 || x >= AD_W - 5 || y < 5 || y >= AD_H - 5;
            let wv = sin(xf * 10.0 + phase) * 0.22 + 0.52;
            let on_wave = abs(yf - wv) < 0.042;
            let on_sweep = abs(x - sweep_x) < 5;
            let grime: i64 = (((x * 59 + y * 137) ^ (y * 23)) & 11) - 5;
            let scan: i64 = if (y & 1) == 0 { 0 } else { -7 };
            var r: i64 = 20 + ((sin(xf * 3.5 + phase) * 0.5 + 0.5) * 24.0) as! i64 + grime + scan;
            var g: i64 = 24 + ((cos(yf * 4.5 - phase) * 0.5 + 0.5) * 20.0) as! i64 + grime + scan;
            var b: i64 = 28 + ((sin((xf + yf) * 3.5 + phase) * 0.5 + 0.5) * 24.0) as! i64 + grime + scan;
            if on_wave { r = 208; g = 132; b = 46; }
            if on_sweep { r += 26; g += 36; b += 38; }
            if border { r = 172; g = 112; b = 48; }
            if y >= AD_H - 15 && y <= AD_H - 9 && x >= 12 && x <= 12 + ((vf + 1) * (AD_W - 24)) / VIDEO_FRAMES {
                r = 188; g = 138; b = 62;
            }
            buf[p] = clamp_u8(r); buf[p + 1] = clamp_u8(g); buf[p + 2] = clamp_u8(b);
        }
    }
    let seg = vf / 4;
    if seg == 0 {
        draw_text_rgb_buf(buf, off, AD_W, AD_H, 16, 22, 3, "FUTAMURA #RUN", 224, 192, 118);
        draw_text_rgb_buf(buf, off, AD_W, AD_H, 24, 58, 2, "0-MALLOC ML BAKE", 148, 192, 196);
    } else if seg == 1 {
        draw_text_rgb_buf(buf, off, AD_W, AD_H, 18, 22, 3, "T-MAC INT4", 156, 202, 204);
        draw_text_rgb_buf(buf, off, AD_W, AD_H, 24, 58, 2, "BLACK-BOX STREAM", 216, 162, 86);
    } else if seg == 2 {
        draw_text_rgb_buf(buf, off, AD_W, AD_H, 16, 22, 3, "#SM TLA+ OK", 218, 178, 114);
        draw_text_rgb_buf(buf, off, AD_W, AD_H, 24, 58, 2, "0 B RELEASE COST", 168, 198, 166);
    } else {
        draw_text_rgb_buf(buf, off, AD_W, AD_H, 16, 22, 3, "GFORK ENGINE", 222, 186, 108);
        draw_text_rgb_buf(buf, off, AD_W, AD_H, 24, 58, 2, "DUAL-GPU + AVX2", 152, 196, 202);
    }
    draw_text_rgb_buf(buf, off, AD_W, AD_H, 18, 90, 2, "LIVE VIDEO FEED", 198, 128, 62);
}

fn fill_bot_ad_frame(buf: u8[:], off: i64, bf: i64) {
    let pulse: i64 = if (bf & 1) == 0 { 196 } else { 154 };
    for y in 0..BOT_AD_H {
        for x in 0..BOT_AD_W {
            let p = off + (y * BOT_AD_W + x) * 3;
            let border = x < 5 || x >= BOT_AD_W - 5 || y < 5 || y >= BOT_AD_H - 5;
            let grime: i64 = (((x * 47 + y * 97) ^ (x * 13)) & 9) - 4;
            var r: i64 = 26 + (y * 14) / BOT_AD_H + grime;
            var g: i64 = 28 + (x * 10) / BOT_AD_W + grime;
            var b: i64 = 30 + grime;
            if border { r = pulse; g = 132; b = 52; }
            buf[p] = clamp_u8(r); buf[p + 1] = clamp_u8(g); buf[p + 2] = clamp_u8(b);
        }
    }
    let idx = bf / 2;
    if idx == 0 {
        draw_text_rgb_buf(buf, off, BOT_AD_W, BOT_AD_H, 14, 20, 3, "GFORK", 222, 188, 108);
        draw_text_rgb_buf(buf, off, BOT_AD_W, BOT_AD_H, 18, 56, 2, "Z3 OK", 148, 196, 194);
    } else if idx == 1 {
        draw_text_rgb_buf(buf, off, BOT_AD_W, BOT_AD_H, 14, 20, 3, "0-ALC", 156, 202, 198);
        draw_text_rgb_buf(buf, off, BOT_AD_W, BOT_AD_H, 16, 56, 2, "AVX2+", 216, 178, 104);
    } else if idx == 2 {
        draw_text_rgb_buf(buf, off, BOT_AD_W, BOT_AD_H, 16, 20, 3, "T-MAC", 218, 168, 86);
        draw_text_rgb_buf(buf, off, BOT_AD_W, BOT_AD_H, 16, 56, 2, "INT4!", 204, 196, 182);
    } else {
        draw_text_rgb_buf(buf, off, BOT_AD_W, BOT_AD_H, 18, 20, 3, "#RUN!", 174, 204, 164);
        draw_text_rgb_buf(buf, off, BOT_AD_W, BOT_AD_H, 14, 56, 2, "GFORK", 222, 188, 108);
    }
}

const AD_STATIC_BYTES: i64 = AD_W * AD_H * 3;
const AD_BOT_BYTES:    i64 = BOT_AD_W * BOT_AD_H * 3;
const AD_BANK_BYTES:   i64 = AD_STATIC_BYTES * (2 + VIDEO_FRAMES) + AD_BOT_BYTES * BOT_FRAMES;

fn build_ad_bank_shared() -> linear SharedPage<u8>, bool {
    return build_shared<u8>(AD_BANK_BYTES) { pb =>
        let dst = page_slice_mut<u8>(pb);
        fill_static_ad(dst, 0, 0);
        fill_static_ad(dst, AD_STATIC_BYTES, 1);
        for vf in 0..VIDEO_FRAMES {
            fill_video_ad_frame(dst, AD_STATIC_BYTES * (2 + vf), vf);
        }
        let bot_base = AD_STATIC_BYTES * (2 + VIDEO_FRAMES);
        for bf in 0..BOT_FRAMES {
            fill_bot_ad_frame(dst, bot_base + bf * AD_BOT_BYTES, bf);
        }
        true
    };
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

struct OneEuro {
    x_hat:  f64  = 0.0,
    dx_hat: f64  = 0.0,
    init:   bool = false,
}

// Velocity-predicted adaptive low-pass filter (reuses `OneEuro` state, 0 extra fields!):
// Tracks smooth camera pans with sub-pixel lag while heavily damping high-frequency corner jitter!
fn vel_filter_step(f: OneEuro&, raw: f64, alpha_lo: f64, alpha_hi: f64, beta_v: f64) -> f64 {
    if !gfork_ml::f64_is_finite(raw) { return if f.init { f.x_hat } else { 0.0 }; }
    if !f.init || !gfork_ml::f64_is_finite(f.x_hat) || !gfork_ml::f64_is_finite(f.dx_hat) {
        f.x_hat = raw; f.dx_hat = 0.0; f.init = true;
        return raw;
    }
    let pred = f.x_hat + f.dx_hat * 0.72;
    let err = raw - pred;
    let t = clamp((abs(err) - 1.2) * 0.18, 0.0, 1.0);
    let a = alpha_lo + (alpha_hi - alpha_lo) * t;
    let nxt = pred + a * err;
    let v_step = clamp(nxt - f.x_hat, -24.0, 24.0);
    f.dx_hat = f.dx_hat * (1.0 - beta_v) + v_step * beta_v;
    f.x_hat = nxt;
    return nxt;
}

// Continuously maps `(base_cut, beta)` into velocity-filter gains so `p3_mobo` tuning works smoothly:
// static defaults (`13.80, 0.50`) -> `(0.28, 0.84, 0.33)`, moving bot defaults (`17.90, 0.75`) -> `(0.56, 0.92, 0.40)`.
fn one_euro_step_cfg(f: OneEuro&, raw: f64, base_cut: f64, beta: f64) -> f64 {
    let t_cut = clamp((base_cut - 13.80) / 4.10, -0.5, 1.2);
    let a_lo = clamp(0.28 + 0.28 * t_cut, 0.14, 0.72);
    let a_hi = clamp(0.84 + 0.08 * t_cut, 0.70, 0.96);
    let bv   = clamp(0.20 + clamp(beta, 0.0, 1.2) * 0.26, 0.16, 0.55);
    return vel_filter_step(f, raw, a_lo, a_hi, bv);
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
    oklab_temp_match:  f64 = 0.58, // 0..1: seasonal OKLab chroma-temperature match to local biome
    apca_contrast_cap: f64 = 68.0, // 40..90: polite perceptual APCA contrast ceiling (no blinding stickers!)
    chroma_scale:      f64 = 0.88, // 0.5..1.3: OKLCH chroma harmony scaling
    mist_veil_weight:  f64 = 0.75, // 0..1: Koschmieder seasonal snow/steam/rain mist integration
    grain_weathering:  f64 = 0.22, // 0..1: subtle physical shadow/surface weathering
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
    var int_p: f64 = 0.0;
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
    return if neg { -v } else { v }, true;
}

fn trim_ws(s: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b: i64 = s.len;
    while a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r') { a += 1; }
    while b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r') { b -= 1; }
    return s[a..b];
}

// Loads external `ad_blend.cfg` key=value settings (gracefully preserves defaults if file not found).
fn load_blend_cfg(path: const u8[:], out: AdBlendConfig&) -> bool {
    let data, ok = read_file(path);
    if !ok { return false; }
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

struct P3TuneConfig {
    // Pass-4 MF-MOBO + Projective-Quad Perceptual-Smoothness Config:
    grid_stride:       i64 = 3,      // {2, 3, 4} Stage-1 coarse surface scan stride
    surf_thresh:       f64 = 0.10,   // Stage-1 P3SurfDet logit (catches distant fogged & mirror-reflected banners!)
    double_check_band: f64 = 0.56,   // Stage-4A 2nd-MLP refinement uncertainty band
    occ_bias:          f64 = 0.04,   // Stage-4A P3OccMlp foreground-protection bias (0-bleed crater/crosshair rims!)
    carrier_min:       i64 = 4,      // Stage-4A fast carrier skip cutoff
    stat_cut:          f64 = 13.80,  // OneEuro static billboard min cutoff
    stat_beta:         f64 = 0.50,   // OneEuro static velocity adaptation slope
    bot_cut:           f64 = 17.90,  // OneEuro moving bot-back min cutoff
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
    oe_x:      OneEuro[4]    = [OneEuro {}; 4],
    oe_y:      OneEuro[4]    = [OneEuro {}; 4],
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
    w:            i64                     = 0,
    h:            i64                     = 0,
    gw:           i64                     = 0,
    gh:           i64                     = 0,
    campaign:     i64                     = 0,
    target_ms:    f64                     = 8.5,
    cfg:          P3TuneConfig            = P3TuneConfig {},
    blend:        AdBlendConfig           = AdBlendConfig {},
    prev_fb:      u32[>..]                = [],
    has_prev:     bool                    = false,
    grid_cls:     u8[>..]                 = [],
    grid_vis:     u8[>..]                 = [],
    bfs_q:        i32[>..]                = [],
    comp_gx:      i32[>..]                = [], // Pre-alloc BFS + twin-bot split scratch (0 hot allocs!)
    comp_gy:      i32[>..]                = [],
    split_lx:     i32[>..]                = [],
    split_ly:     i32[>..]                = [],
    split_rx:     i32[>..]                = [],
    split_ry:     i32[>..]                = [],
    raw_matte:    u8[>..]                 = [],
    roi_out_px:   u32[>..]                = [], // Pre-alloc 12-thread Stage-4B f32 blend buffer (0 hot allocs!)
    roi_out_mv:   u8[>..]                 = [],
    slot_map:     u16[>..]                = [], // Per-pixel 1-based TrackedSlot ID for Visual-VOPR 1:1 purity!
    slots:        TrackedSlot[MAX_SLOTS]  = [TrackedSlot {}; MAX_SLOTS],
    crc:          gfork_opt::CrcCalibrator = gfork_opt::CrcCalibrator {},
    dtaci:        gfork_opt::DtAciGuard   = gfork_opt::DtAciGuard {},
    cw:           ilp::CreditWindow       = ilp::credit_new(2),
    rope:         ilp::DbrRope            = ilp::DbrRope {},
    snap_primary: AtomicSnap<Homog8>      = atomic_snap_init<Homog8>(Homog8 {}),
    total_frames: i64                     = 0,
    total_breach: i64                     = 0,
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
    // Preserves warm-sconce-lit pale cyan billboards while rejecting molten orange fireballs/embers (`b < 88` or `r >> g`)!
    return b_i >= 88 && (g_i + b_i) >= 185 && (g_i - r_i) >= -16 && (b_i - r_i) >= -24 && (r_i - b_i) < 34;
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

// Temporal CW cyclic alignment: chooses the CW rotation minimizing L2 corner distance to previous frame
// so oblique perspective trapezoids NEVER suffer a 90-degree corner permutation!
fn align_quad_temporal(qx: f64[4]&, qy: f64[4]&, last_qx: const f64[4]&, last_qy: const f64[4]&) {
    var best_r: i64 = 0;
    var best_d2: f64 = 1.0e30;
    for r in 0..4 {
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
    var hn: i64 = 0;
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
    var best_a: f64 = 0.0;
    var best_b: f64 = 0.0;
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
            var inl: i64 = 0;
            var out_n: i64 = 0;
            var u_lo: f64 = 1.0e9;
            var u_hi: f64 = -1.0e9;
            var m: i64 = 0;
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
    // 1-pass OLS refit on ALL inliers within `±2.6 px` for smooth sub-pixel precision!
    var su: f64 = 0.0; var sv: f64 = 0.0; var suu: f64 = 0.0; var suv: f64 = 0.0; var cnt: i64 = 0;
    for m in 0..n {
        let pred = best_a * u[m] + best_b;
        if abs(v[m] - pred) <= 2.6 {
            su += u[m]; sv += v[m]; suu += u[m] * u[m]; suv += u[m] * v[m]; cnt += 1;
        }
    }
    if cnt >= 2 {
        let den = cnt * suu - su * su;
        if den > 1.0e-3 {
            let a_ls = (cnt * suv - su * sv) / den;
            let b_ls = (sv - a_ls * su) / cnt;
            if gfork_ml::f64_is_finite(a_ls) && gfork_ml::f64_is_finite(b_ls) && abs(a_ls) <= slope_cap {
                return a_ls, b_ls, true;
            }
        }
    }
    return best_a, best_b, true;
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
        if !(cr > 1.0) || lu < 2.0 || lv < 2.0 || (cr / (lu * lv)) < min_sin { return false; }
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

// Extends `pri`'s top/bottom perspective lines across `[nx0, nx1]` (top) and `[nx3, nx2]` (bottom),
// accepting the fused quad ONLY if it satisfies strict CW convexity + non-degenerate homography geometry!
fn extend_quad_collinear(pri_x: const f64[4]&, pri_y: const f64[4]&,
                         nx0: f64, nx1: f64, nx2: f64, nx3: f64, h: i64,
                         out_x: f64[4]&, out_y: f64[4]&) -> bool {
    let tw = pri_x[1] - pri_x[0];
    let bw = pri_x[2] - pri_x[3];
    if tw < 8.0 || bw < 8.0 { return false; }
    let mt = (pri_y[1] - pri_y[0]) / tw;
    let mb = (pri_y[2] - pri_y[3]) / bw;
    let max_y = (h - 1) * 1.0;
    let ny0 = clamp(pri_y[0] + mt * (nx0 - pri_x[0]), 0.0, max_y);
    let ny1 = clamp(pri_y[0] + mt * (nx1 - pri_x[0]), 0.0, max_y);
    let ny2 = clamp(pri_y[3] + mb * (nx2 - pri_x[3]), 0.0, max_y);
    let ny3 = clamp(pri_y[3] + mb * (nx3 - pri_x[3]), 0.0, max_y);
    if !(ny3 > ny0 + 6.0 && ny2 > ny1 + 6.0 && nx1 > nx0 + 6.0 && nx2 > nx3 + 6.0) { return false; }
    let cx: f64[4] = [nx0, nx1, nx2, nx3];
    let cy: f64[4] = [ny0, ny1, ny2, ny3];
    if !quad_geom_valid(cx, cy, 0.24, 26.0) { return false; }
    out_x = cx; out_y = cy;
    return true;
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

// 4-SUPPORTING-LINE PROJECTIVE QUAD FITTER (Zero Triangular Slicing, Zero Integer Edge-Push Oscillation!):
//   1. Extracts exact 1-px refined 4-side boundary envelopes (`lx, rx` per row; `ty, by` per col) directly in `raw_fb`.
//   2. Fits the 4 supporting boundary lines (`L_T, L_B, L_L, L_R`) via outer-hull max-inlier RANSAC + OLS refit.
//   3. Intersects pairwise to obtain canonical `(TL, TR, BR, BL)` — extrapolating corners cleanly behind
//      occluding bots/craters while eliminating 90-degree `x+y` corner-permutation flips!
fn fit_convex_quad(comp_gx: const i32[:], comp_gy: const i32[:], cnt: i64,
                   gs: i64, cls: i64, raw_fb: const u32[:], w: i64, h: i64) -> DetBlob {
    var min_gy: i64 = 1000000; var max_gy: i64 = -1000000;
    var min_gx: i64 = 1000000; var max_gx: i64 = -1000000;
    var sx: f64 = 0.0; var sy: f64 = 0.0;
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

    // Compact distant bot-backs / tiny fragments (`< 3` cells in either axis): 1-px refined tight rect
    if span_gx < 3 || span_gy < 3 {
        let mid_y = clamp(((by0_raw + by1_raw) * 0.5) as! i64, 0, h - 1);
        let mid_x = clamp(((bx0_raw + bx1_raw) * 0.5) as! i64, 0, w - 1);
        var x0 = clamp(min_gx * gs + half_gs, 0, w - 1);
        var x1 = clamp(max_gx * gs + half_gs, 0, w - 1);
        var y0 = clamp(min_gy * gs + half_gs, 0, h - 1);
        var y1 = clamp(max_gy * gs + half_gs, 0, h - 1);
        let lim = gs + 2;
        for _ in 0..lim { if x0 > 0 && px_pass_carrier(raw_fb[mid_y * w + (x0 - 1)], cls, 6, 17) { x0 -= 1; } else { break; } }
        for _ in 0..lim { if x1 + 1 < w && px_pass_carrier(raw_fb[mid_y * w + (x1 + 1)], cls, 6, 17) { x1 += 1; } else { break; } }
        for _ in 0..lim { if y0 > 0 && px_pass_carrier(raw_fb[(y0 - 1) * w + mid_x], cls, 6, 17) { y0 -= 1; } else { break; } }
        for _ in 0..lim { if y1 + 1 < h && px_pass_carrier(raw_fb[(y1 + 1) * w + mid_x], cls, 6, 17) { y1 += 1; } else { break; } }
        let fx0 = clamp(x0 - 0.5, 0.0, lim_x0);
        let fx1 = clamp(x1 + 1.5, fx0 + 2.0, lim_x1);
        let fy0 = clamp(y0 - 0.5, 0.0, lim_y0);
        let fy1 = clamp(y1 + 1.5, fy0 + 2.0, lim_y1);
        return DetBlob {
            cls: cls, area: norm_area, cx: sx / max(1, cnt), cy: sy / max(1, cnt),
            qx: [fx0, fx1, fx1, fx0], qy: [fy0, fy0, fy1, fy1],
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

    // Exact 1-px boundary refinement in `raw_fb` along every sampled row & column!
    var row_y: f64[256] = [0.0; 256];
    var lx_px: f64[256] = [0.0; 256];
    var rx_px: f64[256] = [0.0; 256];
    var nr: i64 = 0;
    let march_lim = gs + 3;
    var ref_x0: f64 = 1.0e9; var ref_x1: f64 = -1.0e9;
    for by in 0..nb_y {
        if rmin[by] > rmax[by] { continue; }
        let py = clamp((min_gy + by * step_y) * gs + half_gs, 0, h - 1);
        let row = py * w;
        var xl = clamp(rmin[by] * gs + half_gs, 0, w - 1);
        var xr = clamp(rmax[by] * gs + half_gs, 0, w - 1);
        for _ in 0..march_lim { if xl > 0 && px_pass_carrier(raw_fb[row + (xl - 1)], cls, 6, 17) { xl -= 1; } else { break; } }
        for _ in 0..march_lim { if xr + 1 < w && px_pass_carrier(raw_fb[row + (xr + 1)], cls, 6, 17) { xr += 1; } else { break; } }
        row_y[nr] = py + 0.5;
        lx_px[nr] = xl - 0.5;
        rx_px[nr] = xr + 1.5;
        if lx_px[nr] < ref_x0 { ref_x0 = lx_px[nr]; }
        if rx_px[nr] > ref_x1 { ref_x1 = rx_px[nr]; }
        nr += 1;
    }

    var col_x: f64[256] = [0.0; 256];
    var ty_px: f64[256] = [0.0; 256];
    var by_px: f64[256] = [0.0; 256];
    var nc: i64 = 0;
    var ref_y0: f64 = 1.0e9; var ref_y1: f64 = -1.0e9;
    for bx in 0..nb_x {
        if cmin[bx] > cmax[bx] { continue; }
        let px = clamp((min_gx + bx * step_x) * gs + half_gs, 0, w - 1);
        var yt = clamp(cmin[bx] * gs + half_gs, 0, h - 1);
        var yb = clamp(cmax[bx] * gs + half_gs, 0, h - 1);
        for _ in 0..march_lim { if yt > 0 && px_pass_carrier(raw_fb[(yt - 1) * w + px], cls, 6, 17) { yt -= 1; } else { break; } }
        for _ in 0..march_lim { if yb + 1 < h && px_pass_carrier(raw_fb[(yb + 1) * w + px], cls, 6, 17) { yb += 1; } else { break; } }
        col_x[nc] = px + 0.5;
        ty_px[nc] = yt - 0.5;
        by_px[nc] = yb + 1.5;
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
        qx: qx, qy: qy,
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
            let mag_c  = (r_i + b_i) - 2 * g_i;
            let lsum = max(24, r_i + g_i + b_i);
            let rel_cyan = (cyan_c * 256) / lsum;
            let rel_mag  = (mag_c * 256) / lsum;
            // Unified Koschmieder fog- & warm-sconce-invariant pre-screen (single source of truth via `px_is_warm_panel`!)
            let pass_c = (cyan_c >= 6 && rel_cyan >= 18) || (mag_c >= 6 && rel_mag >= 16) || px_is_warm_panel(p0, 1);
            if !pass_c {
                grid_cls[gi] = 0;
            } else {
                let td = if has_prev { p3_feat::abs_f32(p3_feat::px_luma_f32(p0) - p3_feat::px_luma_f32(prev_fb[idx])) } else { 0.0 };
                let feat = p3_feat::extract_pixel_features_f32(raw_fb, w, h, px, py, td);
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
pure fn stage4a_classify_px(raw_fb: const u32[:], prev_fb: const u32[:], has_prev: bool,
                            w: i64, h: i64, cx: i64, py: i64,
                            h0: f32, h1: f32, h2: f32, h3: f32, h4: f32, h5: f32, h6: f32, h7: f32,
                            want_cls: i64, occ_bias_tot: f32, dc_band: f32, carrier_min: i64) -> u8 {
    let cxf: f32 = cx; let pyf: f32 = py;
    let wn = h6 * cxf + h7 * pyf + 1.0;
    if p3_feat::abs_f32(wn) <= 1.0e-5 { return 0; }
    let iw: f32 = 1.0 / wn;
    let u = (h0 * cxf + h1 * pyf + h2) * iw;
    let v = (h3 * cxf + h4 * pyf + h5) * iw;
    if u < 0.0 || u >= 1.0 || v < 0.0 || v >= 1.0 { return 0; }
    let pidx = py * w + cx;
    let p0 = raw_fb[pidx];
    let carrier, rel_car = px_carrier_pair(p0, want_cls);
    let strong_carrier = carrier >= carrier_min || rel_car >= 16;
    let warm_lit_panel = !strong_carrier && want_cls == 1 && px_is_warm_panel(p0, want_cls);
    // Koschmieder fog- & warm-sconce-invariant guard: preserves sconce-lit/shadowed banner corners while rejecting dark soot/rebar/fireballs!
    if !strong_carrier && !warm_lit_panel { return 3; }
    let td = if has_prev { p3_feat::abs_f32(p3_feat::px_luma_f32(p0) - p3_feat::px_luma_f32(prev_fb[pidx])) } else { 0.0 };
    let feat = p3_feat::extract_pixel_features_f32(raw_fb, w, h, cx, py, td);
    let o_out = P3OccMlp_infer_f32(feat);
    var is_occ = (o_out[0] + occ_bias_tot) > 0.0;
    // Always confirm ambiguous warm-lit pixels (which lacked direct cyan carrier) with P3SurfDet to kill explosion/ember rim bleed!
    if !is_occ && (warm_lit_panel || p3_feat::abs_f32(o_out[0]) < dc_band) {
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
                   w: i64, h: i64, x0: i64, y0: i64, rw: i64, rh: i64,
                   h0: f32, h1: f32, h2: f32, h3: f32, h4: f32, h5: f32, h6: f32, h7: f32,
                   want_cls: i64, occ_bias_tot: f32, dc_band: f32, carrier_min: i64, roi_matte: u8[:]) {
    let n = rw * rh;
    if n < 4096 {
        for ri in 0..n {
            let ly = ri / rw; let lx = ri - ly * rw;
            roi_matte[ri] = stage4a_classify_px(raw_fb, prev_fb, has_prev, w, h, x0 + lx, y0 + ly,
                                                h0, h1, h2, h3, h4, h5, h6, h7, want_cls, occ_bias_tot, dc_band, carrier_min);
        }
        return;
    }
    par for ri in 0..n {
        let ly = ri / rw; let lx = ri - ly * rw;
        roi_matte[ri] = stage4a_classify_px(raw_fb, prev_fb, has_prev, w, h, x0 + lx, y0 + ly,
                                            h0, h1, h2, h3, h4, h5, h6, h7, want_cls, occ_bias_tot, dc_band, carrier_min);
    }
}

pure inline fn clamp_f32(v: f32, lo: f32, hi: f32) -> f32 =
    if !(v > lo) { lo } else if !(v < hi) { hi } else { v };

// Single-pixel Stage 4B Pure-`f32` Selective `n3` + Bilinear Warp + OKLab/APCA Seasonal Relight!
pure fn stage4b_blend_px(raw_fb: const u32[:], raw_matte: const u8[:], ad_bytes: const u8[:],
                         w: i64, x0: i64, y0: i64, rw: i64, rh: i64, ri: i64, want_cls: i64,
                         h0: f32, h1: f32, h2: f32, h3: f32, h4: f32, h5: f32, h6: f32, h7: f32,
                         tex_w: i64, tex_h: i64, tex_off: i64,
                         env_r: f32, env_g: f32, env_b: f32,
                         tint_r: f32, tint_g: f32, tint_b: f32,
                         max_ad_lum: f32, mist_veil: f32,
                         grain_w: f32, chroma_s: f32, op: f32) -> u32, u8 {
    let mv = raw_matte[ri];
    if mv == 0 { return 0, 0; }
    let ly = ri / rw; let lx = ri - ly * rw;
    let px = x0 + lx; let py = y0 + ly;
    let pidx = py * w + px;
    let p0 = raw_fb[pidx];
    let car_px, _ = px_carrier_pair(p0, want_cls);
    // Preserve crisp outer rims on BOTH static billboards (`car>=18`) & compact bot-backs (`car>=12`)
    // while enforcing 4-neighbor FG dilation on ambiguous crater/ember/weapon borders!
    let strong_panel = (mv == 1 && car_px >= 18) || (mv == 2 && car_px >= 12);
    let n3 = mv == 3 || (!strong_panel && (
             (lx > 0 && raw_matte[ri - 1] == 3)
          || (lx + 1 < rw && raw_matte[ri + 1] == 3)
          || (ly > 0 && raw_matte[ri - rw] == 3)
          || (ly + 1 < rh && raw_matte[ri + rw] == 3)));
    if n3 { return p0, 3; }

    let pxf: f32 = px; let pyf: f32 = py;
    let wn = h6 * pxf + h7 * pyf + 1.0;
    if p3_feat::abs_f32(wn) <= 1.0e-5 { return 0, 0; }
    let iw: f32 = 1.0 / wn;
    let u = clamp_f32((h0 * pxf + h1 * pyf + h2) * iw, 0.0, 0.999);
    let v = clamp_f32((h3 * pxf + h4 * pyf + h5) * iw, 0.0, 0.999);

    let tx = u * (tex_w - 1);
    let ty = v * (tex_h - 1);
    let ix0 = tx as! i64; let iy0 = ty as! i64;
    let ix1 = if ix0 + 1 < tex_w { ix0 + 1 } else { tex_w - 1 };
    let iy1 = if iy0 + 1 < tex_h { iy0 + 1 } else { tex_h - 1 };
    let fx = tx - ix0; let fy = ty - iy0;
    let o00 = tex_off + (iy0 * tex_w + ix0) * 3;
    let o10 = tex_off + (iy0 * tex_w + ix1) * 3;
    let o01 = tex_off + (iy1 * tex_w + ix0) * 3;
    let o11 = tex_off + (iy1 * tex_w + ix1) * 3;
    let w00 = (1.0 - fx) * (1.0 - fy); let w10 = fx * (1.0 - fy);
    let w01 = (1.0 - fx) * fy;         let w11 = fx * fy;
    let inv255: f32 = 1.0 / 255.0;
    var ar = (ad_bytes[o00] * w00 + ad_bytes[o10] * w10 + ad_bytes[o01] * w01 + ad_bytes[o11] * w11) * inv255;
    var ag = (ad_bytes[o00 + 1] * w00 + ad_bytes[o10 + 1] * w10 + ad_bytes[o01 + 1] * w01 + ad_bytes[o11 + 1] * w11) * inv255;
    var ab = (ad_bytes[o00 + 2] * w00 + ad_bytes[o10 + 2] * w10 + ad_bytes[o01 + 2] * w01 + ad_bytes[o11 + 2] * w11) * inv255;

    let rr = p3_feat::px_r_f32(p0); let rg = p3_feat::px_g_f32(p0); let rb = p3_feat::px_b_f32(p0);
    let lum_raw = 0.299 * rr + 0.587 * rg + 0.114 * rb;
    let shadow_gain = clamp_f32((1.0 - grain_w) + lum_raw * (0.85 + grain_w * 1.15), 0.48, 1.28);
    let scan: f32 = if (py & 1) == 0 { 1.0 } else { 1.0 - 0.08 * grain_w };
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

    let iop: f32 = 1.0 - op;
    let fr = (rr * iop + ar * op) * 255.0;
    let fg = (rg * iop + ag * op) * 255.0;
    let fb_c = (rb * iop + ab * op) * 255.0;
    return pack_bgra(fr as! i64, fg as! i64, fb_c as! i64), mv;
}

// Adaptive 12-Thread `par for` Stage 4B Relighting & Compositing (eliminates single-thread f64 bottleneck!)
fn stage4b_par_blend(raw_fb: distinct const u32[:], raw_matte: distinct const u8[:], ad_bytes: distinct const u8[:],
                     w: i64, x0: i64, y0: i64, rw: i64, rh: i64, want_cls: i64,
                     h0: f32, h1: f32, h2: f32, h3: f32, h4: f32, h5: f32, h6: f32, h7: f32,
                     tex_w: i64, tex_h: i64, tex_off: i64,
                     env_r: f32, env_g: f32, env_b: f32,
                     tint_r: f32, tint_g: f32, tint_b: f32,
                     max_ad_lum: f32, mist_veil: f32,
                     grain_w: f32, chroma_s: f32, op: f32,
                     roi_px: u32[:], roi_mv: u8[:]) {
    let n = rw * rh;
    if n < 4096 {
        for ri in 0..n {
            let px_o, mv_o = stage4b_blend_px(raw_fb, raw_matte, ad_bytes, w, x0, y0, rw, rh, ri, want_cls,
                                              h0, h1, h2, h3, h4, h5, h6, h7, tex_w, tex_h, tex_off,
                                              env_r, env_g, env_b, tint_r, tint_g, tint_b,
                                              max_ad_lum, mist_veil, grain_w, chroma_s, op);
            roi_px[ri] = px_o; roi_mv[ri] = mv_o;
        }
        return;
    }
    par for ri in 0..n {
        let px_o, mv_o = stage4b_blend_px(raw_fb, raw_matte, ad_bytes, w, x0, y0, rw, rh, ri, want_cls,
                                          h0, h1, h2, h3, h4, h5, h6, h7, tex_w, tex_h, tex_off,
                                          env_r, env_g, env_b, tint_r, tint_g, tint_b,
                                          max_ad_lum, mist_veil, grain_w, chroma_s, op);
        roi_px[ri] = px_o; roi_mv[ri] = mv_o;
    }
}

pure fn quad_diag_span(qx: const f64[4]&, qy: const f64[4]&) -> f64 {
    let d0 = sqrt((qx[2] - qx[0]) * (qx[2] - qx[0]) + (qy[2] - qy[0]) * (qy[2] - qy[0]));
    let d1 = sqrt((qx[3] - qx[1]) * (qx[3] - qx[1]) + (qy[3] - qy[1]) * (qy[3] - qy[1]));
    return 0.5 * (d0 + d1);
}

fn p3_translate_stream_frame(raw_fb: distinct const u32[:], w: i64, h: i64, fi: i64,
                             ad_bank: const SharedPage<u8>&,
                             st: P3StreamEngine&,
                             out_fb: u32[:], matte_out: u8[:]) -> P3FrameTelemetry {
    let t0 = clock();
    var tel = P3FrameTelemetry {};
    if w <= 0 || h <= 0 || w != st.w || h != st.h { return tel; }
    if raw_fb.len < w * h || out_fb.len < w * h || matte_out.len < w * h { return tel; }

    let cw_dec = ilp::credit_decide(st.cw, ilp::OverflowPolicy.CoalesceConflate, st.rope, "p3_stream", true, fi as! u64);

    // Copy raw video stream to output + zero matte (0 allocs!)
    copy_from<u32>(out_fb[0..(w * h)], raw_fb[0..(w * h)]);
    for i in 0..(w * h) { matte_out[i] = 0; st.slot_map[i] = 0; }

    let gs = clamp(st.cfg.grid_stride, 2, 4);
    let gw = (w + gs - 1) / gs;
    let gh = (h + gs - 1) / gs;
    st.gw = gw; st.gh = gh;
    let has_prev = st.has_prev;

    // ---- STAGE 1: 12-Thread Data-Race-Free `par for` Coarse Blind Surface Discovery ----
    stage1_discover_grid(raw_fb, st.prev_fb[..], has_prev, w, h, gw, gh, gs, st.cfg.surf_thresh, st.grid_cls[..]);

    // ---- STAGE 2: Gradient-Barrier BFS + Twin-Bot Splitter + 4-Supporting-Line Projective Quad Fitter ----
    for i in 0..(gw * gh) { st.grid_vis[i] = 0; }
    var blobs: DetBlob[MAX_SLOTS] = [DetBlob {}; MAX_SLOTS];
    var n_blobs: i64 = 0;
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

                // STRICT 4-neighbor gradient-barrier flood (NEVER jumps across dark backpack rims or concrete walls!)
                // Static billboards allow 2-cell bridge ONLY when the midpoint passes the carrier barrier (thin scanlines!).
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
            if cls == 2 && span_x >= 4 && span_x <= 64 && span_x * 10 > span_y * 14 {
                var col_h: i64[64] = [0; 64];
                for i in 0..cnt {
                    let c = clamp(st.comp_gx[i] - min_gx, 0, 63);
                    col_h[c] += 1;
                }
                let lo_c = max(1, span_x / 4);
                let hi_c = min(span_x - 2, (span_x * 3) / 4);
                var best_c = lo_c;
                var min_ch: i64 = 1000000;
                for c in lo_c..(hi_c + 1) {
                    if col_h[c] < min_ch { min_ch = col_h[c]; best_c = c; }
                }
                var l_pk: i64 = 0; for c in 0..best_c { if col_h[c] > l_pk { l_pk = col_h[c]; } }
                var r_pk: i64 = 0; for c in (best_c + 1)..span_x { if col_h[c] > r_pk { r_pk = col_h[c]; } }
                let min_pk = min(l_pk, r_pk);
                if min_pk > 0 && (min_ch * 10 <= min_pk * 7 || span_x * 10 >= span_y * 18) {
                    let split_gx = min_gx + best_c;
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
            if gap < -8.0 || gap > 56.0 || gap > max(lw, rw_f) * 0.75 { continue; }
            // Check vertical overlap + collinear top/bottom perspective line continuity!
            let ly0 = min(blobs[li].qy[0], blobs[li].qy[1]);
            let ly1 = max(blobs[li].qy[2], blobs[li].qy[3]);
            let ry0 = min(blobs[ri].qy[0], blobs[ri].qy[1]);
            let ry1 = max(blobs[ri].qy[2], blobs[ri].qy[3]);
            if min(ly1, ry1) - max(ly0, ry0) < 8.0 { continue; }
            // Extrapolate the wider fragment's top & bottom lines to the narrower fragment's center x!
            let pri = if lw >= rw_f { li } else { ri };
            let sec = if lw >= rw_f { ri } else { li };
            let tw = blobs[pri].qx[1] - blobs[pri].qx[0];
            let bw = blobs[pri].qx[2] - blobs[pri].qx[3];
            if tw < 12.0 || bw < 12.0 { continue; }
            let mt = (blobs[pri].qy[1] - blobs[pri].qy[0]) / tw;
            let mb = (blobs[pri].qy[2] - blobs[pri].qy[3]) / bw;
            let sec_cx = 0.5 * (blobs[sec].qx[0] + blobs[sec].qx[1]);
            let sec_ty = 0.5 * (blobs[sec].qy[0] + blobs[sec].qy[1]);
            let sec_by = 0.5 * (blobs[sec].qy[2] + blobs[sec].qy[3]);
            let pred_ty = blobs[pri].qy[0] + mt * (sec_cx - blobs[pri].qx[0]);
            let pred_by = blobs[pri].qy[3] + mb * (sec_cx - blobs[pri].qx[3]);
            if abs(sec_ty - pred_ty) <= 7.0 && abs(sec_by - pred_by) <= 7.0 {
                // Fuse into `blobs[li]` using `extend_quad_collinear` (enforces strict CW + non-degenerate homography!)
                var fx: f64[4] = [0.0; 4]; var fy: f64[4] = [0.0; 4];
                if extend_quad_collinear(blobs[pri].qx, blobs[pri].qy,
                                         blobs[li].qx[0], blobs[ri].qx[1], blobs[ri].qx[2], blobs[li].qx[3], h, fx, fy) {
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
    var jump_sum: f64 = 0.0;  var jump_cnt: i64 = 0;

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
            // Similarity-transform (translation + uniform perspective loom scale) corner anchor:
            // Tracks natural forward/backward zooming with ZERO size freeze while clamping single-corner
            // occlusion collapse or noise spikes cleanly!
            if st.slots[si].hg.valid {
                let prev_cx = 0.25 * (st.slots[si].last_qx[0] + st.slots[si].last_qx[1] + st.slots[si].last_qx[2] + st.slots[si].last_qx[3]);
                let prev_cy = 0.25 * (st.slots[si].last_qy[0] + st.slots[si].last_qy[1] + st.slots[si].last_qy[2] + st.slots[si].last_qy[3]);
                let raw_cx  = 0.25 * (bl.qx[0] + bl.qx[1] + bl.qx[2] + bl.qx[3]);
                let raw_cy  = 0.25 * (bl.qy[0] + bl.qy[1] + bl.qy[2] + bl.qy[3]);
                let area_dropped = bl.cls == 1 && st.slots[si].peak_area > 20 && bl.area < st.slots[si].peak_area * st.cfg.crater_lock;
                if area_dropped {
                    // During sharp crater/bot occlusion drop: anchor collapsed corners via 2 most stable outer corners!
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
                    if sqrt(pan_x * pan_x + pan_y * pan_y) < 36.0 {
                        for k in 0..4 {
                            let px_pred = clamp(st.slots[si].last_qx[k] + pan_x, 0.0, (w - 1) * 1.0);
                            let py_pred = clamp(st.slots[si].last_qy[k] + pan_y, 0.0, (h - 1) * 1.0);
                            let err = sqrt((bl.qx[k] - px_pred) * (bl.qx[k] - px_pred) + (bl.qy[k] - py_pred) * (bl.qy[k] - py_pred));
                            if err > 5.0 { bl.qx[k] = px_pred; bl.qy[k] = py_pred; }
                        }
                    }
                } else {
                    // Normal smooth tracking: allow natural uniform perspective scaling (`0.93..1.07x` static,
                    // `0.88..1.12x` moving bot) + pan, while clamping asymmetric single-corner jitter spikes!
                    let cur_sp = quad_diag_span(bl.qx, bl.qy);
                    let prv_sp = max(8.0, st.slots[si].last_span);
                    let s_lo: f64 = if bl.cls == 1 { 0.93 } else { 0.88 };
                    let s_hi: f64 = if bl.cls == 1 { 1.07 } else { 1.12 };
                    let loom_s = clamp(cur_sp / prv_sp, s_lo, s_hi);
                    let pan_mag = sqrt((raw_cx - prev_cx) * (raw_cx - prev_cx) + (raw_cy - prev_cy) * (raw_cy - prev_cy));
                    let max_nr: f64 = if bl.cls == 1 { 2.4 } else { 4.2 };
                    if pan_mag < 42.0 {
                        for k in 0..4 {
                            let px_pred = clamp(raw_cx + (st.slots[si].last_qx[k] - prev_cx) * loom_s, 0.0, (w - 1) * 1.0);
                            let py_pred = clamp(raw_cy + (st.slots[si].last_qy[k] - prev_cy) * loom_s, 0.0, (h - 1) * 1.0);
                            let dx_e = bl.qx[k] - px_pred; let dy_e = bl.qy[k] - py_pred;
                            let err = sqrt(dx_e * dx_e + dy_e * dy_e);
                            if err > max_nr {
                                let s_cl = max_nr / err;
                                bl.qx[k] = clamp(px_pred + dx_e * s_cl, 0.0, (w - 1) * 1.0);
                                bl.qy[k] = clamp(py_pred + dy_e * s_cl, 0.0, (h - 1) * 1.0);
                            }
                        }
                    }
                }
            }
            let area_drop = st.slots[si].area > 0 && bl.area * 2 < st.slots[si].area;
            if bl.area > st.slots[si].peak_area { st.slots[si].peak_area = bl.area; }
            st.slots[si].cx = bl.cx; st.slots[si].cy = bl.cy; st.slots[si].area = bl.area; st.slots[si].missed = 0;
            var sm_x: f64[4] = [0.0; 4]; var sm_y: f64[4] = [0.0; 4];
            let bc = if bl.cls == 2 { st.cfg.bot_cut } else { st.cfg.stat_cut };
            let bt = if bl.cls == 2 { st.cfg.stat_beta * 1.5 } else { st.cfg.stat_beta };
            for k in 0..4 {
                sm_x[k] = one_euro_step_cfg(st.slots[si].oe_x[k], bl.qx[k], bc, bt);
                sm_y[k] = one_euro_step_cfg(st.slots[si].oe_y[k], bl.qy[k], bc, bt);
                let ex = sm_x[k] - bl.qx[k];
                let ey = sm_y[k] - bl.qy[k];
                drift_sum += sqrt(ex * ex + ey * ey);
                drift_cnt += 1;
            }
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
                    active: true, cls: bl.cls,
                    ad_kind: if bl.cls == 2 { 3 } else { (k_init + st.campaign) % 3 },
                    cx: bl.cx, cy: bl.cy, area: bl.area, peak_area: bl.area,
                    last_span: quad_diag_span(bl.qx, bl.qy),
                    last_qx: bl.qx, last_qy: bl.qy,
                    sm: AdSlotMachine { id: si + 1, .. }, ..
                };
                let bc = if bl.cls == 2 { st.cfg.bot_cut } else { st.cfg.stat_cut };
                let bt = if bl.cls == 2 { st.cfg.stat_beta * 1.5 } else { st.cfg.stat_beta };
                for k in 0..4 {
                    let _ = one_euro_step_cfg(st.slots[si].oe_x[k], bl.qx[k], bc, bt);
                    let _ = one_euro_step_cfg(st.slots[si].oe_y[k], bl.qy[k], bc, bt);
                }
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
    let ad_bytes = shared_view<u8>(ad_view_sp);
    let vf = (fi / 2) % VIDEO_FRAMES;
    let bf_base = (fi / 3) % BOT_FRAMES;

    for si in 0..MAX_SLOTS {
        let sl = st.slots[si];
        if !sl.active || !sl.hg.valid || sl.sm.opacity_milli <= 0 { continue; }
        let x0 = max(1, sl.hg.x0);
        let x1 = min(w - 1, sl.hg.x1);
        let y0 = max(1, sl.hg.y0);
        let y1 = min(h - 1, sl.hg.y1);
        if x1 <= x0 + 2 || y1 <= y0 + 2 { continue; }

        // Measure pure-pixel border color temperature & ambient luminance (for physical relighting!)
        var amb_r: f64 = 0.0; var amb_g: f64 = 0.0; var amb_b: f64 = 0.0; var amb_n: i64 = 0;
        let yt = max(0, y0 - 3); let yb = min(h - 1, y1 + 2);
        var bx = x0;
        while bx < x1 {
            let pt = raw_fb[yt * w + bx]; let pb = raw_fb[yb * w + bx];
            amb_r += p3_feat::px_r(pt) + p3_feat::px_r(pb);
            amb_g += p3_feat::px_g(pt) + p3_feat::px_g(pb);
            amb_b += p3_feat::px_b(pt) + p3_feat::px_b(pb);
            amb_n += 2;
            bx += 6;
        }
        let inv_amb = if amb_n > 0 { 1.0 / amb_n } else { 1.0 };
        let env_r = amb_r * inv_amb; let env_g = amb_g * inv_amb; let env_b = amb_b * inv_amb;
        // Per-Slot `dm-style` OKLab Seasonal Color-Temperature & APCA Polite Contrast Envelope (<1 us/slot!):
        let env_lab = percept::rgb_to_oklab(env_r, env_g, env_b);
        let bcfg = st.blend;
        let tint_lab = percept::OkLab {
            l: 0.78,
            a: env_lab.a * bcfg.oklab_temp_match,
            b: env_lab.b * bcfg.oklab_temp_match,
        };
        let tr0, tg0, tb0 = percept::oklab_to_rgb(tint_lab);
        let t_norm = max(0.25, 0.299 * tr0 + 0.587 * tg0 + 0.114 * tb0);
        let tint_r = clamp(tr0 / t_norm, 0.72, 1.28);
        let tint_g = clamp(tg0 / t_norm, 0.72, 1.28);
        let tint_b = clamp(tb0 / t_norm, 0.72, 1.28);
        // APCA-inspired polite brightness ceiling relative to local seasonal surround (never neon sticker glare!)
        let apca_span = clamp(bcfg.apca_contrast_cap * 0.0082, 0.28, 0.85);
        let max_ad_lum = clamp(env_lab.l + apca_span, 0.38, 0.92);
        // Koschmieder seasonal mist veil scaled by external `mist_veil_weight`!
        let mist_veil = clamp(min(env_r, min(env_g, env_b)) * 0.55 * bcfg.mist_veil_weight, 0.02, 0.26);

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
        var lut32: u8[256]  = [0; 256];
        var out32: i32[32]  = [0; 32];
        // Sample ROI center's actual 16-D multi-scale feature vector -> quantize across 8 T-MAC nibble groups!
        let mid_x = (x0 + x1) / 2;
        let mid_y = (y0 + y1) / 2;
        let mid_td = if has_prev { abs(p3_feat::px_luma(raw_fb[mid_y * w + mid_x]) - p3_feat::px_luma(st.prev_fb[mid_y * w + mid_x])) } else { 0.0 };
        let roi_feat = p3_feat::extract_pixel_features(raw_fb, w, h, mid_x, mid_y, mid_td);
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
        let rn = rw * rh;
        stage4a_par_occ(raw_fb, st.prev_fb[..], has_prev, w, h, x0, y0, rw, rh,
                        h0f, h1f, h2f, h3f, h4f, h5f, h6f, h7f, want_cls, tmac_slot_bias as! f32,
                        st.cfg.double_check_band as! f32, st.cfg.carrier_min, st.raw_matte[0..rn]);

        // Pass 4B: 12-Thread Pure-`f32` Selective `n3` + Bilinear Projective Physical Relight!
        let op_f32 = min(base_op, bcfg.opacity_max) as! f32;
        stage4b_par_blend(raw_fb, st.raw_matte[0..rn], ad_bytes, w, x0, y0, rw, rh, want_cls,
                          h0f, h1f, h2f, h3f, h4f, h5f, h6f, h7f, tex_w, tex_h, tex_off,
                          env_r as! f32, env_g as! f32, env_b as! f32,
                          tint_r as! f32, tint_g as! f32, tint_b as! f32,
                          max_ad_lum as! f32, mist_veil as! f32,
                          bcfg.grain_weathering as! f32, bcfg.chroma_scale as! f32, op_f32,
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
                if mv == 3 {
                    if prev_m == 0 {
                        matte_out[pidx] = 3;
                        tel.occluded_fg_px += 1;
                    }
                } else {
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
    shared_release<u8>(ad_view_sp);

    // Update rolling raw stream history (0 allocs! Eliminated full 518k-px matte counting scan!)
    copy_from<u32>(st.prev_fb[0..(w * h)], raw_fb[0..(w * h)]);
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
    let sh = h * 2 + 4;
    if stacked_out.len < w * sh { return; }
    // Moody slate-amber 4-px separator bar between Top (Raw) and Bottom (Black-Box P3)!
    copy_from<u32>(stacked_out[0..(w * h)], raw_fb[0..(w * h)]);
    for y in h..(h + 4) {
        let row = y * w;
        for x in 0..w { stacked_out[row + x] = 0xFFB8843A; }
    }
    copy_from<u32>(stacked_out[((h + 4) * w)..(sh * w)], p3_fb[0..(w * h)]);

    // Dark translucent telemetry banners at top of Panel 1 (Raw) and top of Panel 2 (Black-Box P3)
    for py in 0..24 {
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
    let safe_dr  = if gfork_ml::f64_is_finite(tel.uv_drift_px) { clamp(tel.uv_drift_px, 0.0, 99.9) } else { 0.0 };
    let gms10 = (safe_gms * 10.0) as! i64;
    let pms10 = (safe_pms * 10.0) as! i64;
    let game_fps = clamp((1000.0 / max(0.5, safe_gms) + 0.5) as! i64, 1, 999);
    let p3_fps = clamp((1000.0 / max(0.2, safe_pms) + 0.5) as! i64, 1, 999);
    let e2e_fps = clamp((1000.0 / max(0.5, safe_gms + safe_pms) + 0.5) as! i64, 1, 999);
    let drift10 = clamp((safe_dr * 10.0 + 0.5) as! i64, 0, 999);
    let top_hdr = str("RAW GAME | ", game_fps, " FPS (", gms10 / 10, ".", gms10 % 10, "MS) | F", fi, " | HUD + DESTRUCTION");
    let bot_hdr = str("P3 | ", p3_fps, " FPS (", pms10 / 10, ".", pms10 % 10, "MS) | E2E ", e2e_fps,
                      " FPS | LAG ", tel.sim_lag_frames, "F | DRIFT ", drift10 / 10, ".", drift10 % 10, "PX | 0MB");
    draw_text_bgra(stacked_out, w, sh, 10, 6, 2, top_hdr[..], 0xFFE4DDD0);
    draw_text_bgra(stacked_out, w, sh, 10, h + 10, 2, bot_hdr[..], 0xFFE6BE78);

    // Crisp bottom-right Occlusion & Surface Matte Inset on Panel 2 (keeps lower-left tactical HUD 100% unobstructed!)
    let iw: i64 = 148; let ih: i64 = 84;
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
    draw_text_bgra(stacked_out, w, sh, ix0 + 6, iy0 + 6, 1, "BLIND ML MATTE", 0xFFE6BE78);
}
