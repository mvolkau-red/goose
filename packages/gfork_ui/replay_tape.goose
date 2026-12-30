// Shared Deterministic 120 Hz Quantized Input-Tape Recorder & Loader (`packages/gfork_ui/replay_tape.goose`)
// Emerged & deduplicated across `examples/games_pilot/` (`.s09rec`) and `examples/creamy_farm/` (`.grec`).
// Wire format (`36 B` header + `20 B/tick` = `2.4 KiB/s`, ~10,000x smaller than raw video, fail-closed bounds checks!):
//   bytes 0..3:   4-byte game magic (`S09R`, `CFMR`, etc.)
//   bytes 4..7:   u32 version (`1`)
//   bytes 8..15:  u64 deterministic RNG seed (lo, hi LE)
//   bytes 16..31: 4 game-specific u32 metadata slots (`meta0..meta3`: difficulty, bots, mode, scene/hero)
//   bytes 32..35: u32 tick count (`1..72000`, up to 10 min @ 120 Hz)
//   bytes 36+:    per-tick `[fwd_q:i32, strafe_q:i32, yaw_q:i32, pitch_q:i32, flags:u32]`
namespace gfork_ui;

import std, fs;

const TAPE_VER:       u32 = 1;
const TAPE_HDR_B:     i64 = 36;
const TAPE_TICK_B:    i64 = 20;
const TAPE_MAX_TICKS: i64 = 72000; // Up to 10 minutes @ 120 Hz (~1.44 MiB max)
const TAPE_Q_SCALE:   f64 = 1000000.0;

struct TapeTick {
    fwd_q:    i32 = 0,
    strafe_q: i32 = 0,
    yaw_q:    i32 = 0,
    pitch_q:  i32 = 0,
    flags:    u32 = 0, // Game-defined button bits (`0..7`) + optional signed/unsigned payload (`8..31`)
}

root struct ReplayTape {
    magic0: u8            = 'G',
    magic1: u8            = 'R',
    magic2: u8            = 'E',
    magic3: u8            = 'C',
    seed:   u64           = 0,
    meta0:  u32           = 0,
    meta1:  u32           = 0,
    meta2:  u32           = 0,
    meta3:  u32           = 0,
    ticks:  TapeTick[>..] = [],
}

pure inline fn tape_quant_f32(v: f32) -> i32 {
    if !(v >= -2000.0) || v > 2000.0 { return 0; } // NaN/Inf fail-closed guard before float->i32 cast!
    let s = v * TAPE_Q_SCALE;
    return clamp(if s >= 0.0 { s + 0.5 } else { s - 0.5 }, -2.0e9, 2.0e9) as! i32;
}

pure inline fn tape_dequant_f32(q: i32) -> f32 = (q / TAPE_Q_SCALE) as! f32;

fn tape_push_u32_le(dst: u8[>..]&, v: u32) {
    dst.push((v & 255) as! u8);
    dst.push(((v >> 8) & 255) as! u8);
    dst.push(((v >> 16) & 255) as! u8);
    dst.push(((v >> 24) & 255) as! u8);
}

pure fn tape_read_u32_le(src: const u8[:], off: i64) -> u32 =
    src[off]
    | ((src[off + 1] as u32) << 8)
    | ((src[off + 2] as u32) << 16)
    | ((src[off + 3] as u32) << 24);

fn tape_begin(tape: ReplayTape&, m0: u8, m1: u8, m2: u8, m3: u8,
              seed: u64, meta0: u32, meta1: u32, meta2: u32, meta3: u32) {
    tape.magic0 = m0; tape.magic1 = m1; tape.magic2 = m2; tape.magic3 = m3;
    tape.seed = seed;
    tape.meta0 = meta0; tape.meta1 = meta1; tape.meta2 = meta2; tape.meta3 = meta3;
    tape.ticks.clear();
}

fn tape_push(tape: ReplayTape&, fwd: f32, strafe: f32, yaw_d: f32, pitch_d: f32, flags: u32) -> TapeTick {
    let tk = TapeTick {
        fwd_q:    tape_quant_f32(fwd),
        strafe_q: tape_quant_f32(strafe),
        yaw_q:    tape_quant_f32(yaw_d),
        pitch_q:  tape_quant_f32(pitch_d),
        flags:    flags,
    };
    if tape.ticks.len < TAPE_MAX_TICKS { tape.ticks.push(tk); }
    return tk;
}

fn tape_save(path: const u8[:], tape: const ReplayTape&) -> bool {
    let n = min(tape.ticks.len, TAPE_MAX_TICKS);
    if n <= 0 { return false; }
    var out: u8[>..] = [];
    out.push(tape.magic0); out.push(tape.magic1); out.push(tape.magic2); out.push(tape.magic3);
    tape_push_u32_le(out, TAPE_VER);
    tape_push_u32_le(out, (tape.seed & 0xFFFFFFFF) as! u32);
    tape_push_u32_le(out, ((tape.seed >> 32) & 0xFFFFFFFF) as! u32);
    tape_push_u32_le(out, tape.meta0);
    tape_push_u32_le(out, tape.meta1);
    tape_push_u32_le(out, tape.meta2);
    tape_push_u32_le(out, tape.meta3);
    tape_push_u32_le(out, n as! u32);
    for i in 0..n {
        let tk = tape.ticks[i];
        tape_push_u32_le(out, tk.fwd_q as! u32);
        tape_push_u32_le(out, tk.strafe_q as! u32);
        tape_push_u32_le(out, tk.yaw_q as! u32);
        tape_push_u32_le(out, tk.pitch_q as! u32);
        tape_push_u32_le(out, tk.flags);
    }
    return write_file(path, out[..]);
}

fn tape_load(path: const u8[:], m0: u8, m1: u8, m2: u8, m3: u8, tape: ReplayTape&) -> bool {
    let data, ok = read_file(path);
    if !ok || data.len < TAPE_HDR_B { return false; }
    if data[0] != m0 || data[1] != m1 || data[2] != m2 || data[3] != m3 { return false; }
    if tape_read_u32_le(data[..], 4) != TAPE_VER { return false; }
    let s_lo = tape_read_u32_le(data[..], 8) as u64;
    let s_hi = tape_read_u32_le(data[..], 12) as u64;
    let nt   = tape_read_u32_le(data[..], 32) as i64;
    if nt <= 0 || nt > TAPE_MAX_TICKS || data.len < TAPE_HDR_B + nt * TAPE_TICK_B { return false; }

    tape.magic0 = m0; tape.magic1 = m1; tape.magic2 = m2; tape.magic3 = m3;
    tape.seed  = s_lo | (s_hi << 32);
    tape.meta0 = tape_read_u32_le(data[..], 16);
    tape.meta1 = tape_read_u32_le(data[..], 20);
    tape.meta2 = tape_read_u32_le(data[..], 24);
    tape.meta3 = tape_read_u32_le(data[..], 28);
    tape.ticks.clear();
    for i in 0..nt {
        let o = TAPE_HDR_B + i * TAPE_TICK_B;
        tape.ticks.push(TapeTick {
            fwd_q:    tape_read_u32_le(data[..], o + 0) as! i32,
            strafe_q: tape_read_u32_le(data[..], o + 4) as! i32,
            yaw_q:    tape_read_u32_le(data[..], o + 8) as! i32,
            pitch_q:  tape_read_u32_le(data[..], o + 12) as! i32,
            flags:    tape_read_u32_le(data[..], o + 16),
        });
    }
    return true;
}
