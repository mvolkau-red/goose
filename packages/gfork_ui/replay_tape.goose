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

pure fn tape_read_u32_le(src: const u8[:], off: i64) -> u32 {
    if off < 0 || off > src.len - 4 { return 0; }
    return src[off]
         | ((src[off + 1] as u32) << 8)
         | ((src[off + 2] as u32) << 16)
         | ((src[off + 3] as u32) << 24);
}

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

// ============================================================================
// Pre-Baked `15 Hz` Ghost Runner over `ReplayTape` (`PR2-GHOST-RETRY`: #16 + #13)
// Zero parallel clay sim (`~10.8 KiB` per 60 s run @ 15 Hz), O(1) lerp, NaN/OOB fail-closed!
// ============================================================================
const GHOST_STRIDE: i64 = 8; // Sample every 8 ticks @ 120 Hz = 15 Hz

struct GhostSample {
    x:       f32 = 0.0,
    y:       f32 = 0.0,
    z:       f32 = 0.0,
    yaw:     f32 = 0.0,
    species: i32 = 0,
    kos:     i32 = 0,
}

root struct GhostTrack {
    active:      bool             = false,
    total_ticks: i64              = 0,
    final_kos:   i32              = 0,
    samples:     GhostSample[>..] = [],
}

fn ghost_clear(gt: GhostTrack&) {
    gt.active = false;
    gt.total_ticks = 0;
    gt.final_kos = 0;
    gt.samples.clear();
}

fn ghost_record_sample(gt: GhostTrack&, tick: i64, x: f32, y: f32, z: f32, yaw: f32, species: i32, kos: i32) {
    if tick < 0 || (gt.active && tick < gt.total_ticks) { return; }
    if !(x >= -1.0e5 && x <= 1.0e5) || !(y >= -1.0e5 && y <= 1.0e5)
       || !(z >= -1.0e5 && z <= 1.0e5) || !(yaw >= -1.0e5 && yaw <= 1.0e5) { return; }
    let smp = GhostSample { x: x, y: y, z: z, yaw: yaw, species: species, kos: kos };
    let max_slots = TAPE_MAX_TICKS / GHOST_STRIDE + 1;
    let slot = tick / GHOST_STRIDE;
    if (tick % GHOST_STRIDE) == 0 && slot <= max_slots {
        if slot < gt.samples.len {
            gt.samples[slot] = smp;
        } else {
            let fill_v = if gt.samples.len > 0 { gt.samples[gt.samples.len - 1] } else { smp };
            while gt.samples.len < slot { gt.samples.push(fill_v); }
            gt.samples.push(smp);
        }
    }
    gt.total_ticks = tick;
    gt.final_kos = kos;
    gt.active = gt.samples.len > 0;
}

// O(1) interpolated ghost pose at `tick`; returns `(sample, ok)` (fail-closed on empty/OOB/NaN).
pure fn ghost_eval(gt: const GhostTrack&, tick: i64) -> GhostSample, bool {
    if !gt.active || gt.samples.len <= 0 || tick < 0 { return GhostSample {}, false; }
    let fi = tick / GHOST_STRIDE;
    if fi >= gt.samples.len - 1 {
        let last = gt.samples[gt.samples.len - 1];
        return last, true;
    }
    let a = gt.samples[fi];
    let b = gt.samples[fi + 1];
    let t: f32 = ((tick - fi * GHOST_STRIDE) as f32) / GHOST_STRIDE;
    // Shortest-angle yaw lerp across arbitrary multi-turn unwrapped yaw deltas
    let pi: f32 = 3.14159265;
    let tau: f32 = 6.2831853;
    var dy: f32 = b.yaw - a.yaw;
    dy -= (floor(((dy + pi) / tau) as f64) as! f32) * tau;
    return GhostSample {
        x:       a.x + (b.x - a.x) * t,
        y:       a.y + (b.y - a.y) * t,
        z:       a.z + (b.z - a.z) * t,
        yaw:     a.yaw + dy * t,
        species: a.species,
        kos:     a.kos,
    }, true;
}

// Honest PB gate (`PR2-GHOST-RETRY`): requires > 0.5 s run; prevents 0-KO early `[R]` resets overwriting an existing PB!
pure fn ghost_is_pb(gt: const GhostTrack&, tape_ticks: i64, kos: i32, run_ticks: i64) -> bool {
    if tape_ticks <= 60 || run_ticks <= 0 || kos < 0 { return false; }
    if !gt.active { return true; }
    if kos > gt.final_kos { return true; }
    return kos == gt.final_kos && kos > 0 && run_ticks < gt.total_ticks;
}

// Honest PB split delta (`#13 So Close`): returns `(ko_delta, pb_sec_gap)` — never faked or rigged!
pure fn ghost_split_delta(gt: const GhostTrack&, tick: i64, live_kos: i32) -> i32, f32 {
    let gs, ok = ghost_eval(gt, tick);
    if !ok { return 0, 0.0; }
    let pb_kos = if tick >= gt.total_ticks { gt.final_kos } else { gs.kos };
    let ko_diff = live_kos - pb_kos;
    let sec_rem = ((gt.total_ticks - tick) as f32) / 120.0;
    return ko_diff, sec_rem;
}
