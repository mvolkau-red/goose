// SECTOR-09: Deterministic 120 Hz Match Recorder & Seekable Replay Player (`examples/games_pilot/replay.goose`)
// Stores compact binary `.s09rec` input streams (`36 B` header + `20 B/tick` = `2.4 KiB/s`, ~10,000x smaller than raw video!)
// Because `gsim::sim_step` is 100% deterministic (BLAKE3-verified) and inputs are quantized identically during recording
// and playback, replaying ANY `.s09rec` file reproduces the exact recorded match bit-for-bit — enabling the game itself
// to act as an interactive replay player with live ON/OFF Stream Ad Embed Hood, Split/Matte views, Custom Text & Seeking!
namespace replay;

import std, fs;
import world;
import gsim;

const REC_MAGIC0: u8 = 'S';
const REC_MAGIC1: u8 = '0';
const REC_MAGIC2: u8 = '9';
const REC_MAGIC3: u8 = 'R';
const REC_VER:    u32 = 1;
const REC_HDR_B:  i64 = 36;
const REC_TICK_B: i64 = 20;
const REC_MAX_TICKS: i64 = 72000; // Up to 10 minutes @ 120 Hz (~1.44 MiB max)
const Q_SCALE:    f64 = 1000000.0;

struct ReplayTick {
    fwd_q:    i32 = 0,
    strafe_q: i32 = 0,
    yaw_q:    i32 = 0,
    pitch_q:  i32 = 0,
    flags:    u32 = 0, // bit0=jump, bit1=fire, bit2=reload
}

root struct ReplayLog {
    seed:       u64             = 909,
    difficulty: i32             = 1,
    bot_count:  i32             = 3,
    match_mode: bool            = true,
    scene_id:   i32             = 1,
    ticks:      ReplayTick[>..] = [],
}

pure inline fn quant_f32(v: f32) -> i32 {
    let s = v * Q_SCALE;
    return clamp(if s >= 0.0 { s + 0.5 } else { s - 0.5 }, -2.0e9, 2.0e9) as! i32;
}

pure inline fn dequant_f32(q: i32) -> f32 = (q / Q_SCALE) as! f32;

// Quantizes a live `PlayerInput` identically for both recording and playback (guarantees bit-exact BLAKE3 replay!).
pure fn pack_tick(inp: const gsim::PlayerInput&) -> ReplayTick {
    var fl: u32 = 0;
    if inp.jump   { fl |= 1; }
    if inp.fire   { fl |= 2; }
    if inp.reload { fl |= 4; }
    return ReplayTick {
        fwd_q:    quant_f32(inp.fwd),
        strafe_q: quant_f32(inp.strafe),
        yaw_q:    quant_f32(inp.yaw_d),
        pitch_q:  quant_f32(inp.pitch_d),
        flags:    fl,
    };
}

pure fn unpack_tick(t: const ReplayTick&) -> gsim::PlayerInput = gsim::PlayerInput {
    fwd:     dequant_f32(t.fwd_q),
    strafe:  dequant_f32(t.strafe_q),
    yaw_d:   dequant_f32(t.yaw_q),
    pitch_d: dequant_f32(t.pitch_q),
    jump:    (t.flags & 1) != 0,
    fire:    (t.flags & 2) != 0,
    reload:  (t.flags & 4) != 0,
};

fn push_u32_le(dst: u8[>..]&, v: u32) {
    dst.push((v & 255) as! u8);
    dst.push(((v >> 8) & 255) as! u8);
    dst.push(((v >> 16) & 255) as! u8);
    dst.push(((v >> 24) & 255) as! u8);
}

pure fn read_u32_le(src: const u8[:], off: i64) -> u32 =
    src[off]
    | ((src[off + 1] as u32) << 8)
    | ((src[off + 2] as u32) << 16)
    | ((src[off + 3] as u32) << 24);

fn log_begin(log: ReplayLog&, seed: u64, difficulty: i32, bot_count: i32, match_mode: bool, scene_id: i32) {
    log.seed = seed;
    log.difficulty = difficulty;
    log.bot_count = bot_count;
    log.match_mode = match_mode;
    log.scene_id = scene_id;
    log.ticks.clear();
}

// Records one quantized tick and returns the exact quantized `PlayerInput` to feed into `gsim::sim_step`.
fn log_record_input(log: ReplayLog&, inp: const gsim::PlayerInput&) -> gsim::PlayerInput {
    let tk = pack_tick(inp);
    if log.ticks.len < REC_MAX_TICKS { log.ticks.push(tk); }
    return unpack_tick(tk);
}

fn save_replay(path: const u8[:], log: const ReplayLog&) -> bool {
    let n = min(log.ticks.len, REC_MAX_TICKS);
    if n <= 0 { return false; }
    var out: u8[>..] = [];
    out.push(REC_MAGIC0); out.push(REC_MAGIC1); out.push(REC_MAGIC2); out.push(REC_MAGIC3);
    push_u32_le(out, REC_VER);
    push_u32_le(out, (log.seed & 0xFFFFFFFF) as! u32);
    push_u32_le(out, ((log.seed >> 32) & 0xFFFFFFFF) as! u32);
    push_u32_le(out, log.difficulty as! u32);
    push_u32_le(out, log.bot_count as! u32);
    push_u32_le(out, if log.match_mode { 1 } else { 0 });
    push_u32_le(out, log.scene_id as! u32);
    push_u32_le(out, n as! u32);
    for i in 0..n {
        let tk = log.ticks[i];
        push_u32_le(out, tk.fwd_q as! u32);
        push_u32_le(out, tk.strafe_q as! u32);
        push_u32_le(out, tk.yaw_q as! u32);
        push_u32_le(out, tk.pitch_q as! u32);
        push_u32_le(out, tk.flags);
    }
    return write_file(path, out[..]);
}

fn load_replay(path: const u8[:], log: ReplayLog&) -> bool {
    let data, ok = read_file(path);
    if !ok || data.len < REC_HDR_B { return false; }
    if data[0] != REC_MAGIC0 || data[1] != REC_MAGIC1 || data[2] != REC_MAGIC2 || data[3] != REC_MAGIC3 {
        return false;
    }
    if read_u32_le(data[..], 4) != REC_VER { return false; }
    let s_lo = read_u32_le(data[..], 8) as u64;
    let s_hi = read_u32_le(data[..], 12) as u64;
    let diff = clamp((read_u32_le(data[..], 16) as! i32) as i64, 0, 2) as! i32;
    let bots = clamp((read_u32_le(data[..], 20) as! i32) as i64, 0, gsim::MAX_BOTS) as! i32;
    let mm   = read_u32_le(data[..], 24) != 0;
    let sc   = clamp((read_u32_le(data[..], 28) as! i32) as i64, 0, 3) as! i32;
    let nt   = read_u32_le(data[..], 32) as i64;
    if nt <= 0 || nt > REC_MAX_TICKS || data.len < REC_HDR_B + nt * REC_TICK_B { return false; }

    log.seed = s_lo | (s_hi << 32);
    log.difficulty = diff;
    log.bot_count = bots;
    log.match_mode = mm;
    log.scene_id = sc;
    log.ticks.clear();
    for i in 0..nt {
        let o = REC_HDR_B + i * REC_TICK_B;
        log.ticks.push(ReplayTick {
            fwd_q:    read_u32_le(data[..], o + 0) as! i32,
            strafe_q: read_u32_le(data[..], o + 4) as! i32,
            yaw_q:    read_u32_le(data[..], o + 8) as! i32,
            pitch_q:  read_u32_le(data[..], o + 12) as! i32,
            flags:    read_u32_le(data[..], o + 16),
        });
    }
    return true;
}

// Re-initializes the arena and fast-forwards deterministically to `target_tick` (instant seeking!).
fn seek_to(log: const ReplayLog&, target_tick: i64, aw: world::ArenaWorld&, st: gsim::ArenaSim&) -> i64 {
    world::build_sector09(aw);
    if log.match_mode {
        gsim::sim_init_match(st, log.seed, log.difficulty, log.bot_count);
    } else {
        gsim::sim_init_scene(st, log.seed, log.scene_id);
    }
    let goal = clamp(target_tick, 0, log.ticks.len);
    for i in 0..goal {
        let inp = unpack_tick(log.ticks[i]);
        gsim::sim_step(st, aw, inp);
    }
    return goal;
}
