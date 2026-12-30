// SECTOR-09: Deterministic 120 Hz Match Recorder & Seekable Replay Player (`examples/games_pilot/replay.goose`)
// Zero-copy thin adapter directly over shared `packages/gfork_ui/replay_tape.goose` (bit-exact `.s09rec` `S09R` wire format!).
namespace replay;

import std;
import gfork_ui from "../../packages/gfork_ui";
import world, gsim;

const REC_MAGIC0: u8 = 'S';
const REC_MAGIC1: u8 = '0';
const REC_MAGIC2: u8 = '9';
const REC_MAGIC3: u8 = 'R';
const REC_MAX_TICKS: i64 = gfork_ui::TAPE_MAX_TICKS;

pure fn unpack_tick(t: const gfork_ui::TapeTick&) -> gsim::PlayerInput = gsim::PlayerInput {
    fwd:     gfork_ui::tape_dequant_f32(t.fwd_q),
    strafe:  gfork_ui::tape_dequant_f32(t.strafe_q),
    yaw_d:   gfork_ui::tape_dequant_f32(t.yaw_q),
    pitch_d: gfork_ui::tape_dequant_f32(t.pitch_q),
    jump:    (t.flags & 1) != 0,
    fire:    (t.flags & 2) != 0,
    reload:  (t.flags & 4) != 0,
};

fn log_begin(tape: gfork_ui::ReplayTape&, seed: u64, difficulty: i32, bot_count: i32, match_mode: bool, scene_id: i32) {
    gfork_ui::tape_begin(tape, REC_MAGIC0, REC_MAGIC1, REC_MAGIC2, REC_MAGIC3, seed,
                         difficulty as! u32, bot_count as! u32,
                         if match_mode { 1 } else { 0 }, scene_id as! u32);
}

// Records one quantized tick directly into `tape` and returns the exact quantized `PlayerInput` for `gsim::sim_step`.
fn log_record_input(tape: gfork_ui::ReplayTape&, inp: const gsim::PlayerInput&) -> gsim::PlayerInput {
    var fl: u32 = 0;
    if inp.jump   { fl |= 1; }
    if inp.fire   { fl |= 2; }
    if inp.reload { fl |= 4; }
    let tk = gfork_ui::tape_push(tape, inp.fwd, inp.strafe, inp.yaw_d, inp.pitch_d, fl);
    return unpack_tick(tk);
}

fn save_replay(path: const u8[:], tape: const gfork_ui::ReplayTape&) -> bool =
    gfork_ui::tape_save(path, tape);

fn load_replay(path: const u8[:], tape: gfork_ui::ReplayTape&) -> bool {
    if !gfork_ui::tape_load(path, REC_MAGIC0, REC_MAGIC1, REC_MAGIC2, REC_MAGIC3, tape) { return false; }
    tape.meta0 = clamp((tape.meta0 as! i32) as i64, 0, 2) as! u32;
    tape.meta1 = clamp((tape.meta1 as! i32) as i64, 0, gsim::MAX_BOTS) as! u32;
    tape.meta3 = clamp((tape.meta3 as! i32) as i64, 0, 3) as! u32;
    return true;
}

// Re-initializes the arena and fast-forwards deterministically to `target_tick` (instant seeking!).
fn seek_to(tape: const gfork_ui::ReplayTape&, target_tick: i64, aw: world::ArenaWorld&, st: gsim::ArenaSim&) -> i64 {
    world::build_sector09(aw);
    if tape.meta2 != 0 {
        gsim::sim_init_match(st, tape.seed, tape.meta0 as! i32, tape.meta1 as! i32);
    } else {
        gsim::sim_init_scene(st, tape.seed, tape.meta3 as! i32);
    }
    let goal = clamp(target_tick, 0, tape.ticks.len);
    for i in 0..goal {
        let inp = unpack_tick(tape.ticks[i]);
        gsim::sim_step(st, aw, inp);
    }
    return goal;
}
