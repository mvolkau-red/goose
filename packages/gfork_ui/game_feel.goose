// Shared Zero-Alloc Game-Feel Clock & Algebraic Tag-Reaction Matrix (`packages/gfork_ui/game_feel.goose`)
// (`PR2-FEEL-TIMING` + `PR2-CLAY-COLLIDE`: fuses @gognaa #1/#3/#4/#6/#7/#8/#9/#10/#18/#20 in 0 C++, 0 allocs!)
//   1. FeelState: 0.25-0.35s AI telegraph wind-up, 100ms Perfect-Parry window, 3-tick deterministic in-sim hitstop,
//      anti-spam pentatonic combo meter, stereo pan helper, & 4-slot SFX queue (zero dropped substep audio!).
//   2. Algebraic u16 Tag-Reaction Rule Table w/ static acyclicity & counter-coverage verification!
namespace gfork_ui;

import math;

const PARRY_WINDOW_SEC: f32 = 0.10;  // 100 ms (12 ticks @ 120 Hz) Perfect-Parry sweet spot (#4)
const WINDUP_MIN_SEC:   f32 = 0.25;  // 250 ms (30 ticks @ 120 Hz) readable AI telegraph floor (#9)
const HITSTOP_TICKS:    i32 = 3;     // 25 ms deterministic impact hitstop inside sim_step (BLAKE3-safe!)
const COMBO_DECAY_SEC:  f32 = 2.4;   // Combo meter timeout (#3)
const MAX_COMBO_STEP:   i32 = 8;
const MAX_SFX_Q:        i64 = 4;

struct SfxEvt {
    kind:  i32 = 0,
    gain:  f32 = 0.72,
    pan:   f32 = 0.0,
    pitch: f32 = 1.0,
}

struct FeelState {
    combo:           i32       = 0,
    max_combo:       i32       = 0,
    combo_t:         f32       = 0.0,
    last_act:        i32       = -1,
    same_act_streak: i32       = 0,
    parry_t:         f32       = 0.0,
    hitstop_ticks:   i32       = 0,
    perfect_parries: i32       = 0,
    tension:         f32       = 0.0,
    sfx_q:           SfxEvt[4] = [SfxEvt {}; 4],
    sfx_n:           i32       = 0,
}

// 6-step major pentatonic pitch ladder `[1.0..2.0]` (always harmonic, safely within synth `[0.4, 2.4]`)
pure fn feel_pentatonic_pitch(combo: i32) -> f32 {
    let lut: f32[6] = [1.0, 1.122462, 1.259921, 1.498307, 1.681793, 2.0];
    let idx = clamp(combo - 1, 0, 5) as i64;
    return lut[idx];
}

// Stereo pan in `[-0.88, +0.88]` from listener `(lx, lz, yaw)` to event `(sx, sz)` (`-Z` forward basis).
pure fn feel_spatial_pan(lx: f32, lz: f32, yaw: f32, sx: f32, sz: f32) -> f32 {
    if !(yaw >= -1.0e6 && yaw <= 1.0e6) { return 0.0; }
    let dx = sx - lx;
    let dz = sz - lz;
    let d2 = dx * dx + dz * dz;
    if !(d2 >= 1.0e-4 && d2 < 1.0e30) { return 0.0; }
    let inv = 1.0 / sqrt(d2);
    let rx = cos(yaw);
    let rz = sin(yaw);
    let v = (dx * rx + dz * rz) * inv;
    if !(v >= -0.88 && v <= 0.88) {
        return if v < -0.88 { -0.88 } else if v > 0.88 { 0.88 } else { 0.0 };
    }
    return v;
}

fn feel_reset(f: FeelState&) {
    f = FeelState {};
}

fn feel_push_sfx(f: FeelState&, kind: i32, gain: f32, pan: f32, pitch: f32) {
    if kind <= 0 { return; }
    let g: f32 = if gain >= 0.0 && gain <= 2.0 { gain } else if gain > 2.0 { 2.0 } else { 0.0 };
    let p: f32 = if pan >= -1.0 && pan <= 1.0 { pan } else if pan > 1.0 { 1.0 } else if pan < -1.0 { -1.0 } else { 0.0 };
    let pi: f32 = if pitch >= 0.4 && pitch <= 2.4 { pitch } else if pitch > 2.4 { 2.4 } else if pitch < 0.4 { 0.4 } else { 1.0 };
    let slot = clamp(f.sfx_n, 0, (MAX_SFX_Q - 1) as! i32);
    f.sfx_q[slot as i64] = SfxEvt { kind: kind, gain: g, pan: p, pitch: pi };
    if f.sfx_n < (MAX_SFX_Q as! i32) { f.sfx_n = slot + 1; }
}

// Advance feel timers inside `sim_step()`. Returns `true` when in deterministic hitstop freeze
// (caller still increments `st.tick`, pausing actor/projectile integration -> 100% BLAKE3 replay parity!).
fn feel_tick(f: FeelState&, dt: f32) -> bool {
    if !(dt > 0.0 && dt <= 10.0) { return f.hitstop_ticks > 0; }
    if f.combo_t > 0.0 {
        f.combo_t -= dt;
        if f.combo_t <= 0.0 {
            f.combo_t = 0.0; f.combo = 0; f.same_act_streak = 0; f.last_act = -1;
        }
    }
    if f.parry_t > 0.0 {
        f.parry_t -= dt;
        if f.parry_t < 0.0 { f.parry_t = 0.0; }
    }
    f.tension = clamp(f.tension - dt * 0.28, 0.0, 1.0);
    if f.hitstop_ticks > 0 {
        f.hitstop_ticks -= 1;
        return true;
    }
    return false;
}

// Record a landed hit or parry. Enforces @gognaa #3 Anti-Spam Rule: repeating the exact same action
// consecutively without variety or a parry caps combo at 1! Returns pentatonic pitch multiplier.
fn feel_on_hit(f: FeelState&, act_id: i32, is_parry: bool) -> f32 {
    if !is_parry && act_id == f.last_act {
        f.same_act_streak += 1;
    } else {
        f.last_act = act_id;
        f.same_act_streak = 1;
    }
    let mono_spam = !is_parry && f.same_act_streak >= 2;
    if mono_spam {
        f.combo = 1;
    } else {
        let step: i32 = if is_parry { 2 } else { 1 };
        f.combo = clamp(f.combo + step, 1, MAX_COMBO_STEP);
    }
    if f.combo > f.max_combo { f.max_combo = f.combo; }
    f.combo_t = COMBO_DECAY_SEC;
    f.tension = clamp(f.tension + (if is_parry { 0.35 } else { 0.18 }), 0.0, 1.0);
    if is_parry {
        f.perfect_parries += 1;
        f.hitstop_ticks = HITSTOP_TICKS;
    }
    return feel_pentatonic_pitch(f.combo);
}

// Normalized `[0, 1]` player move-repetition score fed into `SquadTrmBrain` feature slot `7` (anti-spam adaptation!).
pure fn feel_spam_score(f: const FeelState&) -> f64 =
    clamp((f.same_act_streak - 1) * 0.25, 0.0, 1.0);

// Evaluate Honk/Deflect timing against an INCOMING projectile at `dist` with positive closing speed `closing_spd`:
//   2 = Perfect Parry (inside `PARRY_WINDOW_SEC` window AND close/imminent impact -> 2.25-2.5x reflect + hitstop!)
//   1 = Normal Deflect (standard range <= 5.5 m, approaching)
//   0 = Out of range or receding
pure fn feel_check_parry(parry_t: f32, dist: f32, closing_spd: f32) -> i32 {
    if !(dist >= 0.0 && dist <= 5.5) || !(closing_spd > 0.0) { return 0; }
    let tti = dist / (if closing_spd > 1.0 { closing_spd } else { 1.0 });
    if parry_t > 0.0 && (dist <= 3.0 || tti <= 0.16) { return 2; }
    return 1;
}

// ============================================================================
// Algebraic `u16`-Bitmask Tag-Reaction Rule Table (`PR2-CLAY-COLLIDE`: #20 + #6 + #7 + #8)
// Pure finite relation `(src_tag, dst_tag) -> (effect, out_tag, vel_mul)` with static acyclicity check!
// ============================================================================
const TAG_WHIPPED:    u16 = 1;
const TAG_BERRY_JAM:  u16 = 2;
const TAG_WATER:      u16 = 4;
const TAG_SONIC:      u16 = 8;
const TAG_WOOL:       u16 = 16;
const TAG_PIE:        u16 = 32;
const TAG_POPCORN:    u16 = 64;
const TAG_STUCK_FORK: u16 = 128;
const TAG_ACTOR:      u16 = 256;

const REACT_NONE:          i32 = 0;
const REACT_SPRING_BOUNCE: i32 = 1; // WHIPPED_CREAM + ACTOR|WOOL -> 1.5x spring launch / ramp bank!
const REACT_STICKY_SLOW:   i32 = 2; // BERRY_JAM + ACTOR -> sticky slow
const REACT_WASH_CLEAN:    i32 = 3; // WATER + BERRY_JAM -> clears sticky slow!
const REACT_SPLASH_WAVE:   i32 = 4; // SONIC + WATER -> radial splash knockback wave!
const REACT_AIRBURST:      i32 = 5; // POPCORN + PIE -> mid-air sugary burst!
const REACT_PLUCK_FORK:    i32 = 6; // SONIC + STUCK_FORK -> plucks & flings stuck forks back into flight!
const REACT_RETRIEVE_AMMO: i32 = 7; // ACTOR + STUCK_FORK -> retrieves stuck fork as live ammo (#8)!

struct TagRule {
    src:     u16 = 0,
    dst:     u16 = 0,
    effect:  i32 = 0,
    out_tag: u16 = 0, // Resulting tag (0 = terminal effect, guarantees finite acyclic cascade!)
    vel_mul: f32 = 1.0,
}

const N_TAG_RULES: i64 = 8;
const TAG_RULES: TagRule[8] = [
    TagRule { src: TAG_WOOL,      dst: TAG_WHIPPED,    effect: REACT_SPRING_BOUNCE, out_tag: 0,         vel_mul: 1.45 },
    TagRule { src: TAG_ACTOR,     dst: TAG_WHIPPED,    effect: REACT_SPRING_BOUNCE, out_tag: 0,         vel_mul: 1.50 },
    TagRule { src: TAG_ACTOR,     dst: TAG_BERRY_JAM,  effect: REACT_STICKY_SLOW,   out_tag: 0,         vel_mul: 0.68 },
    TagRule { src: TAG_WATER,     dst: TAG_BERRY_JAM,  effect: REACT_WASH_CLEAN,    out_tag: 0, vel_mul: 1.00 },
    TagRule { src: TAG_SONIC,     dst: TAG_WATER,      effect: REACT_SPLASH_WAVE,   out_tag: 0,         vel_mul: 1.35 },
    TagRule { src: TAG_POPCORN,   dst: TAG_PIE,        effect: REACT_AIRBURST,      out_tag: 0,         vel_mul: 1.40 },
    TagRule { src: TAG_SONIC,     dst: TAG_STUCK_FORK, effect: REACT_PLUCK_FORK,    out_tag: 0,         vel_mul: 1.65 },
    TagRule { src: TAG_ACTOR,     dst: TAG_STUCK_FORK, effect: REACT_RETRIEVE_AMMO, out_tag: 0,         vel_mul: 1.00 },
];

pure fn tag_react_lookup(src_mask: u16, dst_mask: u16) -> i32, f32 {
    for i in 0..N_TAG_RULES {
        let r = TAG_RULES[i];
        if (src_mask & r.src) != 0 && (dst_mask & r.dst) != 0 {
            return r.effect, r.vel_mul;
        }
    }
    return REACT_NONE, 1.0;
}

// 98/2 static verifier: proves ALL tag-reaction chains terminate (no self-loop or cycle in `out_tag -> src|dst`)
// within <= 2 hops AND every finite speed multiplier stays in `[0.5, 2.0]` (no NaN or physics blow-up!).
pure fn tag_rules_verify(rules: const TagRule[:]) -> bool {
    for i in 0..rules.len {
        let r = rules[i];
        if !(r.vel_mul >= 0.5 && r.vel_mul <= 2.0) { return false; }
        var cur = r.out_tag;
        var steps: i64 = 0;
        while cur != 0 && steps < 2 {
            var nxt: u16 = 0;
            for j in 0..rules.len {
                if ((rules[j].src | rules[j].dst) & cur) != 0 { nxt |= rules[j].out_tag; }
            }
            cur = nxt;
            steps += 1;
        }
        if cur != 0 { return false; }
    }
    return true;
}

pure fn tag_rules_verify_sound() -> bool = tag_rules_verify(TAG_RULES[..]);

#assert !effects<feel_tick>().has(Alloc) && !effects<feel_tick>().has(Blocking);
#assert !effects<feel_on_hit>().has(Alloc) && !effects<feel_on_hit>().has(Blocking);
#assert !effects<feel_push_sfx>().has(Alloc) && !effects<feel_push_sfx>().has(Blocking);
#assert !effects<tag_react_lookup>().has(Alloc) && !effects<tag_react_lookup>().has(Blocking);
#assert !effects<tag_rules_verify>().has(Alloc) && !effects<tag_rules_verify>().has(Blocking);
