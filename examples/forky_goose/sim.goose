// FORKY-GOOSE: Deterministic 120 Hz Goose-vs-Goose Big-Fork Arena Simulation (`examples/forky_goose/sim.goose`)
// Zero heap allocations per tick, bit-exact BLAKE3 deterministic replay parity,
// white & gray articulated geese, double-wing flutter jump, big gleaming 4-tine silver forks
// that stick vibrating into terrain/trees, fluttering feather bursts, honk shockwaves & water ripples!
namespace sim;

import std, math, blake3, gfork_ml;
import gfork_ui from "../../packages/gfork_ui";
import gfork_win from "../../packages/gfork_win";
import gfork_gfx from "../../packages/gfork_gfx";
import world;

// Coordinated Goose Squad Tactics (`gfork_ml::SquadTrmBrain`)
const ACT_FLANK_PRESSURE:  i64 = 0; // Pincer flank & close to mid-range
const ACT_LEAP_HIGHGROUND: i64 = 1; // Double-wing jump onto ridge/bridge/pavilion
const ACT_HONK_DEFLECT:    i64 = 2; // Cast defensive honk shockwave & rush
const ACT_KITE_SNIPE:      i64 = 3; // Widen distance & dodge behind puff trees

fn init_squad_brain(br: gfork_ml::SquadTrmBrain&, seed: u64 = 7077) {
    gfork_ml::squad_trm_init(br, seed ^ 0x54B016C0FFEE, 0.45, -0.35, 0.25);
    let in_d = gfork_ml::SQUAD_IN;
    br.w_in[0 * in_d + 0]  =  1.25; br.w_in[1 * in_d + 6]  =  0.95; // Far + flank -> FLANK_PRESSURE
    br.w_in[4 * in_d + 2]  = -1.35; br.w_in[5 * in_d + 5]  =  1.15; // Below player / airborne -> LEAP_HIGHGROUND
    br.w_in[8 * in_d + 3]  =  1.65; br.w_in[9 * in_d + 0]  = -0.90; // Incoming fork / close -> HONK_DEFLECT
    br.w_in[12 * in_d + 1] = -1.45; br.w_in[13 * in_d + 4] =  0.85; // Low HP / fast player -> KITE_SNIPE
}

const DT:            f32 = 1.0 / 120.0;
const MAX_BOTS:      i64 = 6;
const MAX_FORKS:     i64 = 12;
const MAX_STUCK:     i64 = 24;
const MAX_FEATHERS:  i64 = 12;
const MAX_RIPPLES:   i64 = 16;
const MAX_HONKS:     i64 = 6;
const MATCH_TARGET:  i32 = 10;

struct PlayerInput {
    fwd:    f32  = 0.0,
    strafe: f32  = 0.0,
    yaw_d:  f32  = 0.0,
    pitch_d: f32 = 0.0,
    jump:   bool = false,
    fire:   bool = false,
    honk:   bool = false,
    reload: bool = false,
}

struct GooseBot {
    alive:      bool = false,
    plumage:    i32  = 0,    // 0 = Snow-White Goose, 1 = Slate-Gray Greylag Goose
    x:          f32  = 0.0,
    y:          f32  = 2.2,
    z:          f32  = 0.0,
    vx:         f32  = 0.0,
    vy:         f32  = 0.0,
    vz:         f32  = 0.0,
    yaw:        f32  = 0.0,
    hp:         f32  = 100.0,
    gait_phase: f32  = 0.0,
    wing_flap:  f32  = 0.0,
    honk_t:     f32  = 0.0,
    hit_flash:  f32  = 0.0,
    fire_cd:    f32  = 0.6,
    windup_t:   f32  = 0.0,  // 0.25 s AI pre-throw telegraph (#9 Telegraphed Danger!)
    strafe_dir: f32  = 1.0,
    ai_timer:   f32  = 0.0,
    react_cd:   f32  = 0.0,
    respawn_t:  f32  = 0.0,
    step_cd:    f32  = 0.0,
    tactic:     i32  = 0,    // 0=FLANK, 1=LEAP_HIGHGROUND, 2=HONK_DEFLECT, 3=KITE_SNIPE
}

struct ForkProj {
    active: bool = false,
    owner:  i32  = -1,   // -1 = player, 0..5 = bot index
    x:      f32  = 0.0,
    y:      f32  = 0.0,
    z:      f32  = 0.0,
    vx:     f32  = 0.0,
    vy:     f32  = 0.0,
    vz:     f32  = 0.0,
    age:    f32  = 0.0,
}

struct StuckFork {
    active: bool = false,
    x:      f32  = 0.0,
    y:      f32  = 0.0,
    z:      f32  = 0.0,
    dx:     f32  = 0.0,
    dy:     f32  = -1.0,
    dz:     f32  = 0.0,
    twang:  f32  = 0.0,  // decays 1 -> 0 with spring vibration!
}

struct FeatherBurst {
    active:  bool = false,
    plumage: i32  = 0,    // 0 = snow-white feathers, 1 = slate-gray feathers
    x:       f32  = 0.0,
    y:       f32  = 0.0,
    z:       f32  = 0.0,
    age:     f32  = 0.0,
}

struct WaterRipple {
    active: bool = false,
    x:      f32  = 0.0,
    z:      f32  = 0.0,
    age:    f32  = 0.0,
    scale:  f32  = 1.0,
}

struct HonkWave {
    active: bool = false,
    x:      f32  = 0.0,
    y:      f32  = 0.0,
    z:      f32  = 0.0,
    age:    f32  = 0.0,
}

struct ForkySim {
    tick:         i64                   = 0,
    sim_time:     f32                   = 0.0,
    rng:          u64                   = 424242,
    scene_id:     i32                   = 0,
    difficulty:   i32                   = 1,    // 0=CALM, 1=BREEZY, 2=STORM
    bot_count:    i32                   = 5,    // 1..6 AI geese
    third_person: bool                  = false,
    outlines_on:  bool                  = true,
    nn_mode:      i32                   = 1,    // 0=OFF, 1=TinyMLP H16 R=1, 2=TinyMLP H16 R=2, 3=Wave-2 LUT9+NTC
    match_over:   bool                  = false,
    frags:        i32                   = 0,
    deaths:       i32                   = 0,
    forks_fired:  i32                   = 0,
    forks_stuck:  i32                   = 0,
    honks_cast:   i32                   = 0,
    clues_found:  u32                   = 0,    // bit0=sky, bit1=tree, bit2=puddle
    telegraphs:   i32                   = 0,
    reactions_hit: i32                  = 0,
    feel:         gfork_ui::FeelState   = gfork_ui::FeelState {},

    // Player goose state (Snow-White Goose!)
    px:           f32                   = -4.0,
    py:           f32                   = 2.1,
    pz:           f32                   = 8.5,
    pvx:          f32                   = 0.0,
    pvy:          f32                   = 0.0,
    pvz:          f32                   = 0.0,
    pyaw:         f32                   = -0.55,
    ppitch:       f32                   = -0.05,
    on_ground:    bool                  = true,
    air_flaps:    i32                   = 0,
    prev_jump:    bool                  = false,
    php:          f32                   = 100.0,
    pshield:      f32                   = 50.0,
    ammo:         i32                   = 8,
    fire_cd:      f32                   = 0.0,
    reload_t:     f32                   = 0.0,
    throw_anim:   f32                   = 0.0,
    gait_phase:   f32                   = 0.0,
    wing_flap:    f32                   = 0.0,
    honk_t:       f32                   = 0.0,
    honk_cd:      f32                   = 0.0,
    hit_confirm:  f32                   = 0.0,
    dmg_flash:    f32                   = 0.0,
    step_cd:      f32                   = 0.0,
    max_y:        f32                   = 0.0,

    // World & entities
    trees:        world::TreeSpec[5]    = [world::TreeSpec {}; 5],
    puddles:      world::PuddleSpec[5]  = [world::PuddleSpec {}; 5],
    pickups:      world::PickupSpec[6]  = [world::PickupSpec {}; 6],
    pickup_cd:    f32[6]                = [0.0; 6],
    bots:         GooseBot[6]           = [GooseBot {}; 6],
    forks:        ForkProj[12]          = [ForkProj {}; 12],
    stuck:        StuckFork[24]         = [StuckFork {}; 24],
    stuck_cursor: i64                   = 0,
    feathers:     FeatherBurst[12]      = [FeatherBurst {}; 12],
    feather_cur:  i64                   = 0,
    ripples:      WaterRipple[16]       = [WaterRipple {}; 16],
    ripple_cur:   i64                   = 0,
    honks:        HonkWave[6]           = [HonkWave {}; 6],
    honk_cur:     i64                   = 0,
    brain:        gfork_ml::SquadTrmBrain = gfork_ml::SquadTrmBrain {},
}

fn next_rng(st: ForkySim&) -> u64 {
    var x = st.rng;
    if x == 0 { x = 0x9E3779B97F4A7C15; }
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    st.rng = x;
    return x;
}

fn rand01(st: ForkySim&) -> f32 = (next_rng(st) >> 40) * (1.0 / 16777216.0);

fn emit_ripple(st: ForkySim&, x: f32, z: f32, scale: f32) {
    let idx = st.ripple_cur % MAX_RIPPLES;
    st.ripple_cur += 1;
    st.ripples[idx] = WaterRipple { active: true, x: x, z: z, age: 0.0, scale: scale };
}

fn emit_feathers(st: ForkySim&, x: f32, y: f32, z: f32, plumage: i32) {
    let idx = st.feather_cur % MAX_FEATHERS;
    st.feather_cur += 1;
    st.feathers[idx] = FeatherBurst { active: true, plumage: plumage, x: x, y: y, z: z, age: 0.0 };
}

fn emit_honk(st: ForkySim&, x: f32, y: f32, z: f32) {
    let idx = st.honk_cur % MAX_HONKS;
    st.honk_cur += 1;
    st.honks[idx] = HonkWave { active: true, x: x, y: y, z: z, age: 0.0 };
    st.honks_cast += 1;
}

fn emit_stuck_fork(st: ForkySim&, x: f32, y: f32, z: f32, dx: f32, dy: f32, dz: f32) {
    let idx = st.stuck_cursor % MAX_STUCK;
    st.stuck_cursor += 1;
    st.stuck[idx] = StuckFork { active: true, x: x, y: y, z: z, dx: dx, dy: dy, dz: dz, twang: 1.0 };
    st.forks_stuck += 1;
}

fn bot_spawn_xz(idx: i64) -> f32, f32 {
    if idx == 0 { return  5.5, -2.5; }
    if idx == 1 { return -8.5, -5.5; }
    if idx == 2 { return  8.0,  6.5; }
    if idx == 3 { return  1.5, -9.5; }
    if idx == 4 { return 16.5,  8.5; } // On the wooden lagoon arch bridge!
    return -11.0, 5.5;
}

fn spawn_bot(st: ForkySim&, idx: i64) {
    let bx, bz = bot_spawn_xz(idx);
    let by = world::walkable_y(bx, bz, 4.0);
    st.bots[idx] = GooseBot {
        alive: true,
        plumage: (idx % 2) as! i32, // Alternating Snow-White & Slate-Gray geese!
        x: bx, y: by, z: bz,
        vx: 0.0, vy: 0.0, vz: 0.0,
        yaw: atan2(st.px - bx, -(st.pz - bz)),
        hp: if st.difficulty == 0 { 70.0 } else if st.difficulty == 2 { 115.0 } else { 90.0 },
        gait_phase: idx * 1.3,
        wing_flap: 0.0, honk_t: 0.0, hit_flash: 0.0,
        fire_cd: 0.7 + idx * 0.25,
        strafe_dir: if (idx % 2) == 0 { 1.0 } else { -1.0 },
        ai_timer: 0.8 + idx * 0.3,
        respawn_t: 0.0,
        step_cd: 0.0,
    };
}

fn sim_init(st: ForkySim&, seed: u64, scene_id: i32, difficulty: i32, bot_count: i32) {
    st.tick = 0;
    st.sim_time = 0.0;
    st.rng = if seed == 0 { 424242 } else { seed };
    st.scene_id = scene_id;
    st.difficulty = clamp(difficulty, 0, 2);
    st.bot_count = clamp(bot_count, 1, MAX_BOTS as! i32);
    st.third_person = (scene_id == 2);
    st.outlines_on = true;
    st.nn_mode = 1;
    st.match_over = false;
    init_squad_brain(st.brain, st.rng);
    st.frags = 0;
    st.deaths = 0;
    st.forks_fired = 0;
    st.forks_stuck = 0;
    st.honks_cast = 0;
    st.clues_found = 0;
    st.telegraphs = 0;
    st.reactions_hit = 0;
    gfork_ui::feel_reset(st.feel);

    world::fill_trees(st.trees[..]);
    world::fill_puddles(st.puddles[..]);
    world::fill_pickups(st.pickups[..]);
    for i in 0..world::MAX_PICKUPS { st.pickup_cd[i] = 0.0; }

    // Scene-tailored breathtaking initial camera vantage points!
    if scene_id == 2 {
        // Scene 2: 3rd-person running snow-white goose along coastal railway & mirror rain puddles toward towering clouds!
        st.px = -3.1; st.pz = 10.4;
        st.pyaw = 0.08; st.ppitch = 0.08;
    } else if scene_id == 3 {
        // Scene 3: Elevated coastal cliff overlook framing crystal turquoise lagoon, wooden arch bridge, coral islet & sea stack!
        st.px = 5.4; st.pz = 13.4;
        st.pyaw = 1.02; st.ppitch = -0.04;
    } else {
        // Scene 0/1: Elevated meadow overlook framing crystal turquoise lagoon, wildflower hills, pavilion, geese & Shinkai sky!
        st.px = -5.8; st.pz = 7.6;
        st.pyaw = 0.68; st.ppitch = 0.06;
    }
    st.py = world::walkable_y(st.px, st.pz, 4.0);
    st.pvx = 0.0; st.pvy = 0.0; st.pvz = 0.0;
    st.on_ground = true;
    st.air_flaps = 0;
    st.prev_jump = false;
    st.php = 100.0;
    st.pshield = 50.0;
    st.ammo = 8;
    st.fire_cd = 0.0;
    st.reload_t = 0.0;
    st.throw_anim = 0.0;
    st.gait_phase = 0.0;
    st.wing_flap = 0.0;
    st.honk_t = 0.0;
    st.honk_cd = 0.0;
    st.hit_confirm = 0.0;
    st.dmg_flash = 0.0;
    st.step_cd = 0.0;
    st.max_y = st.py;

    for i in 0..MAX_BOTS {
        st.bots[i] = GooseBot {};
        if i < st.bot_count { spawn_bot(st, i); }
    }
    for i in 0..MAX_FORKS { st.forks[i] = ForkProj {}; }
    for i in 0..MAX_STUCK { st.stuck[i] = StuckFork {}; }
    st.stuck_cursor = 0;
    for i in 0..MAX_FEATHERS { st.feathers[i] = FeatherBurst {}; }
    st.feather_cur = 0;
    for i in 0..MAX_RIPPLES { st.ripples[i] = WaterRipple {}; }
    st.ripple_cur = 0;
    for i in 0..MAX_HONKS { st.honks[i] = HonkWave {}; }
    st.honk_cur = 0;

    // Seed initial gentle summer raindrops in puddles so Scene 1/2 immediately shimmer with anime ripples!
    emit_ripple(st, st.puddles[0].x + 0.4, st.puddles[0].z - 0.3, 1.0);
    emit_ripple(st, st.puddles[0].x - 0.7, st.puddles[0].z + 0.5, 0.85);
    emit_ripple(st, st.puddles[1].x + 0.2, st.puddles[1].z + 0.2, 0.9);
}

fn spawn_fork(st: ForkySim&, owner: i32, ox: f32, oy: f32, oz: f32, dx: f32, dy: f32, dz: f32) {
    var slot: i64 = -1;
    for i in 0..MAX_FORKS {
        if !st.forks[i].active { slot = i; break; }
    }
    if slot < 0 { slot = st.tick % MAX_FORKS; }
    let spd: f32 = if owner < 0 { 35.0 } else { 25.0 + st.difficulty * 3.0 };
    st.forks[slot] = ForkProj {
        active: true, owner: owner,
        x: ox, y: oy, z: oz,
        vx: dx * spd, vy: dy * spd + 1.15, vz: dz * spd,
        age: 0.0,
    };
    if owner < 0 { st.forks_fired += 1; }
}

fn check_puddle_splash(st: ForkySim&, x: f32, y: f32, z: f32, scale: f32) {
    if y <= world::WATER_Y + 0.12 {
        emit_ripple(st, x, z, scale * 1.25);
        return;
    }
    for i in 0..world::MAX_PUDDLES {
        let p = st.puddles[i];
        let ux = (x - p.x) / p.rx;
        let uz = (z - p.z) / p.rz;
        if ux * ux + uz * uz <= 1.05 && abs(y - p.y) < 0.35 {
            emit_ripple(st, x, z, scale);
            return;
        }
    }
}

fn check_clue_discovery(st: ForkySim&) {
    let fdx = sin(st.pyaw) * cos(st.ppitch);
    let fdy = sin(st.ppitch);
    let fdz = -cos(st.pyaw) * cos(st.ppitch);
    // Clue 0: Sky Cloud Fork/Goose silhouette (eastern upper sky: dir ~ (+0.72, +0.44, -0.53))
    let d_sky = fdx * 0.72 + fdy * 0.44 + fdz * (-0.53);
    if d_sky > 0.88 { st.clues_found |= 1; }
    // Clue 1: Grand Overlook Tree 4-tine branches at (8.8, -9.8)
    let tx = st.trees[0].x - st.px;
    let ty = (world::terrain_h(st.trees[0].x, st.trees[0].z) + 4.4) - (st.py + 1.15);
    let tz = st.trees[0].z - st.pz;
    let td = sqrt(tx * tx + ty * ty + tz * tz);
    if td < 22.0 && td > 0.5 && ((tx * fdx + ty * fdy + tz * fdz) / td) > 0.88 { st.clues_found |= 2; }
    // Clue 2: Tranquil Shrine Puddle reflection rune at (-3.2, 4.2)
    let px = st.puddles[0].x - st.px;
    let pz = st.puddles[0].z - st.pz;
    if px * px + pz * pz < 42.0 && fdy < -0.22 { st.clues_found |= 4; }
}

// Deterministic demo AI director for headless showcase Scenes 1, 2, 3
fn demo_input(st: const ForkySim&) -> PlayerInput {
    let t = st.sim_time;
    var inp = PlayerInput {};
    if st.scene_id == 2 {
        // Scene 2: 3rd-person snow-white goose trotting along the sunlit rain-puddle boardwalk, flapping & hurling forks!
        inp.fwd = 0.72;
        inp.strafe = sin(t * 1.1) * 0.18;
        let target_yaw = 0.12 + 0.16 * sin(t * 0.55);
        inp.yaw_d = (target_yaw - st.pyaw) * 0.08;
        inp.pitch_d = (0.07 - st.ppitch) * 0.08;
        inp.jump = ((st.tick % 240) >= 95 && (st.tick % 240) <= 105) || ((st.tick % 240) >= 125 && (st.tick % 240) <= 132);
        inp.fire = ((st.tick % 85) == 30);
        inp.honk = ((st.tick % 210) == 145);
        return inp;
    }
    if st.scene_id == 3 {
        // Scene 3: Panning across the turquoise coral lagoon, arch bridge, Grand Overlook Tree & aerial fork duel
        inp.fwd = 0.55;
        inp.strafe = 0.35 * cos(t * 0.65);
        var best_yaw = 0.62 + 0.32 * sin(t * 0.45);
        var best_pitch: f32 = -0.02;
        var best_d2: f32 = 900.0;
        for bi in 0..st.bot_count {
            if st.bots[bi].alive {
                let dx = st.bots[bi].x - st.px;
                let dz = st.bots[bi].z - st.pz;
                let d2 = dx * dx + dz * dz;
                if d2 < best_d2 && d2 > 9.0 {
                    best_d2 = d2;
                    best_yaw = atan2(dx, -dz);
                    best_pitch = atan2((st.bots[bi].y + 0.7) - (st.py + 1.18), sqrt(d2));
                }
            }
        }
        var dy = best_yaw - st.pyaw;
        while dy > 3.14159 { dy -= 6.28318; }
        while dy < -3.14159 { dy += 6.28318; }
        inp.yaw_d = clamp(dy * 0.07, -0.04, 0.04);
        inp.pitch_d = clamp((best_pitch - st.ppitch) * 0.07, -0.03, 0.03);
        inp.fire = (best_d2 < 600.0 && abs(dy) < 0.25 && (st.tick % 58) == 18);
        inp.jump = ((st.tick % 190) == 70);
        return inp;
    }
    // Scene 1: Sunlit coastal meadow patrol & active goose-vs-goose fork skirmish!
    inp.fwd = 0.68;
    inp.strafe = 0.42 * sin(t * 0.9);
    var best_yaw = 0.85 + 0.35 * sin(t * 0.45);
    var best_pitch: f32 = 0.03;
    var best_d2: f32 = 900.0;
    for bi in 0..st.bot_count {
        if st.bots[bi].alive {
            let dx = st.bots[bi].x - st.px;
            let dz = st.bots[bi].z - st.pz;
            let d2 = dx * dx + dz * dz;
            if d2 < best_d2 && d2 > 6.0 {
                best_d2 = d2;
                best_yaw = atan2(dx, -dz);
                best_pitch = atan2((st.bots[bi].y + 0.72) - (st.py + 1.18), sqrt(d2));
            }
        }
    }
    var dy = best_yaw - st.pyaw;
    while dy > 3.14159 { dy -= 6.28318; }
    while dy < -3.14159 { dy += 6.28318; }
    inp.yaw_d = clamp(dy * 0.08, -0.045, 0.045);
    inp.pitch_d = clamp((best_pitch - st.ppitch) * 0.08, -0.03, 0.03);
    inp.fire = (best_d2 < 650.0 && abs(dy) < 0.22 && (st.tick % 52) == 15);
    inp.honk = ((st.tick % 260) == 110);
    inp.jump = ((st.tick % 210) >= 60 && (st.tick % 210) <= 68);
    return inp;
}

// Single-source 8-D tactical feature extractor for Sinkhorn-`mHC` `TRM-16` & `Titans`-lite updates.
pure fn build_bot_features(st: const ForkySim&, bi: i64, p_hspd: f32, fork_near: f64) -> f64[8] {
    let bdx = st.px - st.bots[bi].x;
    let bdz = st.pz - st.bots[bi].z;
    let bd = sqrt(bdx * bdx + bdz * bdz);
    return [
        clamp((bd - 12.0) / 14.0, -1.5, 1.5),
        clamp((st.bots[bi].hp - 50.0) / 50.0, -1.0, 1.0),
        clamp((st.bots[bi].y - st.py) / 4.0, -1.5, 1.5),
        fork_near,
        clamp(p_hspd / 9.2, 0.0, 1.5),
        if st.on_ground { 0.0 } else { 1.0 },
        if (bi % 2) == 0 { 1.0 } else { -1.0 },
        gfork_ui::feel_spam_score(st.feel),
    ];
}

// Active player fork parry/deflect check: runs on Honk press (`allow_normal=true`) AND across the full
// `100 ms` (`parry_t > 0`) window (`allow_normal=false`), requiring strictly approaching closing speed!
fn check_fork_parry(st: ForkySim&, puddle_boost: f32, allow_normal: bool) {
    var parried = false;
    for fi in 0..MAX_FORKS {
        if !st.forks[fi].active || st.forks[fi].owner < 0 { continue; }
        let dx = st.forks[fi].x - st.px;
        let dy = st.forks[fi].y - (st.py + 1.0);
        let dz = st.forks[fi].z - st.pz;
        let dist = sqrt(dx * dx + dy * dy + dz * dz);
        let closing = -(dx * st.forks[fi].vx + dy * st.forks[fi].vy + dz * st.forks[fi].vz) / max(0.01, dist);
        let pt = gfork_ui::feel_check_parry(st.feel.parry_t, dist, closing);
        if (pt == 2 || (allow_normal && pt == 1)) && dist > 0.01 {
            let spd_out: f32 = (if pt == 2 { 38.0 } else { 28.0 }) * puddle_boost;
            let inv = spd_out / dist;
            st.forks[fi].vx = dx * inv;
            st.forks[fi].vy = abs(dy * inv) + 4.0;
            st.forks[fi].vz = dz * inv;
            st.forks[fi].owner = -2; // Distinct parried/plucked fork source (`< 0` = player-owned!)
            st.forks[fi].age = 0.0;  // Refresh flight lifetime so late-parried forks complete their return!
            if pt == 2 { parried = true; }
        }
    }
    if parried {
        let pit = gfork_ui::feel_on_hit(st.feel, 10, true);
        st.honk_cd *= 0.35;
        gfork_ui::feel_push_sfx(st.feel, gfork_win::SFX_CHIME, 0.90, 0.0, pit);
    }
}

fn sim_step(st: ForkySim&, inp: const PlayerInput&) {
    st.tick += 1;
    st.sim_time = st.tick * DT;
    if gfork_ui::feel_tick(st.feel, DT) { return; }

    // Periodic ambient summer raindrop ripples in the 5 puddles!
    if (st.tick % 42) == 0 {
        let pi = (next_rng(st) % (world::MAX_PUDDLES as u64)) as! i64;
        let pd = st.puddles[pi];
        let rx = (rand01(st) * 2.0 - 1.0) * pd.rx * 0.62;
        let rz = (rand01(st) * 2.0 - 1.0) * pd.rz * 0.62;
        emit_ripple(st, pd.x + rx, pd.z + rz, 0.85);
    }

    // Decay UI/anim timers
    st.fire_cd     = max(0.0, st.fire_cd - DT);
    st.throw_anim  = max(0.0, st.throw_anim - DT * 3.8);
    st.wing_flap   = max(0.0, st.wing_flap - DT * 2.4);
    st.honk_t      = max(0.0, st.honk_t - DT * 2.6);
    st.honk_cd     = max(0.0, st.honk_cd - DT);
    st.hit_confirm = max(0.0, st.hit_confirm - DT * 3.2);
    st.dmg_flash   = max(0.0, st.dmg_flash - DT * 2.8);
    st.step_cd     = max(0.0, st.step_cd - DT);

    // 1. Player look & movement (snappy goose waddle + sprint + double-wing flutter jump!)
    // Fail-closed sanitization against NaN / +-Inf inputs
    let in_yaw   = if is_finite(inp.yaw_d)   { clamp(inp.yaw_d, -1.5, 1.5) } else { 0.0 };
    let in_pitch = if is_finite(inp.pitch_d) { clamp(inp.pitch_d, -1.5, 1.5) } else { 0.0 };
    let in_fwd   = if is_finite(inp.fwd)     { clamp(inp.fwd, -1.0, 1.0) } else { 0.0 };
    let in_str   = if is_finite(inp.strafe)  { clamp(inp.strafe, -1.0, 1.0) } else { 0.0 };
    st.pyaw += in_yaw;
    st.ppitch = clamp(st.ppitch + in_pitch, -1.18, 1.18);

    let sy = sin(st.pyaw);
    let cy = cos(st.pyaw);
    // Forward = (sin(yaw), 0, -cos(yaw)), Right = (cos(yaw), 0, sin(yaw))
    var wish_x = sy * in_fwd + cy * in_str;
    var wish_z = -cy * in_fwd + sy * in_str;
    let wlen = sqrt(wish_x * wish_x + wish_z * wish_z);
    if wlen > 1.0 { wish_x /= wlen; wish_z /= wlen; }

    let max_spd: f32 = 9.2;
    let accel: f32 = if st.on_ground { 58.0 } else { 18.0 };
    let fric: f32 = if st.on_ground { 9.5 } else { 1.4 };
    st.pvx += (wish_x * max_spd - st.pvx) * min(1.0, accel * DT);
    st.pvz += (wish_z * max_spd - st.pvz) * min(1.0, accel * DT);
    if wlen < 0.05 {
        let damp = max(0.0, 1.0 - fric * DT);
        st.pvx *= damp;
        st.pvz *= damp;
    }

    let jump_edge = inp.jump && !st.prev_jump;
    st.prev_jump = inp.jump;
    if jump_edge {
        if st.on_ground {
            st.pvy = 8.4;
            st.on_ground = false;
            st.air_flaps = 0;
            st.wing_flap = 1.0;
        } else if st.air_flaps < 1 {
            // Double-wing flutter jump!
            st.pvy = max(st.pvy * 0.35 + 7.6, 7.6);
            st.air_flaps += 1;
            st.wing_flap = 1.0;
        }
    }
    // Gentle wing-glide damping while descending and holding Space
    let grav: f32 = if inp.jump && st.pvy < 0.0 { 11.5 } else { 22.0 };
    st.pvy -= grav * DT;

    let nx = clamp(st.px + st.pvx * DT, -world::ARENA_LIM, world::ARENA_LIM);
    let nz = clamp(st.pz + st.pvz * DT, -world::ARENA_LIM, world::ARENA_LIM);
    if !world::collides_solid(nx, st.py + 0.5, st.pz, 0.42, st.trees[..]) { st.px = nx; } else { st.pvx *= -0.2; }
    if !world::collides_solid(st.px, st.py + 0.5, nz, 0.42, st.trees[..]) { st.pz = nz; } else { st.pvz *= -0.2; }
    st.py += st.pvy * DT;

    let gy = world::walkable_y(st.px, st.pz, st.py);
    if st.py <= gy {
        if !st.on_ground && st.pvy < -3.0 { check_puddle_splash(st, st.px, gy, st.pz, 1.15); }
        st.py = gy;
        st.pvy = 0.0;
        st.on_ground = true;
        st.air_flaps = 0;
    } else {
        st.on_ground = false;
    }
    if st.py > st.max_y { st.max_y = st.py; }

    let hspd = sqrt(st.pvx * st.pvx + st.pvz * st.pvz);
    if st.on_ground && hspd > 0.6 {
        st.gait_phase += hspd * DT * 2.15;
        if st.step_cd <= 0.0 {
            check_puddle_splash(st, st.px, st.py, st.pz, 0.72);
            st.step_cd = 0.24;
        }
    }

    // 2. Reload & Big Silver Fork Hurl!
    if inp.reload && st.ammo < 8 && st.reload_t <= 0.0 { st.reload_t = 0.75; }
    if st.reload_t > 0.0 {
        st.reload_t -= DT;
        if st.reload_t <= 0.0 { st.ammo = 8; }
    }
    if inp.fire && st.fire_cd <= 0.0 && st.reload_t <= 0.0 && !st.match_over {
        if st.ammo <= 0 {
            st.reload_t = 0.75;
        } else {
            st.ammo -= 1;
            st.fire_cd = 0.34;
            st.throw_anim = 1.0;
            st.wing_flap = max(st.wing_flap, 0.55);
            let eye_y = st.py + 1.18;
            let cp = cos(st.ppitch);
            let sp = sin(st.ppitch);
            let fdx = sy * cp;
            let fdy = sp;
            let fdz = -cy * cp;
            // Exact muzzle-aligned convergence onto crosshair hit point!
            let aim_d = world::raycast_world(st.px, eye_y, st.pz, fdx, fdy, fdz, 75.0, st.trees[..]);
            let tx = st.px + fdx * aim_d;
            let ty = eye_y + fdy * aim_d;
            let tz = st.pz + fdz * aim_d;
            // Right-wing silver fork launch point
            let rx = cy; let rz = sy;
            let mx = st.px + rx * 0.26 + fdx * 0.78;
            let my = eye_y - 0.14 + fdy * 0.78;
            let mz = st.pz + rz * 0.26 + fdz * 0.78;
            let adx = tx - mx; let ady = ty - my; let adz = tz - mz;
            let al = max(0.001, sqrt(adx * adx + ady * ady + adz * adz));
            spawn_fork(st, -1, mx, my, mz, adx / al, ady / al, adz / al);
            gfork_ui::feel_push_sfx(st.feel, gfork_win::SFX_FORK_CLANG, 0.45, 0.20, 1.18);
            if st.ammo == 0 { st.reload_t = 0.75; }
        }
    }

    // 3. Expressive Goose HONK (`[E]` / RMB) — 100 ms Perfect-Parry (#4) + Puddle Splash & Stuck-Fork Pluck (#20)!
    if inp.honk && st.honk_cd <= 0.0 {
        st.honk_t = 1.0;
        st.honk_cd = 1.15;
        st.feel.parry_t = gfork_ui::PARRY_WINDOW_SEC;
        st.wing_flap = max(st.wing_flap, 0.75);
        emit_honk(st, st.px, st.py + 1.05, st.pz);
        gfork_ui::feel_push_sfx(st.feel, gfork_win::SFX_HONK, 0.85, 0.0, 1.0);
        check_clue_discovery(st);
        // Colliding System (#20): HONK + PUDDLE -> giant radial spray ripple & knockback boost!
        var puddle_boost: f32 = 1.0;
        for pi in 0..world::MAX_PUDDLES {
            let pd = st.puddles[pi];
            let dx = st.px - pd.x; let dz = st.pz - pd.z;
            if dx * dx + dz * dz < (pd.rx + 1.2) * (pd.rx + 1.2) {
                let peff, pmul = gfork_ui::tag_react_lookup(gfork_ui::TAG_SONIC, gfork_ui::TAG_WATER);
                if peff == gfork_ui::REACT_SPLASH_WAVE {
                    puddle_boost = pmul;
                    st.reactions_hit += 1;
                    emit_ripple(st, st.px, st.pz, 2.0);
                    gfork_ui::feel_push_sfx(st.feel, gfork_win::SFX_SPLASH, 0.82, 0.0, 1.08);
                    break;
                }
            }
        }
        check_fork_parry(st, puddle_boost, true);
        // Colliding System (#20): HONK + STUCK_FORK -> plucks nearby vibrating stuck forks back into flight!
        let pl_eff, pl_mul = gfork_ui::tag_react_lookup(gfork_ui::TAG_SONIC, gfork_ui::TAG_STUCK_FORK);
        if pl_eff == gfork_ui::REACT_PLUCK_FORK {
            for si in 0..MAX_STUCK {
                if !st.stuck[si].active { continue; }
                let dx = st.stuck[si].x - st.px; let dz = st.stuck[si].z - st.pz;
                if dx * dx + dz * dz < 36.0 {
                    let fx = st.stuck[si].x; let fy = st.stuck[si].y + 0.35; let fz = st.stuck[si].z;
                    st.stuck[si].active = false;
                    let dlen = max(0.01, sqrt(dx * dx + dz * dz));
                    spawn_fork(st, -2, fx, fy, fz, (dx / dlen) * pl_mul, 0.16, (dz / dlen) * pl_mul);
                    st.reactions_hit += 1;
                    gfork_ui::feel_push_sfx(st.feel, gfork_win::SFX_FORK_CLANG, 0.72,
                        gfork_ui::feel_spatial_pan(st.px, st.pz, st.pyaw, fx, fz), 1.35);
                    break;
                }
            }
        }
    } else if st.feel.parry_t > 0.0 {
        check_fork_parry(st, 1.0, false);
    }
    // Colliding System (#8 One Resource Two Uses): running over a reachable stuck fork retrieves it as live ammo!
    if st.ammo < 8 {
        let rt_eff, _ = gfork_ui::tag_react_lookup(gfork_ui::TAG_ACTOR, gfork_ui::TAG_STUCK_FORK);
        if rt_eff == gfork_ui::REACT_RETRIEVE_AMMO {
            for si in 0..MAX_STUCK {
                if !st.stuck[si].active { continue; }
                let dx = st.stuck[si].x - st.px; let dz = st.stuck[si].z - st.pz;
                if dx * dx + dz * dz < 2.56 && abs(st.stuck[si].y - (st.py + 0.6)) < 1.8 {
                    st.stuck[si].active = false;
                    st.ammo += 1;
                    st.reload_t = 0.0;
                    st.reactions_hit += 1;
                    gfork_ui::feel_push_sfx(st.feel, gfork_win::SFX_CHIME, 0.55, 0.0, 1.12);
                    break;
                }
            }
        }
    }
    if (st.tick % 30) == 0 { check_clue_discovery(st); }

    // 4. Pickups (Golden Breadcrumbs, Sky-Plume Shield, Silver Fork Bundle)
    for pi in 0..world::MAX_PICKUPS {
        if st.pickup_cd[pi] > 0.0 {
            st.pickup_cd[pi] = max(0.0, st.pickup_cd[pi] - DT);
        } else {
            let pk = st.pickups[pi];
            let dx = st.px - pk.x; let dy = (st.py + 0.7) - pk.y; let dz = st.pz - pk.z;
            if dx * dx + dy * dy + dz * dz < 2.25 {
                if pk.kind == world::PICKUP_BREAD && st.php < 100.0 {
                    st.php = min(100.0, st.php + 35.0);
                    st.pickup_cd[pi] = 12.0;
                } else if pk.kind == world::PICKUP_PLUME && st.pshield < 100.0 {
                    st.pshield = min(100.0, st.pshield + 35.0);
                    st.pickup_cd[pi] = 14.0;
                } else if pk.kind == world::PICKUP_FORKS && st.ammo < 8 {
                    st.ammo = 8;
                    st.reload_t = 0.0;
                    st.pickup_cd[pi] = 10.0;
                }
            }
        }
    }

    // 5. White & Gray AI Geese (Sinkhorn-`mHC` `TRM-16` Squad Tactics + `Titans`-Lite Live Adaptation!)
    let bot_spd: f32 = 4.6 + st.difficulty * 1.15;
    let bot_cd_base: f32 = if st.difficulty == 0 { 1.65 } else if st.difficulty == 2 { 0.85 } else { 1.20 };
    let p_hspd = sqrt(st.pvx * st.pvx + st.pvz * st.pvz);
    for bi in 0..st.bot_count {
        if !st.bots[bi].alive {
            st.bots[bi].respawn_t -= DT;
            if st.bots[bi].respawn_t <= 0.0 { spawn_bot(st, bi); }
            continue;
        }
        st.bots[bi].wing_flap = max(0.0, st.bots[bi].wing_flap - DT * 2.2);
        st.bots[bi].honk_t    = max(0.0, st.bots[bi].honk_t - DT * 2.4);
        st.bots[bi].hit_flash = max(0.0, st.bots[bi].hit_flash - DT * 4.0);
        st.bots[bi].fire_cd   = max(0.0, st.bots[bi].fire_cd - DT);
        st.bots[bi].step_cd   = max(0.0, st.bots[bi].step_cd - DT);
        st.bots[bi].ai_timer -= DT;
        st.bots[bi].react_cd  = max(0.0, st.bots[bi].react_cd - DT);

        let to_px = st.px - st.bots[bi].x;
        let to_pz = st.pz - st.bots[bi].z;
        let dist = max(0.001, sqrt(to_px * to_px + to_pz * to_pz));
        let dir_x = to_px / dist;
        let dir_z = to_pz / dist;
        st.bots[bi].yaw = atan2(dir_x, -dir_z);

        // Detect nearby incoming player fork for certified reactive HONK_DEFLECT!
        var fork_near: f64 = 0.0;
        for fi in 0..MAX_FORKS {
            if st.forks[fi].active && st.forks[fi].owner < 0 {
                let fdx = st.forks[fi].x - st.bots[bi].x;
                let fdz = st.forks[fi].z - st.bots[bi].z;
                if fdx * fdx + fdz * fdz < 36.0 { fork_near = 1.0; break; }
            }
        }

        let want_react = fork_near > 0.5 && st.bots[bi].react_cd <= 0.0 && st.bots[bi].tactic != ACT_HONK_DEFLECT;
        if st.bots[bi].ai_timer <= 0.0 || want_react {
            st.bots[bi].ai_timer = 0.75 + rand01(st) * 0.95;
            if want_react { st.bots[bi].react_cd = 0.45; }
            let feat = build_bot_features(st, bi, p_hspd, fork_near);
            let act, _, _ = gfork_ml::squad_trm_decide(st.brain, feat, 1.0);
            st.bots[bi].tactic = act as! i32;
            if act == ACT_FLANK_PRESSURE {
                st.bots[bi].strafe_dir = if (bi % 2) == 0 { 1.0 } else { -1.0 };
            } else if act == ACT_LEAP_HIGHGROUND && st.bots[bi].vy == 0.0 {
                st.bots[bi].vy = 7.8;
                st.bots[bi].wing_flap = 1.0;
            } else if act == ACT_HONK_DEFLECT && st.bots[bi].honk_t <= 0.05 {
                st.bots[bi].honk_t = 1.0;
                emit_honk(st, st.bots[bi].x, st.bots[bi].y + 0.95, st.bots[bi].z);
                gfork_ui::feel_push_sfx(st.feel, gfork_win::SFX_HONK, 0.55,
                    gfork_ui::feel_spatial_pan(st.px, st.pz, st.pyaw, st.bots[bi].x, st.bots[bi].z), 1.08);
            } else if act == ACT_KITE_SNIPE {
                st.bots[bi].strafe_dir = -st.bots[bi].strafe_dir;
            }
        }

        let tac = st.bots[bi].tactic;
        var chase: f32 = if dist > 15.0 { 0.85 } else if dist < 6.5 { -0.65 } else { 0.12 };
        var strafe_w: f32 = 0.78;
        if tac == ACT_FLANK_PRESSURE {
            chase = if dist > 9.5 { 0.92 } else { 0.22 };
            strafe_w = 0.95;
        } else if tac == ACT_KITE_SNIPE {
            chase = if dist < 16.0 { -0.78 } else { -0.10 };
            strafe_w = 0.88;
        } else if tac == ACT_HONK_DEFLECT {
            chase = 0.55;
            strafe_w = 0.50;
        }
        let sx = -dir_z * st.bots[bi].strafe_dir;
        let sz =  dir_x * st.bots[bi].strafe_dir;
        let tvx = (dir_x * chase + sx * strafe_w) * bot_spd;
        let tvz = (dir_z * chase + sz * strafe_w) * bot_spd;
        st.bots[bi].vx += (tvx - st.bots[bi].vx) * min(1.0, 9.0 * DT);
        st.bots[bi].vz += (tvz - st.bots[bi].vz) * min(1.0, 9.0 * DT);
        st.bots[bi].vy -= 21.0 * DT;

        let bnx = clamp(st.bots[bi].x + st.bots[bi].vx * DT, -26.0, 27.0);
        let bnz = clamp(st.bots[bi].z + st.bots[bi].vz * DT, -22.0, 22.0);
        if !world::collides_solid(bnx, st.bots[bi].y + 0.5, st.bots[bi].z, 0.45, st.trees[..]) { st.bots[bi].x = bnx; }
        else { st.bots[bi].strafe_dir = -st.bots[bi].strafe_dir; }
        if !world::collides_solid(st.bots[bi].x, st.bots[bi].y + 0.5, bnz, 0.45, st.trees[..]) { st.bots[bi].z = bnz; }
        st.bots[bi].y += st.bots[bi].vy * DT;
        let bgy = world::walkable_y(st.bots[bi].x, st.bots[bi].z, st.bots[bi].y);
        if st.bots[bi].y <= bgy {
            st.bots[bi].y = bgy;
            st.bots[bi].vy = 0.0;
        }
        let bspd = sqrt(st.bots[bi].vx * st.bots[bi].vx + st.bots[bi].vz * st.bots[bi].vz);
        st.bots[bi].gait_phase += bspd * DT * 2.1;
        if bspd > 0.8 && st.bots[bi].step_cd <= 0.0 {
            check_puddle_splash(st, st.bots[bi].x, st.bots[bi].y, st.bots[bi].z, 0.65);
            st.bots[bi].step_cd = 0.35;
        }

        // Readable 0.25 s AI Telegraph Wind-Up (#9) before throwing a big silver fork!
        if st.bots[bi].windup_t > 0.0 {
            st.bots[bi].windup_t -= DT;
            if st.bots[bi].windup_t <= 0.0 && !st.match_over {
                st.bots[bi].windup_t = 0.0;
                st.bots[bi].fire_cd = bot_cd_base + rand01(st) * 0.65;
                st.bots[bi].wing_flap = max(st.bots[bi].wing_flap, 0.65);
                let spread: f32 = if st.difficulty == 0 { 0.14 } else if st.difficulty == 2 { 0.04 } else { 0.08 };
                let jitter_x = (rand01(st) * 2.0 - 1.0) * spread;
                let jitter_y = (rand01(st) * 2.0 - 1.0) * spread * 0.5;
                let aim_y = (st.py + 0.85) - (st.bots[bi].y + 0.88);
                let ad = max(0.001, sqrt(to_px * to_px + aim_y * aim_y + to_pz * to_pz));
                let fdx = to_px / ad + jitter_x;
                let fdy = aim_y / ad + jitter_y;
                let fdz = to_pz / ad;
                let fl = max(0.001, sqrt(fdx * fdx + fdy * fdy + fdz * fdz));
                spawn_fork(st, bi,
                           st.bots[bi].x + (fdx / fl) * 0.85,
                           st.bots[bi].y + 0.92,
                           st.bots[bi].z + (fdz / fl) * 0.85,
                           fdx / fl, fdy / fl, fdz / fl);
            }
        } else if st.bots[bi].fire_cd <= 0.0 && dist < 30.0 && !st.match_over {
            st.bots[bi].windup_t = gfork_ui::WINDUP_MIN_SEC;
            st.bots[bi].wing_flap = max(st.bots[bi].wing_flap, 0.85);
            st.telegraphs += 1;
            gfork_ui::feel_push_sfx(st.feel, gfork_win::SFX_WINDUP, 0.32,
                gfork_ui::feel_spatial_pan(st.px, st.pz, st.pyaw, st.bots[bi].x, st.bots[bi].z), 1.05);
        }
    }

    // 6. Advance Flying Big Silver Forks + Hits + Sticking Twang!
    for fi in 0..MAX_FORKS {
        if !st.forks[fi].active { continue; }
        st.forks[fi].age += DT;
        st.forks[fi].vy -= 6.8 * DT;
        let nx = st.forks[fi].x + st.forks[fi].vx * DT;
        let ny = st.forks[fi].y + st.forks[fi].vy * DT;
        let nz = st.forks[fi].z + st.forks[fi].vz * DT;
        st.forks[fi].x = nx; st.forks[fi].y = ny; st.forks[fi].z = nz;

        if st.forks[fi].age > 3.2 || abs(nx) > 46.0 || abs(nz) > 46.0 {
            st.forks[fi].active = false;
            continue;
        }

        // Check hit against AI geese
        var hit_any = false;
        for bi in 0..st.bot_count {
            if !st.bots[bi].alive || st.forks[fi].owner == bi { continue; }
            let dx = nx - st.bots[bi].x;
            let dy = ny - (st.bots[bi].y + 0.72);
            let dz = nz - st.bots[bi].z;
            if dx * dx + dy * dy * 0.85 + dz * dz < 0.72 {
                st.bots[bi].hp -= 36.0;
                st.bots[bi].hit_flash = 1.0;
                st.bots[bi].wing_flap = 1.0;
                st.bots[bi].vx += st.forks[fi].vx * 0.22;
                st.bots[bi].vy += 3.6;
                st.bots[bi].vz += st.forks[fi].vz * 0.22;
                emit_feathers(st, nx, ny, nz, st.bots[bi].plumage);
                if st.forks[fi].owner < 0 {
                    st.hit_confirm = 1.0;
                    let act_id: i32 = if st.forks[fi].owner == -2 { 2 } else { 1 };
                    let pit = gfork_ui::feel_on_hit(st.feel, act_id, false);
                    gfork_ui::feel_push_sfx(st.feel, gfork_win::SFX_CHIME, 0.72,
                        gfork_ui::feel_spatial_pan(st.px, st.pz, st.pyaw, nx, nz), pit);
                    let fb_feat = build_bot_features(st, bi, p_hspd, 1.0);
                    let reward = if st.bots[bi].hp < 45.0 { ACT_KITE_SNIPE } else { ACT_HONK_DEFLECT };
                    gfork_ml::squad_trm_observe(st.brain, fb_feat, reward);
                }
                if st.bots[bi].hp <= 0.0 {
                    st.bots[bi].alive = false;
                    st.bots[bi].respawn_t = 3.2;
                    emit_feathers(st, st.bots[bi].x, st.bots[bi].y + 0.85, st.bots[bi].z, st.bots[bi].plumage);
                    if st.forks[fi].owner < 0 {
                        st.frags += 1;
                        if st.frags >= MATCH_TARGET && st.scene_id == 0 {
                            st.match_over = true;
                        }
                    }
                }
                st.forks[fi].active = false;
                hit_any = true;
                break;
            }
        }
        if hit_any { continue; }

        // Check hit against player goose (from bot forks)
        if st.forks[fi].owner >= 0 {
            let dx = nx - st.px;
            let dy = ny - (st.py + 0.78);
            let dz = nz - st.pz;
            if dx * dx + dy * dy + dz * dz < 0.62 {
                var dmg: f32 = 16.0 + st.difficulty * 4.0;
                if st.pshield > 0.0 {
                    let abs_s = min(st.pshield, dmg * 0.65);
                    st.pshield -= abs_s;
                    dmg -= abs_s;
                }
                st.php -= dmg;
                st.dmg_flash = 1.0;
                emit_feathers(st, nx, ny, nz, 0);
                // Live Titans-lite feedback: bot's current tactic landed a fork hit -> reinforce!
                let src_bi = st.forks[fi].owner;
                if src_bi >= 0 && src_bi < st.bot_count {
                    let fb_feat = build_bot_features(st, src_bi, p_hspd, 0.0);
                    gfork_ml::squad_trm_observe(st.brain, fb_feat, st.bots[src_bi].tactic);
                }
                if st.php <= 0.0 {
                    st.deaths += 1;
                    st.php = 100.0;
                    st.pshield = 50.0;
                    st.ammo = 8;
                    st.reload_t = 0.0;
                    st.px = -6.8; st.pz = 6.2;
                    st.py = world::walkable_y(st.px, st.pz, 4.0);
                    st.pvx = 0.0; st.pvy = 0.0; st.pvz = 0.0;
                }
                st.forks[fi].active = false;
                continue;
            }
        }

        // Check world impact -> STICK VIBRATING INTO TERRAIN / PAVILION / TREES!
        let fgy = world::walkable_y(nx, nz, ny);
        if ny <= fgy || world::collides_solid(nx, ny, nz, 0.1, st.trees[..]) {
            let vl = max(0.001, sqrt(st.forks[fi].vx * st.forks[fi].vx + st.forks[fi].vy * st.forks[fi].vy + st.forks[fi].vz * st.forks[fi].vz));
            if ny <= world::WATER_Y + 0.08 && world::terrain_h(nx, nz) < world::WATER_Y {
                emit_ripple(st, nx, nz, 1.35);
            } else {
                check_puddle_splash(st, nx, fgy, nz, 1.15);
                emit_stuck_fork(st, nx, max(ny, fgy), nz, st.forks[fi].vx / vl, st.forks[fi].vy / vl, st.forks[fi].vz / vl);
                gfork_ui::feel_push_sfx(st.feel, gfork_win::SFX_FORK_CLANG, 0.62,
                    gfork_ui::feel_spatial_pan(st.px, st.pz, st.pyaw, nx, nz), 0.92);
            }
            st.forks[fi].active = false;
        }
    }

    // 7. Decay stuck fork twangs, feather bursts, water ripples, honk waves
    for i in 0..MAX_STUCK {
        if st.stuck[i].active && st.stuck[i].twang > 0.0 {
            st.stuck[i].twang = max(0.0, st.stuck[i].twang - DT * 1.6);
        }
    }
    for i in 0..MAX_FEATHERS {
        if st.feathers[i].active {
            st.feathers[i].age += DT;
            if st.feathers[i].age > 1.35 { st.feathers[i].active = false; }
        }
    }
    for i in 0..MAX_RIPPLES {
        if st.ripples[i].active {
            st.ripples[i].age += DT;
            if st.ripples[i].age > 2.2 { st.ripples[i].active = false; }
        }
    }
    for i in 0..MAX_HONKS {
        if st.honks[i].active {
            st.honks[i].age += DT;
            if st.honks[i].age > 0.75 { st.honks[i].active = false; }
        }
    }
}

fn push_f32_le(buf: u8[>..]&, v: f32) {
    let clean: f32 = if is_finite(v) { if v == 0.0 { 0.0 } else { v } } else { 0.0 };
    let bits = float_text::f32_to_bits(clean);
    buf.push((bits & 255) as! u8);
    buf.push(((bits >> 8) & 255) as! u8);
    buf.push(((bits >> 16) & 255) as! u8);
    buf.push(((bits >> 24) & 255) as! u8);
}

fn push_u64_le(buf: u8[>..]&, v: u64) {
    for sh in 0..8 { buf.push(((v >> ((sh * 8) as! u64)) & 255) as! u8); }
}

// Deterministic BLAKE3 state digest for 98/2 bit-exact replay verification
fn sim_digest(st: const ForkySim&) -> u64 {
    var b: u8[>..] = [];
    push_f32_le(b, st.px); push_f32_le(b, st.py); push_f32_le(b, st.pz);
    push_f32_le(b, st.pvx); push_f32_le(b, st.pvy); push_f32_le(b, st.pvz);
    push_f32_le(b, st.pyaw); push_f32_le(b, st.ppitch);
    push_f32_le(b, st.php); push_f32_le(b, st.pshield);
    for i in 0..st.bot_count {
        push_f32_le(b, st.bots[i].x);
        push_f32_le(b, st.bots[i].y);
        push_f32_le(b, st.bots[i].z);
        push_f32_le(b, st.bots[i].hp);
    }
    push_u64_le(b, st.rng);
    push_u64_le(b, st.tick as! u64);
    push_u64_le(b, st.brain.decisions as! u64);
    push_u64_le(b, st.brain.fast_w.updates as! u64);
    push_u64_le(b, st.ammo as! u64);
    push_u64_le(b, st.forks_fired as! u64);
    push_u64_le(b, st.forks_stuck as! u64);
    push_u64_le(b, st.honks_cast as! u64);
    push_u64_le(b, st.frags as! u64);
    push_u64_le(b, st.deaths as! u64);
    push_u64_le(b, st.clues_found);
    push_u64_le(b, st.feel.perfect_parries as! u64);
    push_u64_le(b, st.reactions_hit as! u64);
    for i in 0..32 { push_f32_le(b, st.brain.fast_w.dw[i] as! f32); }
    let h = blake3::hash(b[..]);
    var out: u64 = 0;
    for i in 0..8 { out |= (h[i] as u64) << ((i * 8) as! u64); }
    return out;
}

// Shared `gfork_ui::ReplayTape` & `15 Hz` `GhostTrack` parity (`FKGR` magic, 3/3 playable pilots!)
const FORKY_TAPE_M0: u8 = 'F';
const FORKY_TAPE_M1: u8 = 'K';
const FORKY_TAPE_M2: u8 = 'G';
const FORKY_TAPE_M3: u8 = 'R';

fn forky_tape_begin(tape: gfork_ui::ReplayTape&, seed: u64, scene_id: i32, diff: i32, bots: i32) {
    gfork_ui::tape_begin(tape, FORKY_TAPE_M0, FORKY_TAPE_M1, FORKY_TAPE_M2, FORKY_TAPE_M3, seed,
                         scene_id as! u32, diff as! u32, bots as! u32, 0);
}

pure fn forky_unpack_tick(tk: const gfork_ui::TapeTick&) -> PlayerInput = PlayerInput {
    fwd:     gfork_ui::tape_dequant_f32(tk.fwd_q),
    strafe:  gfork_ui::tape_dequant_f32(tk.strafe_q),
    yaw_d:   gfork_ui::tape_dequant_f32(tk.yaw_q),
    pitch_d: gfork_ui::tape_dequant_f32(tk.pitch_q),
    jump:    (tk.flags & 1) != 0,
    fire:    (tk.flags & 2) != 0,
    honk:    (tk.flags & 4) != 0,
    reload:  (tk.flags & 8) != 0,
};

fn forky_record_input(tape: gfork_ui::ReplayTape&, inp: const PlayerInput&) -> PlayerInput {
    var fl: u32 = 0;
    if inp.jump   { fl |= 1; }
    if inp.fire   { fl |= 2; }
    if inp.honk   { fl |= 4; }
    if inp.reload { fl |= 8; }
    let tk = gfork_ui::tape_push(tape, inp.fwd, inp.strafe, inp.yaw_d, inp.pitch_d, fl);
    return forky_unpack_tick(tk);
}

fn forky_bake_ghost(tape: const gfork_ui::ReplayTape&, gt: gfork_ui::GhostTrack&) {
    gfork_ui::ghost_clear(gt);
    if tape.ticks.len <= 0 { return; }
    var gst = ForkySim {};
    sim_init(gst, tape.seed, tape.meta0 as! i32, tape.meta1 as! i32, tape.meta2 as! i32);
    for i in 0..tape.ticks.len {
        gfork_ui::ghost_record_sample(gt, gst.tick, gst.px, gst.py, gst.pz, gst.pyaw, 0, gst.frags);
        let uin = forky_unpack_tick(tape.ticks[i]);
        sim_step(gst, uin);
    }
    gfork_ui::ghost_record_sample(gt, gst.tick, gst.px, gst.py, gst.pz, gst.pyaw, 0, gst.frags);
}
