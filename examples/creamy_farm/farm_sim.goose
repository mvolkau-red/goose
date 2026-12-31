// CREAMY FARM: 120 Hz Deterministic Sculpted Barnyard Arena Simulation (`examples/creamy_farm/farm_sim.goose`)
// Zero heap allocations per tick, bit-exact BLAKE3 deterministic replay parity across all 4 sculpted farm heroes:
//   [1] White Goose   — Big 4-Tine Silver Fork (sticks + mint paint dab) + Honk Deflect Shockwave + Flutter Jump
//   [2] Barn Rooster  — 5-Pellet Butter-Popcorn Scatter + Dawn Crow Speed/Fire Surge + High Hop
//   [3] Pastel Pig    — Clay-Carving Berry-Cream Pie Mortar (`CLAY_OP_SUB` crater!) + Whipped-Cream Mound (`CLAY_OP_UNION`!)
//   [4] Fluffy Sheep  — Bouncing Wool-Roll Bowling Ball (ricochets + bowls rivals!) + Fluff-Hop Slam
// AI Squad Brain dogfoods shared `gfork_ml::SquadTrmBrain` (Sinkhorn-mHC TRM-16 + TitansFastWeight `tau_f=1.2`)!
namespace farm_sim;

import std, math, blake3, gfork_ml;
import gfork_gfx from "../../packages/gfork_gfx";
import gfork_ui from "../../packages/gfork_ui";
import gfork_win from "../../packages/gfork_win";
import farm_world;

const DT:            f32 = 1.0 / 120.0;
const HERO_GOOSE:    i32 = 0;
const HERO_ROOSTER:  i32 = 1;
const HERO_PIG:      i32 = 2;
const HERO_SHEEP:    i32 = 3;

const PROJ_FORK:     i32 = 0;
const PROJ_POPCORN:  i32 = 1;
const PROJ_PIE:      i32 = 2;
const PROJ_WOOL:     i32 = 3;

const MAX_ACTORS:    i64 = 4;  // Slot 0 = Player, Slots 1..3 = 3 AI rivals (all 4 species always in the barnyard!)
const MAX_PROJS:     i64 = 10;
const MAX_TART:      i64 = 2;
const MAX_STAMPS_Q:  i64 = 16;
const MATCH_TARGET:  i32 = 10;

// GPU entity kind tag for HP pickup (actors use 0..3, projectiles use 4 + proj.kind)
const ENT_TART:      f32 = 8.0;

struct FarmInput {
    fwd:       f32  = 0.0,
    strafe:    f32  = 0.0,
    yaw_d:     f32  = 0.0,
    pitch_d:   f32  = 0.0,
    jump:      bool = false,
    fire:      bool = false,
    special:   bool = false,
    swap_hero: i32  = -1, // 0..3 to live-swap player species
}

struct FarmActor {
    alive:      bool = true,
    species:    i32  = 0,    // 0=Goose, 1=Rooster, 2=Pig, 3=Sheep
    x:          f32  = 0.0,
    y:          f32  = 1.0,
    z:          f32  = 0.0,
    vx:         f32  = 0.0,
    vy:         f32  = 0.0,
    vz:         f32  = 0.0,
    yaw:        f32  = 0.0,
    pitch:      f32  = 0.0,
    hp:         f32  = 100.0,
    max_hp:     f32  = 100.0,
    fire_cd:    f32  = 0.0,
    spec_cd:    f32  = 0.0,
    surge_t:    f32  = 0.0,  // Rooster Dawn Crow speed & rapid-fire boost
    hit_flash:  f32  = 0.0,
    anim_ph:    f32  = 0.0,
    respawn_t:  f32  = 0.0,
    grounded:   bool = true,
    flutter_ok: bool = true, // Goose double-wing flutter jump
    squash:     f32  = 0.0,  // Volume-preserving gelatinous squash/stretch (`<0` landing squish, `>0` launch stretch)
    squash_v:   f32  = 0.0,  // Damped harmonic bounce velocity
    ai_timer:   f32  = 0.0,
    tactic:     i32  = 0,    // 0=FLANK, 1=HIGHGROUND, 2=SPECIAL_PRESSURE, 3=KITE
}

struct FarmProj {
    active:  bool = false,
    kind:    i32  = 0,
    owner:   i32  = 0,
    x:       f32  = 0.0,
    y:       f32  = 0.0,
    z:       f32  = 0.0,
    vx:      f32  = 0.0,
    vy:      f32  = 0.0,
    vz:      f32  = 0.0,
    age:     f32  = 0.0,
    bounces: i32  = 0,
}

struct TartPickup {
    active:    bool = true,
    x:         f32  = 0.0,
    y:         f32  = 0.6,
    z:         f32  = 0.0,
    respawn_t: f32  = 0.0,
}

struct StampEvent {
    prim:  u32 = 0,
    op:    u32 = 0,
    cx:    f32 = 0.0,
    cy:    f32 = 0.0,
    cz:    f32 = 0.0,
    rx:    f32 = 1.0,
    ry:    f32 = 1.0,
    rz:    f32 = 1.0,
    k_sm:  f32 = 0.4,
    mat16: u32 = 0,
}

struct FarmSim {
    tick:          i64                     = 0,
    sim_time:      f32                     = 0.0,
    rng:           u64                     = 54321,
    third_person:  bool                    = true,
    match_over:    bool                    = false,
    player_kos:    i32                     = 0,
    rival_kos:     i32                     = 0,
    shots_fired:   i32                     = 0,
    specials_used: i32                     = 0,
    craters_made:  i32                     = 0,
    mounds_made:   i32                     = 0,
    paints_made:   i32                     = 0,
    sfx_last:      i32                     = 0,
    sfx_seq:       i64                     = 0,
    actors:        FarmActor[4]            = [FarmActor {}; 4],
    projs:         FarmProj[10]            = [FarmProj {}; 10],
    tarts:         TartPickup[2]           = [TartPickup {}; 2],
    stamp_q:        StampEvent[16]          = [StampEvent {}; 16],
    stamp_n:        i64                     = 0,
    vol_dirty_full: bool                    = false, // Set on stamp_q overflow so GPU re-syncs full `vol` (0 desync!)
    mip_dirty:      bool                    = true,  // Dirty-only `mip12` rebuild flag (`0.000 ms/frame` steady-state!)
    cam_bounce_y:   f32                     = 0.0,   // Physical landing camera cushion offset
    cam_bounce_v:   f32                     = 0.0,
    brain:          gfork_ml::SquadTrmBrain = gfork_ml::SquadTrmBrain {},
}

fn hero_bounce_e(sp: i32) -> f32 =
    if sp == HERO_SHEEP { 0.42 } else if sp == HERO_PIG { 0.30 } else if sp == HERO_GOOSE { 0.24 } else { 0.22 };

fn hero_max_hp(sp: i32) -> f32 =
    if sp == HERO_PIG { 130.0 } else if sp == HERO_SHEEP { 120.0 } else if sp == HERO_GOOSE { 100.0 } else { 90.0 };

fn hero_speed(sp: i32) -> f32 =
    if sp == HERO_ROOSTER { 7.6 } else if sp == HERO_GOOSE { 6.6 } else if sp == HERO_SHEEP { 6.2 } else { 5.7 };

fn hero_name(sp: i32) -> const u8[:] =
    if sp == HERO_GOOSE { "GOOSE (SILVER FORK)" }
    else if sp == HERO_ROOSTER { "ROOSTER (POPCORN)" }
    else if sp == HERO_PIG { "PIG (PIE MORTAR)" }
    else { "SHEEP (WOOL ROLL)" };

fn next_rng(st: FarmSim&) -> f32 {
    var x = st.rng;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    if x == 0 { x = 0x9E3779B97F4A7C15; }
    st.rng = x;
    return ((x >> 40) * (1.0 / 16777216.0)) as! f32;
}

fn emit_sfx(st: FarmSim&, kind: i32) {
    st.sfx_last = kind;
    st.sfx_seq += 1;
}

// Queue a live clay deformation AND immediately apply it to CPU `vol` so CPU physics & GPU visuals stay 100% locked!
fn apply_live_stamp(st: FarmSim&, vol: u32[:], prim: u32, op: u32,
                    cx: f32, cy: f32, cz: f32, rx: f32, ry: f32, rz: f32, k_sm: f32, mat16: u32) {
    gfork_gfx::clay_stamp_cpu(vol, prim, op, cx, cy, cz, rx, ry, rz, k_sm, mat16);
    if op == gfork_gfx::CLAY_OP_SUB { st.craters_made += 1; }
    else if op == gfork_gfx::CLAY_OP_UNION { st.mounds_made += 1; }
    else { st.paints_made += 1; }
    st.mip_dirty = true;
    if st.stamp_n < MAX_STAMPS_Q {
        st.stamp_q[st.stamp_n] = StampEvent {
            prim: prim, op: op, cx: cx, cy: cy, cz: cz, rx: rx, ry: ry, rz: rz, k_sm: k_sm, mat16: mat16,
        };
        st.stamp_n += 1;
    } else {
        st.vol_dirty_full = true;
    }
}

fn init_farm_brain(br: gfork_ml::SquadTrmBrain&, seed: u64) {
    gfork_ml::squad_trm_init(br, seed ^ 0xFA12B01D1234, 0.42, -0.30, 0.22);
    br.w_in[0]  =  1.25; br.w_in[2]   = -0.90;
    br.w_in[33] =  1.15; br.w_in[36]  =  1.10;
    br.w_in[64] = -1.20; br.w_in[67]  =  1.45;
    br.w_in[97] = -1.35; br.w_in[100] =  0.90;
}

fn spawn_actor(vol: const u32[:], a: FarmActor&, slot: i64, sp: i32) {
    let sx: f32 = if slot == 0 { -0.8 } else if slot == 1 { -4.2 } else if slot == 2 { 3.6 } else { 0.8 };
    let sz: f32 = if slot == 0 {  5.2 } else if slot == 1 { -1.8 } else if slot == 2 { -2.4 } else { 1.4 };
    let gy = gfork_gfx::clay_ground_y_cpu(vol, sx, sz, 1.0);
    let mhp = hero_max_hp(sp);
    a.alive = true; a.species = sp;
    a.x = sx; a.y = gy + 0.05; a.z = sz;
    a.vx = 0.0; a.vy = 0.0; a.vz = 0.0;
    a.yaw = if slot == 0 { 0.0 } else if slot == 1 { 2.5 } else if slot == 2 { -2.4 } else { 3.14 };
    a.pitch = 0.0; a.hp = mhp; a.max_hp = mhp;
    a.fire_cd = 0.35; a.spec_cd = 0.5; a.surge_t = 0.0; a.hit_flash = 0.0;
    a.respawn_t = 0.0; a.grounded = true; a.flutter_ok = true;
    a.squash = 0.0; a.squash_v = 0.0; a.anim_ph = 0.0; a.tactic = 0; a.ai_timer = 0.1 * (slot + 1);
}

// Reassign player to `new_sp` and distribute the other 3 species across AI slots 1..3 so all 4 are always present!
fn swap_player_species(st: FarmSim&, new_sp: i32) {
    let sp = clamp(new_sp as i64, 0, 3) as! i32;
    if st.actors[0].species == sp { return; }
    let frac = st.actors[0].hp / gfork_gfx::f_max(1.0, st.actors[0].max_hp);
    st.actors[0].species = sp;
    st.actors[0].max_hp = hero_max_hp(sp);
    st.actors[0].hp = if st.actors[0].alive { gfork_gfx::f_max(1.0, st.actors[0].max_hp * frac) } else { 0.0 };
    var slot: i64 = 1;
    for cand in 0..4 {
        if cand != sp && slot < MAX_ACTORS {
            st.actors[slot].species = cand as! i32;
            st.actors[slot].max_hp = hero_max_hp(cand as! i32);
            st.actors[slot].hp = gfork_gfx::f_min(st.actors[slot].hp, st.actors[slot].max_hp);
            slot += 1;
        }
    }
}

fn sim_init(st: FarmSim&, vol: u32[:], seed: u64) {
    farm_world::build_farm_clay(vol);
    st.tick = 0; st.sim_time = 0.0; st.rng = if seed == 0 { 54321 } else { seed };
    st.match_over = false; st.player_kos = 0; st.rival_kos = 0;
    st.shots_fired = 0; st.specials_used = 0;
    st.craters_made = 0; st.mounds_made = 0; st.paints_made = 0;
    st.stamp_n = 0; st.vol_dirty_full = false; st.mip_dirty = true; st.sfx_last = 0; st.sfx_seq = 0;
    st.cam_bounce_y = 0.0; st.cam_bounce_v = 0.0;
    init_farm_brain(st.brain, seed);
    for i in 0..MAX_ACTORS { spawn_actor(vol, st.actors[i], i, i as! i32); }
    for i in 0..MAX_PROJS { st.projs[i] = FarmProj {}; }
    let ty0 = gfork_gfx::clay_ground_y_cpu(vol, -3.8, 2.2, 1.0);
    let ty1 = gfork_gfx::clay_ground_y_cpu(vol,  4.0, -3.8, 1.0);
    st.tarts[0] = TartPickup { active: true, x: -3.8, y: ty0 + 0.55, z:  2.2, respawn_t: 0.0 };
    st.tarts[1] = TartPickup { active: true, x:  4.0, y: ty1 + 0.55, z: -3.8, respawn_t: 0.0 };
}

fn spawn_proj(st: FarmSim&, kind: i32, owner: i32, x: f32, y: f32, z: f32, vx: f32, vy: f32, vz: f32) {
    var evict: i64 = 0;
    var max_age: f32 = -1.0;
    for i in 0..MAX_PROJS {
        if !st.projs[i].active {
            st.projs[i] = FarmProj { active: true, kind: kind, owner: owner, x: x, y: y, z: z, vx: vx, vy: vy, vz: vz, age: 0.0, bounces: 0 };
            return;
        }
        if st.projs[i].age > max_age { max_age = st.projs[i].age; evict = i; }
    }
    st.projs[evict] = FarmProj { active: true, kind: kind, owner: owner, x: x, y: y, z: z, vx: vx, vy: vy, vz: vz, age: 0.0, bounces: 0 };
}

fn fire_weapon(st: FarmSim&, idx: i64) {
    let sp = st.actors[idx].species;
    let yaw = st.actors[idx].yaw;
    let pit = st.actors[idx].pitch;
    let cp = cos(pit);
    let fx: f32 = sin(yaw) * cp;
    let fy: f32 = sin(pit);
    let fz: f32 = -cos(yaw) * cp;
    let ox: f32 = st.actors[idx].x + fx * 0.85;
    let oy: f32 = st.actors[idx].y + 0.92;
    let oz: f32 = st.actors[idx].z + fz * 0.85;
    let rate_mul: f32 = if st.actors[idx].surge_t > 0.0 { 0.58 } else { 1.0 };
    st.shots_fired += 1;

    if sp == HERO_GOOSE {
        // Big 4-Tine Silver Fork: crisp fast horizontal dart!
        spawn_proj(st, PROJ_FORK, idx as! i32, ox, oy, oz, fx * 22.0, fy * 16.0 + 1.4, fz * 22.0);
        st.actors[idx].fire_cd = 0.42 * rate_mul;
        emit_sfx(st, gfork_win::SFX_FORK_CLANG);
    } else if sp == HERO_ROOSTER {
        // 5-Pellet Golden Butter-Popcorn Scatter!
        for k in 0..5 {
            let spread: f32 = (k - 2) * 0.095;
            let sy: f32 = sin(yaw + spread) * cp;
            let sz: f32 = -cos(yaw + spread) * cp;
            spawn_proj(st, PROJ_POPCORN, idx as! i32, ox, oy, oz, sy * 19.5, fy * 14.0 + 1.6 + (k & 1) * 0.4, sz * 19.5);
        }
        st.actors[idx].fire_cd = 0.52 * rate_mul;
        emit_sfx(st, gfork_win::SFX_CROW);
    } else if sp == HERO_PIG {
        // Berry-Cream Pie Mortar (parabolic clay-carving splat!)
        spawn_proj(st, PROJ_PIE, idx as! i32, ox, oy + 0.15, oz, fx * 13.5, fy * 9.0 + 6.4, fz * 13.5);
        st.actors[idx].fire_cd = 0.72 * rate_mul;
        emit_sfx(st, gfork_win::SFX_PIE_SPLAT);
    } else {
        // Fluffy Sheep Wool-Roll Bowling Ball (fast bouncing ricochet!)
        spawn_proj(st, PROJ_WOOL, idx as! i32, ox, oy - 0.25, oz, fx * 15.5, 2.2, fz * 15.5);
        st.actors[idx].fire_cd = 0.62 * rate_mul;
        emit_sfx(st, gfork_win::SFX_WOOL_BOING);
    }
}

fn use_special(st: FarmSim&, vol: u32[:], idx: i64) {
    let sp = st.actors[idx].species;
    st.specials_used += 1;
    let ax = st.actors[idx].x; let ay = st.actors[idx].y; let az = st.actors[idx].z;
    let yaw = st.actors[idx].yaw;

    if sp == HERO_GOOSE {
        // Honk Shockwave: deflects nearby projectiles + pushes rivals back!
        st.actors[idx].spec_cd = 2.2;
        emit_sfx(st, gfork_win::SFX_HONK);
        for pi in 0..MAX_PROJS {
            if st.projs[pi].active && st.projs[pi].owner != (idx as! i32) {
                let dx = st.projs[pi].x - ax; let dz = st.projs[pi].z - az;
                if dx * dx + dz * dz < 22.0 {
                    st.projs[pi].owner = idx as! i32;
                    st.projs[pi].vx = -st.projs[pi].vx * 1.15;
                    st.projs[pi].vz = -st.projs[pi].vz * 1.15;
                    st.projs[pi].vy = gfork_gfx::f_max(2.5, st.projs[pi].vy);
                }
            }
        }
        for oi in 0..MAX_ACTORS {
            if oi != idx && st.actors[oi].alive {
                let dx = st.actors[oi].x - ax; let dz = st.actors[oi].z - az;
                let d2 = dx * dx + dz * dz;
                if d2 < 24.0 && d2 > 0.01 {
                    let inv = 1.0 / sqrt(d2);
                    st.actors[oi].vx += dx * inv * 9.5; st.actors[oi].vz += dz * inv * 9.5; st.actors[oi].vy += 4.5;
                }
            }
        }
    } else if sp == HERO_ROOSTER {
        // Dawn Crow Surge: 2.5 s rapid-fire + zoom speed!
        st.actors[idx].surge_t = 2.5;
        st.actors[idx].spec_cd = 4.2;
        st.actors[idx].vy = gfork_gfx::f_max(st.actors[idx].vy, 4.8);
        emit_sfx(st, gfork_win::SFX_CROW);
    } else if sp == HERO_PIG {
        // Whipped-Cream Mound: stamps a REAL permanent climbable glossy vanilla-cream cover mound into clay!
        let mx = gfork_gfx::f_clamp(ax + sin(yaw) * 2.8, -11.5, 11.5);
        let mz = gfork_gfx::f_clamp(az - cos(yaw) * 2.8, -11.5, 11.5);
        let my = gfork_gfx::clay_ground_y_cpu(vol, mx, mz, ay);
        apply_live_stamp(st, vol, gfork_gfx::CLAY_PRIM_ELLIPSOID, gfork_gfx::CLAY_OP_UNION,
                         mx, my + 0.55, mz, 1.65, 1.35, 1.65, 0.55, farm_world::mat_whipped());
        st.actors[idx].spec_cd = 3.0;
        emit_sfx(st, gfork_win::SFX_PIE_SPLAT);
    } else {
        // Fluffy Sheep Fluff-Hop Slam: springy mega-bounce + radial boing knockback!
        st.actors[idx].vy = 9.2;
        st.actors[idx].grounded = false;
        st.actors[idx].squash_v += 9.0;
        st.actors[idx].spec_cd = 2.6;
        emit_sfx(st, gfork_win::SFX_WOOL_BOING);
        for oi in 0..MAX_ACTORS {
            if oi != idx && st.actors[oi].alive {
                let dx = st.actors[oi].x - ax; let dz = st.actors[oi].z - az;
                let d2 = dx * dx + dz * dz;
                if d2 < 20.0 && d2 > 0.01 {
                    let inv = 1.0 / sqrt(d2);
                    st.actors[oi].vx += dx * inv * 10.5; st.actors[oi].vz += dz * inv * 10.5; st.actors[oi].vy += 5.5;
                }
            }
        }
    }
}

pure fn actor_tactic_feat(st: const FarmSim&, actor_i: i64, tgt_i: i64, dist: f32) -> f64[8] = [
    clamp(dist / 16.0, 0.0, 1.5),
    st.actors[actor_i].hp / gfork_gfx::f_max(1.0, st.actors[actor_i].max_hp),
    clamp((st.actors[tgt_i].y - st.actors[actor_i].y) * 0.4, -1.0, 1.0),
    if st.actors[actor_i].spec_cd <= 0.01 { 1.0 } else { 0.0 },
    st.actors[actor_i].species * 0.33,
    if st.actors[actor_i].grounded { 0.0 } else { 1.0 },
    if (actor_i & 1) == 0 { 0.7 } else { -0.7 },
    0.65,
];

fn damage_actor(st: FarmSim&, target: i64, attacker: i32, dmg: f32, kx: f32, kz: f32) {
    if !st.actors[target].alive { return; }
    st.actors[target].hp -= dmg;
    st.actors[target].hit_flash = 0.28;
    st.actors[target].vx += kx;
    st.actors[target].vz += kz;
    st.actors[target].vy += 2.6;
    st.actors[target].squash_v -= 5.0;
    if st.actors[target].hp <= 0.0 {
        st.actors[target].alive = false;
        st.actors[target].hp = 0.0;
        st.actors[target].respawn_t = 2.4;
        if !st.match_over {
            if attacker == 0 && target != 0 { st.player_kos += 1; }
            else if target == 0 { st.rival_kos += 1; }
            if st.player_kos >= MATCH_TARGET || st.rival_kos >= MATCH_TARGET { st.match_over = true; }
        }
        // Only reinforce AI squad tactics on rival KOs (never self-KO or human slot 0!)
        let att_i = clamp(attacker as i64, 0, MAX_ACTORS - 1);
        if att_i > 0 && att_i != target {
            let dx = st.actors[target].x - st.actors[att_i].x;
            let dz = st.actors[target].z - st.actors[att_i].z;
            let fx = actor_tactic_feat(st, att_i, target, sqrt(dx * dx + dz * dz));
            gfork_ml::squad_trm_observe(st.brain, fx, clamp(st.actors[att_i].tactic as i64, 0, 3));
        }
    }
}

fn step_ai(st: FarmSim&, vol: u32[:], idx: i64) {
    if !st.actors[idx].alive { return; }
    let ax = st.actors[idx].x; let ay = st.actors[idx].y; let az = st.actors[idx].z;
    // Target nearest alive rival (biases toward player when close!)
    var tgt: i64 = 0;
    var best_d2: f32 = 1.0e9;
    for oi in 0..MAX_ACTORS {
        if oi != idx && st.actors[oi].alive {
            let dx = st.actors[oi].x - ax; let dz = st.actors[oi].z - az;
            let d2 = dx * dx + dz * dz * (if oi == 0 { 0.80 } else { 1.0 });
            if d2 < best_d2 { best_d2 = d2; tgt = oi; }
        }
    }
    if best_d2 > 1.0e8 { return; }
    let dx = st.actors[tgt].x - ax;
    let dz = st.actors[tgt].z - az;
    let dist = gfork_gfx::f_max(0.1, sqrt(dx * dx + dz * dz));
    let aim_yaw = gfork_gfx::f_atan2(dx, -dz);
    st.actors[idx].yaw = aim_yaw;
    st.actors[idx].pitch = gfork_gfx::f_clamp((st.actors[tgt].y - ay) / gfork_gfx::f_max(2.0, dist), -0.35, 0.35);

    st.actors[idx].ai_timer -= DT;
    if st.actors[idx].ai_timer <= 0.0 {
        st.actors[idx].ai_timer = 0.32;
        let feat = actor_tactic_feat(st, idx, tgt, dist);
        let pick, _, _ = gfork_ml::squad_trm_decide(st.brain, feat, 0.30);
        st.actors[idx].tactic = pick as! i32;
    }

    let spd = hero_speed(st.actors[idx].species) * (if st.actors[idx].surge_t > 0.0 { 1.38 } else { 0.88 });
    let flank_s: f32 = if (idx & 1) == 0 { 1.0 } else { -1.0 };
    var fwd_m: f32 = if dist > 7.0 { 0.9 } else if dist < 3.8 { -0.6 } else { 0.15 };
    let str_m: f32 = flank_s * 0.75;
    if st.actors[idx].tactic == 3 && st.actors[idx].hp < 45.0 { fwd_m = -0.85; }
    let sy = sin(aim_yaw); let cy = cos(aim_yaw);
    st.actors[idx].vx = gfork_gfx::f_mix(st.actors[idx].vx, (sy * fwd_m + cy * str_m) * spd, 0.12);
    st.actors[idx].vz = gfork_gfx::f_mix(st.actors[idx].vz, (-cy * fwd_m + sy * str_m) * spd, 0.12);
    if st.actors[idx].grounded && (st.actors[idx].tactic == 1 || next_rng(st) < 0.008) {
        st.actors[idx].vy = if st.actors[idx].species == HERO_ROOSTER { 8.4 } else { 6.8 };
        st.actors[idx].grounded = false;
        st.actors[idx].squash_v += 7.2;
    }
    if st.actors[idx].fire_cd <= 0.0 && dist < 16.5 { fire_weapon(st, idx); }
    if st.actors[idx].spec_cd <= 0.0 && dist < 9.5 && (st.actors[idx].tactic == 2 || st.actors[idx].species == HERO_PIG) {
        use_special(st, vol, idx);
    }
}

fn sim_step(st: FarmSim&, vol: u32[:], inp: const FarmInput&) {
    st.tick += 1;
    st.sim_time += DT;
    if inp.swap_hero >= 0 && inp.swap_hero <= 3 { swap_player_species(st, inp.swap_hero); }

    // 1. Player movement & actions
    if st.actors[0].alive {
        st.actors[0].yaw += inp.yaw_d;
        st.actors[0].pitch = gfork_gfx::f_clamp(st.actors[0].pitch + inp.pitch_d, -0.75, 0.65);
        let spd = hero_speed(st.actors[0].species) * (if st.actors[0].surge_t > 0.0 { 1.42 } else { 1.0 });
        let sy = sin(st.actors[0].yaw); let cy = cos(st.actors[0].yaw);
        let tvx: f32 = (sy * inp.fwd + cy * inp.strafe) * spd;
        let tvz: f32 = (-cy * inp.fwd + sy * inp.strafe) * spd;
        st.actors[0].vx = gfork_gfx::f_mix(st.actors[0].vx, tvx, 0.22);
        st.actors[0].vz = gfork_gfx::f_mix(st.actors[0].vz, tvz, 0.22);
        if inp.jump {
            if st.actors[0].grounded {
                st.actors[0].vy = if st.actors[0].species == HERO_ROOSTER { 8.8 } else { 7.2 };
                st.actors[0].grounded = false;
                st.actors[0].squash_v += 7.5;
            } else if st.actors[0].species == HERO_GOOSE && st.actors[0].flutter_ok && st.actors[0].vy < 2.2 {
                st.actors[0].vy = 6.2;
                st.actors[0].flutter_ok = false;
                st.actors[0].squash_v += 5.5;
            }
        }
        if inp.fire && st.actors[0].fire_cd <= 0.0 { fire_weapon(st, 0); }
        if inp.special && st.actors[0].spec_cd <= 0.0 { use_special(st, vol, 0); }
    }

    // 2. AI rivals
    for i in 1..MAX_ACTORS { step_ai(st, vol, i); }

    // 3. Integrate all 4 actors against live sculpted clay `vol`!
    for i in 0..MAX_ACTORS {
        if !st.actors[i].alive {
            st.actors[i].respawn_t -= DT;
            if st.actors[i].respawn_t <= 0.0 { spawn_actor(vol, st.actors[i], i, st.actors[i].species); }
            continue;
        }
        st.actors[i].fire_cd   = gfork_gfx::f_max(0.0, st.actors[i].fire_cd - DT);
        st.actors[i].spec_cd   = gfork_gfx::f_max(0.0, st.actors[i].spec_cd - DT);
        st.actors[i].surge_t   = gfork_gfx::f_max(0.0, st.actors[i].surge_t - DT);
        st.actors[i].hit_flash = gfork_gfx::f_max(0.0, st.actors[i].hit_flash - DT);

        let prev_vy = st.actors[i].vy;
        let was_ground = st.actors[i].grounded;
        st.actors[i].vy -= 18.5 * DT;
        let nx = gfork_gfx::f_clamp(st.actors[i].x + st.actors[i].vx * DT, -12.0, 12.0);
        let nz = gfork_gfx::f_clamp(st.actors[i].z + st.actors[i].vz * DT, -12.0, 12.0);
        let ny = st.actors[i].y + st.actors[i].vy * DT;
        // Prevent walking straight inside solid barn/silo walls while allowing climbing gentle mounds!
        let wall_d = gfork_gfx::clay_sample_sdf_cpu(vol, nx, ny + 0.85, nz);
        if wall_d > 0.12 {
            st.actors[i].x = nx; st.actors[i].z = nz;
        } else {
            st.actors[i].vx *= -0.35; st.actors[i].vz *= -0.35;
        }
        let gy = gfork_gfx::clay_ground_y_cpu(vol, st.actors[i].x, st.actors[i].z, st.actors[i].y);
        if ny <= gy + 0.04 {
            st.actors[i].y = gy + 0.04;
            let impact = -prev_vy;
            if !was_ground && impact > 1.8 {
                // Physical gelatinous landing squash impulse + camera cushion + elastic rebound hop on high drops!
                st.actors[i].squash_v -= gfork_gfx::f_clamp(impact * 1.45, 2.2, 11.5);
                if i == 0 { st.cam_bounce_v -= gfork_gfx::f_clamp(impact * 0.42, 0.5, 3.8); }
                if impact > 4.5 && farm_world::in_pond_xz(st.actors[i].x, st.actors[i].z) {
                    emit_sfx(st, gfork_win::SFX_SPLASH);
                } else if impact > 5.8 && st.actors[i].species == HERO_SHEEP {
                    emit_sfx(st, gfork_win::SFX_WOOL_BOING);
                }
                let reb = impact * hero_bounce_e(st.actors[i].species);
                if impact > 4.2 && reb >= 1.35 {
                    st.actors[i].vy = reb;
                    st.actors[i].grounded = false;
                } else {
                    st.actors[i].vy = 0.0;
                    st.actors[i].grounded = true;
                    st.actors[i].flutter_ok = true;
                }
            } else {
                st.actors[i].vy = 0.0;
                st.actors[i].grounded = true;
                st.actors[i].flutter_ok = true;
            }
        } else {
            st.actors[i].y = ny;
            st.actors[i].grounded = false;
        }
        // Underdamped gelatinous squash-and-stretch harmonic spring (`k=140, c=10.5` -> 2-3 juicy wobbles!)
        let sq_tgt: f32 = if !st.actors[i].grounded { gfork_gfx::f_clamp(st.actors[i].vy * 0.018, -0.10, 0.16) } else { 0.0 };
        let sq_acc: f32 = (sq_tgt - st.actors[i].squash) * 140.0 - st.actors[i].squash_v * 10.5;
        st.actors[i].squash_v = gfork_gfx::f_clamp(st.actors[i].squash_v + sq_acc * DT, -16.0, 16.0);
        st.actors[i].squash   = gfork_gfx::f_clamp(st.actors[i].squash + st.actors[i].squash_v * DT, -0.32, 0.30);
        let hspd = sqrt(st.actors[i].vx * st.actors[i].vx + st.actors[i].vz * st.actors[i].vz);
        st.actors[i].anim_ph += DT * (2.5 + hspd * 1.45);
    }
    let cb_acc: f32 = -st.cam_bounce_y * 95.0 - st.cam_bounce_v * 12.0;
    st.cam_bounce_v = gfork_gfx::f_clamp(st.cam_bounce_v + cb_acc * DT, -6.0, 6.0);
    st.cam_bounce_y = gfork_gfx::f_clamp(st.cam_bounce_y + st.cam_bounce_v * DT, -0.38, 0.20);

    // 4. Integrate projectiles & live clay craters/paint splats!
    for pi in 0..MAX_PROJS {
        if !st.projs[pi].active { continue; }
        st.projs[pi].age += DT;
        if st.projs[pi].age > 2.6 { st.projs[pi].active = false; continue; }
        let k = st.projs[pi].kind;
        let grav: f32 = if k == PROJ_PIE { 14.5 } else if k == PROJ_WOOL { 16.0 } else { 5.2 };
        st.projs[pi].vy -= grav * DT;
        st.projs[pi].x += st.projs[pi].vx * DT;
        st.projs[pi].y += st.projs[pi].vy * DT;
        st.projs[pi].z += st.projs[pi].vz * DT;
        let px = st.projs[pi].x; let py = st.projs[pi].y; let pz = st.projs[pi].z;
        if gfork_gfx::f_abs(px) > 15.0 || gfork_gfx::f_abs(pz) > 15.0 || py < -1.5 {
            st.projs[pi].active = false; continue;
        }

        // Direct actor hit check
        var hit_done = false;
        for ai in 0..MAX_ACTORS {
            if !st.actors[ai].alive || (ai as! i32) == st.projs[pi].owner { continue; }
            let dx = st.actors[ai].x - px; let dy = (st.actors[ai].y + 0.72) - py; let dz = st.actors[ai].z - pz;
            let rad: f32 = if k == PROJ_WOOL { 1.15 } else if k == PROJ_PIE { 1.10 } else { 0.88 };
            if dx * dx + dy * dy + dz * dz <= rad * rad {
                let dmg: f32 = if k == PROJ_FORK { 32.0 } else if k == PROJ_POPCORN { 11.0 } else if k == PROJ_PIE { 40.0 } else { 38.0 };
                let kb:  f32 = if k == PROJ_WOOL { 0.55 } else { 0.22 };
                damage_actor(st, ai, st.projs[pi].owner, dmg, st.projs[pi].vx * kb, st.projs[pi].vz * kb);
                if k == PROJ_PIE {
                    // Berry-Cream Pie carves a real clay crater even on direct hit!
                    apply_live_stamp(st, vol, gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_SUB,
                                     px, py - 0.35, pz, 1.45, 1.45, 1.45, 0.45, farm_world::mat_berry_jam());
                    emit_sfx(st, gfork_win::SFX_PIE_SPLAT);
                } else if k == PROJ_WOOL { emit_sfx(st, gfork_win::SFX_WOOL_BOING); }
                else if k == PROJ_FORK { emit_sfx(st, gfork_win::SFX_FORK_CLANG); }
                st.projs[pi].active = false;
                hit_done = true;
                break;
            }
        }
        if hit_done { continue; }

        // Sculpted Clay Volume collision!
        let cd = gfork_gfx::clay_sample_sdf_cpu(vol, px, py, pz);
        if cd <= 0.14 {
            if k == PROJ_PIE {
                // Carves permanent `1.55 m` berry-cream crater into BOTH CPU & GPU clay!
                apply_live_stamp(st, vol, gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_SUB,
                                 px, py, pz, 1.55, 1.55, 1.55, 0.48, farm_world::mat_berry_jam());
                // 3D splash damage to anyone near the berry crater!
                for ai in 0..MAX_ACTORS {
                    if st.actors[ai].alive {
                        let dx = st.actors[ai].x - px; let dy = (st.actors[ai].y + 0.72) - py; let dz = st.actors[ai].z - pz;
                        if dx * dx + dy * dy + dz * dz < 7.5 { damage_actor(st, ai, st.projs[pi].owner, 22.0, dx * 2.2, dz * 2.2); }
                    }
                }
                emit_sfx(st, gfork_win::SFX_PIE_SPLAT);
                st.projs[pi].active = false;
            } else if k == PROJ_WOOL && st.projs[pi].bounces < 2 {
                // Elastic Wool-Roll Bowling Ball bounces + paints a creamy trail!
                st.projs[pi].bounces += 1;
                st.projs[pi].y += 0.28;
                st.projs[pi].vy = gfork_gfx::f_max(4.6, -st.projs[pi].vy * 0.78);
                apply_live_stamp(st, vol, gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_PAINT,
                                 px, py, pz, 0.75, 0.75, 0.75, 0.40, farm_world::mat_whipped());
                emit_sfx(st, gfork_win::SFX_WOOL_BOING);
            } else {
                // Silver Fork / Butter Popcorn leaves a colorful pastel paint dab on the clay!
                let pmat = if k == PROJ_FORK { farm_world::mat_mint_grass() } else { farm_world::mat_butter() };
                apply_live_stamp(st, vol, gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_PAINT,
                                 px, py, pz, 0.65, 0.65, 0.65, 0.35, pmat);
                st.projs[pi].active = false;
            }
        }
    }

    // 5. Golden Strawberry-Tart HP Pickups (`+35 HP`)
    for ti in 0..MAX_TART {
        if !st.tarts[ti].active {
            st.tarts[ti].respawn_t -= DT;
            if st.tarts[ti].respawn_t <= 0.0 {
                st.tarts[ti].active = true;
                st.tarts[ti].y = gfork_gfx::clay_ground_y_cpu(vol, st.tarts[ti].x, st.tarts[ti].z, 1.0) + 0.55;
            }
            continue;
        }
        for ai in 0..MAX_ACTORS {
            if st.actors[ai].alive && st.actors[ai].hp < st.actors[ai].max_hp {
                let dx = st.actors[ai].x - st.tarts[ti].x; let dz = st.actors[ai].z - st.tarts[ti].z;
                if dx * dx + dz * dz < 1.8 {
                    st.actors[ai].hp = gfork_gfx::f_min(st.actors[ai].max_hp, st.actors[ai].hp + 35.0);
                    st.tarts[ti].active = false;
                    st.tarts[ti].respawn_t = 7.5;
                    break;
                }
            }
        }
    }
}

// Deterministic scripted showcase input that cycles all 4 heroes & triggers forks, popcorn, berry craters & wool rolls!
fn demo_input(st: const FarmSim&) -> FarmInput {
    let t = st.sim_time;
    var inp = FarmInput {};
    inp.fwd = 0.55 * cos(t * 0.7);
    inp.strafe = 0.65 * sin(t * 0.9);
    inp.yaw_d = 0.008 * sin(t * 0.65);
    inp.fire = (st.tick % 42) == 8;
    inp.special = (st.tick % 85) == 25;
    inp.jump = (st.tick % 95) == 15;
    if st.tick == 150 { inp.swap_hero = HERO_ROOSTER; }
    else if st.tick == 300 { inp.swap_hero = HERO_PIG; }
    else if st.tick == 450 { inp.swap_hero = HERO_SHEEP; }
    return inp;
}

// ============================================================================
// Shared `gfork_ui::ReplayTape` Integration (`CFMR` magic, 2.4 KiB/s bit-exact 120 Hz `.grec` recording!)
// ============================================================================
const FARM_TAPE_M0: u8 = 'C';
const FARM_TAPE_M1: u8 = 'F';
const FARM_TAPE_M2: u8 = 'M';
const FARM_TAPE_M3: u8 = 'R';

fn farm_tape_begin(tape: gfork_ui::ReplayTape&, seed: u64, start_hero: i32) {
    gfork_ui::tape_begin(tape, FARM_TAPE_M0, FARM_TAPE_M1, FARM_TAPE_M2, FARM_TAPE_M3, seed,
                         start_hero as! u32, 0, 0, 0);
}

pure fn farm_unpack_tick(tk: const gfork_ui::TapeTick&) -> FarmInput {
    let sw_raw: u32 = (tk.flags >> 8) & 15;
    let sw: i32 = if sw_raw >= 1 && sw_raw <= 4 { (sw_raw - 1) as! i32 } else { -1 };
    return FarmInput {
        fwd:       gfork_ui::tape_dequant_f32(tk.fwd_q),
        strafe:    gfork_ui::tape_dequant_f32(tk.strafe_q),
        yaw_d:     gfork_ui::tape_dequant_f32(tk.yaw_q),
        pitch_d:   gfork_ui::tape_dequant_f32(tk.pitch_q),
        jump:      (tk.flags & 1) != 0,
        fire:      (tk.flags & 2) != 0,
        special:   (tk.flags & 4) != 0,
        swap_hero: sw,
    };
}

// Quantizes and records 1 tick identically for recording & playback (guarantees bit-exact BLAKE3 replay!).
fn farm_record_input(tape: gfork_ui::ReplayTape&, inp: const FarmInput&) -> FarmInput {
    var fl: u32 = 0;
    if inp.jump    { fl |= 1; }
    if inp.fire    { fl |= 2; }
    if inp.special { fl |= 4; }
    if inp.swap_hero >= 0 && inp.swap_hero <= 3 { fl |= ((inp.swap_hero + 1) as! u32) << 8; }
    let tk = gfork_ui::tape_push(tape, inp.fwd, inp.strafe, inp.yaw_d, inp.pitch_d, fl);
    return farm_unpack_tick(tk);
}

// Re-initializes the sculpted clay barnyard and fast-forwards deterministically to `target_tick` (instant seeking!).
fn farm_seek_to(tape: const gfork_ui::ReplayTape&, target_tick: i64, vol: u32[:], st: FarmSim&) -> i64 {
    sim_init(st, vol, tape.seed);
    if tape.meta0 <= 3 { swap_player_species(st, tape.meta0 as! i32); }
    let goal = clamp(target_tick, 0, tape.ticks.len);
    for i in 0..goal {
        let inp = farm_unpack_tick(tape.ticks[i]);
        sim_step(st, vol, inp);
    }
    st.vol_dirty_full = true;
    st.mip_dirty = true;
    st.stamp_n = 0;
    return goal;
}

// Bit-exact `BLAKE3` state digest for deterministic replay verification
fn sim_digest(st: const FarmSim&) -> u8[32] {
    var b: u8[>..] = [];
    for i in 0..MAX_ACTORS {
        let qx: i64 = (st.actors[i].x * 1000.0) as! i64;
        let qy: i64 = (st.actors[i].y * 1000.0) as! i64;
        let qz: i64 = (st.actors[i].z * 1000.0) as! i64;
        let qh: i64 = (st.actors[i].hp * 100.0) as! i64;
        let qs: i64 = ((st.actors[i].squash + 1.0) * 1000.0) as! i64;
        b.push((qx & 255) as! u8); b.push(((qx >> 8) & 255) as! u8);
        b.push((qy & 255) as! u8); b.push(((qy >> 8) & 255) as! u8);
        b.push((qz & 255) as! u8); b.push(((qz >> 8) & 255) as! u8);
        b.push((qh & 255) as! u8); b.push((qs & 255) as! u8); b.push((st.actors[i].species & 255) as! u8);
    }
    b.push((st.shots_fired & 255) as! u8);
    b.push((st.craters_made & 255) as! u8);
    b.push((st.mounds_made & 255) as! u8);
    b.push((st.paints_made & 255) as! u8);
    b.push((st.player_kos & 255) as! u8);
    b.push((st.brain.decisions & 255) as! u8);
    return blake3::hash_pure(b[..]);
}
