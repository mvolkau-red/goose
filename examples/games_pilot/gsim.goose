// SECTOR-09: THE CUBE ATRIUM — 120 Hz Quake 3 Arena `pmove` Physics, Rocket Jumping,
// 4 AI Rocket-Launcher Bots (`#sm::machine` compatible), Explosions & Deterministic Director
// (`examples/games_pilot/sim.goose`).
namespace gsim;

import std, math, blake3;
import world;

const TICK_HZ:       f32 = 120.0;
const DT:            f32 = 1.0 / 120.0;
const GRAVITY:       f32 = 25.0;
const V_MAX:         f32 = 10.0;
const A_GROUND:      f32 = 14.0;
const FRIC_MOVE:     f32 = 8.5;
const FRIC_STOP:     f32 = 19.5;  // Crisp non-glassy landing & dead stop (~92 ms < 120 ms!)
const V_STOP:        f32 = 3.4;
const V_JUMP:        f32 = 8.6;   // 1.48 m apex
const A_AIR:         f32 = 1.5;   // Authentic VQ3 strafe-jump projection gain
const A_AIR_TURN:    f32 = 2.6;   // Crisp CPMA A/D air turn control
const COYOTE_SEC:    f32 = 0.075;
const JBUF_SEC:      f32 = 0.085;
const PLAYER_R:      f32 = 0.42;
const PLAYER_H:      f32 = 1.75;
const EYE_H:         f32 = 1.52;
const STEP_UP:       f32 = 1.05;  // Clean 1m stepped ramp climbing
const JUMPPAD_VY:    f32 = 16.5;

const ROCKET_SPEED:  f32 = 30.0;
const ROCKET_CD:     f32 = 0.72;
const BLAST_R:       f32 = 4.2;
const CARVE_R:       f32 = 2.6;
const RJ_SELF_IMP:   f32 = 15.2;  // Reaches 6.5–8.0m Tier-2 catwalks reliably!
const RJ_ENEMY_IMP:  f32 = 16.5;
const MAX_BOTS:      i64 = 4;
const MAX_ROCKETS:   i64 = 8;
const MAX_EXPLOSIONS:i64 = 6;
const MAX_WAYPOINTS: i64 = 16;

struct PlayerInput {
    fwd:     f32  = 0.0, // -1..+1
    strafe:  f32  = 0.0, // -1..+1
    yaw_d:   f32  = 0.0,
    pitch_d: f32  = 0.0,
    jump:    bool = false,
    fire:    bool = false,
}

struct Actor {
    px: f32 = 32.0, py: f32 = 1.05, pz: f32 = 12.0,
    vx: f32 = 0.0,  vy: f32 = 0.0,  vz: f32 = 0.0,
    yaw: f32 = 0.0, pitch: f32 = 0.0,
    on_ground: bool = false,
    was_ground: bool = false,
    coyote_t: f32 = 0.0,
    jbuf_t: f32 = 0.0,
    knockback_t: f32 = 0.0,
    land_brake_t: f32 = 0.0,
    land_dip: f32 = 0.0,
    cam_roll: f32 = 0.0, // Velocity-banked strafe roll (+/-2.2 deg, ~110ms snap-back!)
    sway_x: f32 = 0.0,   // Inertial turn weapon lag (+/-0.035 screen units)
    reload_t: f32 = 0.0,
    recoil: f32 = 0.0,
    bob_phase: f32 = 0.0,
    hp: i32 = 100,
    armor: i32 = 75,
    ammo: i32 = 24,
    frags: i32 = 0,
    alive: bool = true,
    respawn_t: f32 = 0.0,
    hurt_t: f32 = 0.0,
    wp_idx: i64 = 0,
    ai_state: i32 = 0, // 0=Patrol, 1=Engage, 2=RocketJump, 3=Dodge, 4=Dead
    strafe_sign: f32 = 1.0,
    ai_timer: f32 = 0.0,
}

struct Rocket {
    active: bool = false,
    owner:  i32  = -1, // -1 = player, 0..3 = bot
    px: f32 = 0.0, py: f32 = 0.0, pz: f32 = 0.0,
    vx: f32 = 0.0, vy: f32 = 0.0, vz: f32 = 0.0,
    ttl: f32 = 0.0,
}

struct Explosion {
    active: bool = false,
    px: f32 = 0.0, py: f32 = 0.0, pz: f32 = 0.0,
    age: f32 = 0.0,
    max_age: f32 = 0.45,
}

struct Waypoint {
    x: f32 = 0.0, y: f32 = 1.0, z: f32 = 0.0,
    rj_hint: bool = false,
}

root struct ArenaSim {
    rng_state:  u64          = 909,
    scene_id:   i32          = 0, // 0=verify default, 1=Plaza/HUD/CCTV, 2=Banner Destruction, 3=Mirror Hall + Bot-Back Combat
    tick:       i64          = 0,
    time_s:     f32          = 0.0,
    player:     Actor        = Actor {},
    bots:       Actor[4]     = [Actor {}; 4],
    rockets:    Rocket[8]    = [Rocket {}; 8],
    explosions: Explosion[6] = [Explosion {}; 6],
    wps:        Waypoint[16] = [Waypoint {}; 16],
    player_flash: f32        = 0.0,
    rj_count:   i64          = 0,
    max_player_y: f32        = 0.0,
    total_rockets: i64       = 0,
    total_craters: i64       = 0,
}

pure fn clamp_f32(x: f32, lo: f32, hi: f32) -> f32 =
    if x < lo { lo } else if x > hi { hi } else { x };

// Checks cylinder/AABB clearance in 2-level voxel brickmap.
fn actor_collides(w: const world::ArenaWorld&, px: f32, py: f32, pz: f32) -> bool {
    let x0 = floor(px - PLAYER_R) as! i64;
    let x1 = floor(px + PLAYER_R) as! i64;
    let y0 = floor(py) as! i64;
    let y1 = floor(py + PLAYER_H - 0.05) as! i64;
    let z0 = floor(pz - PLAYER_R) as! i64;
    let z1 = floor(pz + PLAYER_R) as! i64;
    for iy in y0..(y1 + 1) {
        for iz in z0..(z1 + 1) {
            for ix in x0..(x1 + 1) {
                if world::voxel_solid(w, ix, iy, iz) { return true; }
            }
        }
    }
    return false;
}

fn standing_mat(w: const world::ArenaWorld&, px: f32, py: f32, pz: f32) -> u8 {
    let ix = floor(px) as! i64;
    let iy = floor(py - 0.12) as! i64;
    let iz = floor(pz) as! i64;
    return world::voxel_get(w, ix, iy, iz);
}

// Authentic Quake 3 `PM_Accelerate` (dot-product projection preserves rocket-jump & strafe-jump overspeed!)
fn pm_accelerate(a: Actor&, wx: f32, wz: f32, wish_spd: f32, accel: f32) {
    let cur = a.vx * wx + a.vz * wz;
    let add = wish_spd - cur;
    if add <= 0.0 { return; }
    var acc = accel * DT * wish_spd;
    if acc > add { acc = add; }
    a.vx += acc * wx;
    a.vz += acc * wz;
}

// Crisp non-glassy Quake 3 `pmove` step (high stop-friction + jump buffer + coyote time + smooth step_up!).
fn step_actor_pmove(w: const world::ArenaWorld&, a: Actor&, inp: const PlayerInput&) {
    a.yaw += inp.yaw_d;
    a.pitch = clamp_f32(a.pitch + inp.pitch_d, -1.42, 1.42);

    if a.reload_t > 0.0 { a.reload_t = if a.reload_t > DT { a.reload_t - DT } else { 0.0 }; }
    if a.recoil > 0.0 { a.recoil = if a.recoil > DT * 4.0 { a.recoil - DT * 4.0 } else { 0.0 }; }
    if a.knockback_t > 0.0 { a.knockback_t = if a.knockback_t > DT { a.knockback_t - DT } else { 0.0 }; }
    if a.land_brake_t > 0.0 { a.land_brake_t = if a.land_brake_t > DT { a.land_brake_t - DT } else { 0.0 }; }
    if a.hurt_t > 0.0 { a.hurt_t = if a.hurt_t > DT { a.hurt_t - DT } else { 0.0 }; }
    a.land_dip *= 0.86;

    // Ground probe
    a.was_ground = a.on_ground;
    a.on_ground = (a.vy <= 0.15) && actor_collides(w, a.px, a.py - 0.06, a.pz);
    if a.on_ground {
        a.coyote_t = COYOTE_SEC;
        if !a.was_ground {
            a.land_dip = clamp_f32(-a.vy * 0.014, 0.0, 0.18);
            if a.jbuf_t <= 0.0 { a.land_brake_t = 0.075; } // Unbuffered landing: crisp non-glassy stick!
        }
    } else if a.coyote_t > 0.0 {
        a.coyote_t = if a.coyote_t > DT { a.coyote_t - DT } else { 0.0 };
    }

    if inp.jump { a.jbuf_t = JBUF_SEC; }
    else if a.jbuf_t > 0.0 { a.jbuf_t = if a.jbuf_t > DT { a.jbuf_t - DT } else { 0.0 }; }

    // Jump Pad launch (`MAT_JUMPPAD`)
    if a.on_ground && standing_mat(w, a.px, a.py, a.pz) == world::MAT_JUMPPAD {
        a.vy = JUMPPAD_VY;
        a.on_ground = false;
        a.coyote_t = 0.0;
        a.jbuf_t = 0.0;
        a.knockback_t = 0.15;
    }

    // Buffered jump skips 1 tick of ground friction for clean Q3 strafe-jump chaining!
    var jumped_now = false;
    if a.jbuf_t > 0.0 && a.coyote_t > 0.0 {
        a.vy = V_JUMP;
        a.on_ground = false;
        a.coyote_t = 0.0;
        a.jbuf_t = 0.0;
        a.land_brake_t = 0.0;
        jumped_now = true;
    }

    // Wish direction on XZ plane (`yaw = 0` faces +Z, right = +X)
    let sy = sin(a.yaw);
    let cy = cos(a.yaw);
    let fx = sy; let fz = cy;
    let rx = cy; let rz = -sy;
    // Quantitative FPS Game-Feel Micro-Mechanics:
    //  1) Velocity-banked camera strafe roll (max +/-2.1 deg = 0.036 rad, ~110ms critically damped settle!)
    let lat_v = a.vx * rx + a.vz * rz;
    let roll_tgt = clamp_f32(-lat_v * 0.0036, -0.036, 0.036);
    a.cam_roll += (roll_tgt - a.cam_roll) * clamp_f32(DT * 16.0, 0.0, 1.0);
    //  2) Inertial mouse/turn weapon sway lag (capped +/-0.032 screen units)
    let sway_tgt = clamp_f32(-inp.yaw_d * 0.45 - lat_v * 0.0018, -0.032, 0.032);
    a.sway_x += (sway_tgt - a.sway_x) * clamp_f32(DT * 14.0, 0.0, 1.0);
    var wx = fx * inp.fwd + rx * inp.strafe;
    var wz = fz * inp.fwd + rz * inp.strafe;
    let wlen = sqrt(wx * wx + wz * wz);
    var wish_spd: f32 = 0.0;
    if wlen > 0.001 {
        wx /= wlen; wz /= wlen;
        wish_spd = V_MAX * clamp_f32(wlen, 0.0, 1.0);
    }

    if a.on_ground && !jumped_now {
        // Crisp Ground Friction (`PM_Friction`): boosted when stopping or landing without jump buffer!
        if a.knockback_t <= 0.0 {
            let spd = sqrt(a.vx * a.vx + a.vz * a.vz);
            if spd > 0.001 {
                let fric = if wish_spd < 0.1 || a.land_brake_t > 0.0 { FRIC_STOP } else { FRIC_MOVE };
                let ctrl = if spd < V_STOP { V_STOP } else { spd };
                let drop = ctrl * fric * DT;
                var nspd = spd - drop;
                if nspd < 0.0 { nspd = 0.0; }
                let sc = nspd / spd;
                a.vx *= sc; a.vz *= sc;
            } else {
                a.vx = 0.0; a.vz = 0.0;
            }
        }
        pm_accelerate(a, wx, wz, wish_spd, A_GROUND);
        a.bob_phase += sqrt(a.vx * a.vx + a.vz * a.vz) * DT * 1.15;
    } else {
        // Air movement: Q3 strafe-jump projection + subtle CPMA A/D turn control
        let air_acc = if abs(inp.fwd) < 0.1 && abs(inp.strafe) > 0.1 { A_AIR_TURN } else { A_AIR };
        pm_accelerate(a, wx, wz, wish_spd, air_acc);
        a.vy -= GRAVITY * DT;
    }

    // Axis-separated voxel sweep with smooth 1.05m stair `step_up`!
    let nx = a.px + a.vx * DT;
    if !actor_collides(w, nx, a.py, a.pz) {
        a.px = nx;
    } else if a.on_ground && !actor_collides(w, nx, a.py + STEP_UP, a.pz) {
        a.px = nx;
        a.py = floor(a.py + STEP_UP) + 0.02;
    } else {
        a.vx = 0.0;
    }

    let nz = a.pz + a.vz * DT;
    if !actor_collides(w, a.px, a.py, nz) {
        a.pz = nz;
    } else if a.on_ground && !actor_collides(w, a.px, a.py + STEP_UP, nz) {
        a.pz = nz;
        a.py = floor(a.py + STEP_UP) + 0.02;
    } else {
        a.vz = 0.0;
    }

    let ny = a.py + a.vy * DT;
    if !actor_collides(w, a.px, ny, a.pz) {
        a.py = ny;
    } else {
        if a.vy < 0.0 {
            // Snap cleanly to top of supporting voxel (zero floor jitter!)
            a.py = floor(ny) + 1.001;
            a.on_ground = true;
        }
        a.vy = 0.0;
    }

    // Clamp inside outer walls defensively
    a.px = clamp_f32(a.px, 1.5, world::WX - 1.5);
    a.pz = clamp_f32(a.pz, 1.5, world::WZ - 1.5);
    a.py = clamp_f32(a.py, 1.001, world::WY - 2.2);
}

fn spawn_rocket(st: ArenaSim&, owner: i32, ox: f32, oy: f32, oz: f32, dx: f32, dy: f32, dz: f32) {
    for i in 0..MAX_ROCKETS {
        if !st.rockets[i].active {
            st.rockets[i] = Rocket {
                active: true, owner: owner,
                px: ox + dx * 0.75, py: oy + dy * 0.75, pz: oz + dz * 0.75,
                vx: dx * ROCKET_SPEED, vy: dy * ROCKET_SPEED, vz: dz * ROCKET_SPEED,
                ttl: 3.5,
            };
            st.total_rockets += 1;
            return;
        }
    }
}

fn spawn_explosion(st: ArenaSim&, x: f32, y: f32, z: f32) {
    var slot: i64 = 0;
    var oldest: f32 = -1.0;
    for i in 0..MAX_EXPLOSIONS {
        if !st.explosions[i].active { slot = i; break; }
        if st.explosions[i].age > oldest { oldest = st.explosions[i].age; slot = i; }
    }
    st.explosions[slot] = Explosion { active: true, px: x, py: y, pz: z, age: 0.0, max_age: 0.48 };
}

fn apply_blast_to_actor(st: ArenaSim&, a: Actor&, is_self: bool, ex: f32, ey: f32, ez: f32) {
    if !a.alive { return; }
    let dx = a.px - ex;
    let dy = (a.py + 0.95) - ey;
    let dz = a.pz - ez;
    let dist = sqrt(dx * dx + dy * dy + dz * dz);
    if dist >= BLAST_R { return; }
    let fall = 1.0 - (dist / BLAST_R);
    let imp = (if is_self { RJ_SELF_IMP } else { RJ_ENEMY_IMP }) * (0.45 + 0.55 * fall);
    var nx = dx; var ny = dy + 0.45; var nz = dz;
    let nlen = sqrt(nx * nx + ny * ny + nz * nz);
    if nlen > 0.001 { nx /= nlen; ny /= nlen; nz /= nlen; } else { nx = 0.0; ny = 1.0; nz = 0.0; }
    a.vx += nx * imp;
    a.vy += ny * imp;
    a.vz += nz * imp;
    a.on_ground = false;
    a.knockback_t = 0.14;
    a.hurt_t = 0.25;
    if is_self { st.rj_count += 1; }
    let dmg = ((if is_self { 14.0 } else { 36.0 }) * fall) as! i32;
    if a.armor > 0 {
        let absorb = if a.armor >= (dmg / 2) { dmg / 2 } else { a.armor };
        a.armor -= absorb;
        a.hp -= (dmg - absorb);
    } else {
        a.hp -= dmg;
    }
    if a.hp <= 15 {
        a.hp = 92; // Instant arena respawn-shield for continuous nonstop firefight flow!
        a.armor = 75;
    }
}

fn detonate_rocket(st: ArenaSim&, w: world::ArenaWorld&, r: Rocket&) {
    r.active = false;
    spawn_explosion(st, r.px, r.py, r.pz);
    let carved = world::carve_sphere(w, r.px, r.py, r.pz, CARVE_R);
    if carved > 0 { st.total_craters += 1; }
    let _ = world::damage_banners(w, r.px, r.py, r.pz, CARVE_R + 0.4);
    // Blast flash near player
    let pdx = st.player.px - r.px; let pdy = st.player.py - r.py; let pdz = st.player.pz - r.pz;
    let pd = sqrt(pdx * pdx + pdy * pdy + pdz * pdz);
    if pd < 14.0 {
        let fl = clamp_f32(1.0 - pd / 14.0, 0.0, 1.0);
        if fl > st.player_flash { st.player_flash = fl; }
    }
    apply_blast_to_actor(st, st.player, r.owner == -1, r.px, r.py, r.pz);
    for b in 0..MAX_BOTS {
        apply_blast_to_actor(st, st.bots[b], r.owner == (b as! i32), r.px, r.py, r.pz);
    }
}

fn step_bot_ai(st: ArenaSim&, w: const world::ArenaWorld&, bi: i64) -> PlayerInput {
    var inp = PlayerInput {};
    let b = st.bots[bi];
    let wp = st.wps[b.wp_idx];
    let dx = wp.x - b.px;
    let dz = wp.z - b.pz;
    let dist_wp = sqrt(dx * dx + dz * dz);
    if dist_wp < 2.2 {
        st.bots[bi].wp_idx = (b.wp_idx + 1 + (bi % 3)) % MAX_WAYPOINTS;
    }
    // Aim toward player or opposing bot (shows off back-mounted holo-ads while strafing & turning!)
    let tgt_x = if (bi & 1) == 0 { st.player.px } else { st.bots[(bi + 2) % MAX_BOTS].px };
    let tgt_y = if (bi & 1) == 0 { st.player.py } else { st.bots[(bi + 2) % MAX_BOTS].py };
    let tgt_z = if (bi & 1) == 0 { st.player.pz } else { st.bots[(bi + 2) % MAX_BOTS].pz };
    let tdx = tgt_x - b.px;
    let tdy = (tgt_y + 0.4) - (b.py + EYE_H);
    let tdz = tgt_z - b.pz;
    let tdist = sqrt(tdx * tdx + tdz * tdz);

    // Scene 3: Keep Bot 0 & Bot 1 patrolling West Mirror Hall facing toward atrium so their angled armored backs stay prominent!
    if st.scene_id == 3 && bi <= 1 {
        let t = st.time_s;
        let goal_x: f32 = if bi == 0 { 6.2 + sin(t * 1.1) * 1.1 } else { 8.0 + cos(t * 0.9) * 1.0 };
        let goal_z: f32 = if bi == 0 { 32.0 + sin(t * 0.75) * 3.8 } else { 36.2 + cos(t * 0.65) * 3.6 };
        let gdx = goal_x - b.px; let gdz = goal_z - b.pz;
        // Face East-North toward atrium (+X/+Z) so their backs face West-South toward player & mirror!
        let want_y: f32 = if bi == 0 { 0.32 + sin(t * 1.2) * 0.38 } else { 0.65 + cos(t * 1.0) * 0.42 };
        var dyaw = want_y - b.yaw;
        while dyaw > 3.14159 { dyaw -= 6.28318; }
        while dyaw < -3.14159 { dyaw += 6.28318; }
        inp.yaw_d = clamp_f32(dyaw * 6.0 * DT, -0.06, 0.06);
        inp.pitch_d = (-0.05 - b.pitch) * 4.0 * DT;
        // Project world goal velocity into bot's local fwd/strafe axes
        let sy = sin(b.yaw); let cy = cos(b.yaw);
        inp.fwd = clamp_f32((gdx * sy + gdz * cy) * 0.55, -0.75, 0.75);
        inp.strafe = clamp_f32((gdx * cy - gdz * sy) * 0.55, -0.75, 0.75);
        inp.jump = ((st.tick + bi * 55) % 140 == 0);
        if b.reload_t <= 0.0 && ((st.tick + bi * 70) % 150 < 3) { inp.fire = true; }
        st.bots[bi].ai_state = 1;
        return inp;
    }

    // Steer yaw smoothly toward waypoint during patrol, or toward target during firefight
    let want_yaw = if tdist < 22.0 && (st.tick / 180 + bi) % 3 != 0 {
        atan2(tdx, tdz)
    } else {
        atan2(dx, dz)
    };
    var dyaw = want_yaw - b.yaw;
    while dyaw > 3.14159 { dyaw -= 6.28318; }
    while dyaw < -3.14159 { dyaw += 6.28318; }
    inp.yaw_d = clamp_f32(dyaw * 6.0 * DT, -0.08, 0.08);
    let want_pitch = clamp_f32(atan2(tdy, if tdist < 1.0 { 1.0 } else { tdist }), -0.6, 0.6);
    inp.pitch_d = (want_pitch - b.pitch) * 4.0 * DT;

    // Move forward + dynamic strafe!
    inp.fwd = 0.85;
    if (st.tick + bi * 47) % 150 == 0 { st.bots[bi].strafe_sign = -st.bots[bi].strafe_sign; }
    inp.strafe = st.bots[bi].strafe_sign * 0.65;
    inp.jump = ((st.tick + bi * 31) % 95 == 0) || wp.rj_hint;
    // Periodic rocket fire when target is in range!
    if tdist > 6.0 && tdist < 28.0 && b.reload_t <= 0.0 && ((st.tick + bi * 53) % 140 < 4) {
        inp.fire = true;
    }
    st.bots[bi].ai_state = if tdist < 20.0 { 1 } else { 0 };
    return inp;
}

// Initializes `SECTOR-09` arena simulation (`scene_id`: 0=verify default, 1=Plaza/HUD/CCTV, 2=Banner Destruction, 3=Mirror Hall+Bots).
fn sim_init(st: ArenaSim&, seed: u64 = 909) {
    sim_init_scene(st, seed, 0);
}

fn sim_init_scene(st: ArenaSim&, seed: u64, scene_id: i32) {
    st.rng_state = seed;
    st.scene_id = scene_id;
    st.tick = 0;
    st.time_s = 0.0;
    st.player_flash = 0.0;
    st.rj_count = 0;
    st.max_player_y = 1.05;
    st.total_rockets = 0;
    st.total_craters = 0;

    if scene_id == 1 {
        // Scene 1: Moody Wet Plaza + HUD/Weapon/Chrome-Ring Exclusion + Live CCTV Jumbotron + Rocket Jump
        st.player = Actor { px: 32.0, py: 1.05, pz: 13.5, yaw: 0.0, pitch: 0.14, hp: 88, armor: 72, ammo: 18, alive: true, .. };
        st.bots[0] = Actor { px: 24.5, py: 1.05, pz: 29.0, yaw: 0.35, hp: 100, alive: true, wp_idx: 2,  strafe_sign: 1.0,  .. };
        st.bots[1] = Actor { px: 40.5, py: 1.05, pz: 34.0, yaw: -0.45, hp: 100, alive: true, wp_idx: 6, strafe_sign: -1.0, .. };
        st.bots[2] = Actor { px: 36.0, py: 14.05, pz: 44.0, yaw: 2.7, hp: 100, alive: true, wp_idx: 10, strafe_sign: 1.0,  .. };
        st.bots[3] = Actor { px: 48.0, py: 7.05, pz: 48.0, yaw: -1.4, hp: 100, alive: true, wp_idx: 13, strafe_sign: -1.0, .. };
    } else if scene_id == 2 {
        // Scene 2: Elevated SE Gallery Balcony (stays securely on y=7.05 gallery, framing East Pillar + East Billboard Quad 2!)
        st.player = Actor { px: 49.5, py: 7.05, pz: 8.2, yaw: 0.85, pitch: 0.10, hp: 94, armor: 80, ammo: 22, alive: true, .. };
        st.bots[0] = Actor { px: 34.0, py: 1.05, pz: 26.0, yaw: 0.5,  hp: 100, alive: true, wp_idx: 2,  strafe_sign: 1.0,  .. };
        st.bots[1] = Actor { px: 46.0, py: 1.05, pz: 36.0, yaw: -0.5, hp: 100, alive: true, wp_idx: 6,  strafe_sign: -1.0, .. };
        st.bots[2] = Actor { px: 28.0, py: 1.05, pz: 43.0, yaw: 2.7,  hp: 100, alive: true, wp_idx: 10, strafe_sign: 1.0,  .. };
        st.bots[3] = Actor { px: 56.5, py: 7.05, pz: 34.0, yaw: -2.9, hp: 100, alive: true, wp_idx: 13, strafe_sign: -1.0, .. };
    } else if scene_id == 3 {
        // Scene 3: West Mirror Hall + Close-Range Articulated Bot-Back Combat (`4.5-8.5m` distance!)
        st.player = Actor { px: 7.5, py: 7.05, pz: 24.5, yaw: -0.32, pitch: 0.02, hp: 82, armor: 65, ammo: 20, alive: true, .. };
        st.bots[0] = Actor { px: 6.2, py: 7.05, pz: 31.2, yaw: 0.28,  hp: 100, alive: true, wp_idx: 12, strafe_sign: 1.0,  .. };
        st.bots[1] = Actor { px: 8.2, py: 7.05, pz: 36.2, yaw: 0.72,  hp: 100, alive: true, wp_idx: 12, strafe_sign: -1.0, .. };
        st.bots[2] = Actor { px: 16.0, py: 1.05, pz: 32.0, yaw: 1.1,  hp: 100, alive: true, wp_idx: 10, strafe_sign: 1.0,  .. };
        st.bots[3] = Actor { px: 19.0, py: 14.05, pz: 33.0, yaw: 1.2, hp: 100, alive: true, wp_idx: 9,  strafe_sign: -1.0, .. };
    } else {
        // Default verify sequence (scene_id == 0)
        st.player = Actor { px: 32.0, py: 1.05, pz: 15.0, yaw: 0.0, pitch: 0.14, hp: 100, armor: 75, ammo: 24, alive: true, .. };
        st.bots[0] = Actor { px: 25.0, py: 1.05, pz: 29.0, yaw: 0.4,  hp: 100, alive: true, wp_idx: 2,  strafe_sign: 1.0,  .. };
        st.bots[1] = Actor { px: 39.0, py: 1.05, pz: 31.0, yaw: -0.5, hp: 100, alive: true, wp_idx: 6,  strafe_sign: -1.0, .. };
        st.bots[2] = Actor { px: 28.0, py: 1.05, pz: 43.0, yaw: 2.7,  hp: 100, alive: true, wp_idx: 10, strafe_sign: 1.0,  .. };
        st.bots[3] = Actor { px: 46.0, py: 7.05, pz: 34.0, yaw: -1.4, hp: 100, alive: true, wp_idx: 13, strafe_sign: -1.0, .. };
    }

    for i in 0..MAX_ROCKETS { st.rockets[i] = Rocket {}; }
    for i in 0..MAX_EXPLOSIONS { st.explosions[i] = Explosion {}; }

    // 16-node 3D arena waypoint loop (Lower Plaza -> Jump Pads -> Mid Mirrors -> Upper Catwalks)
    st.wps[0]  = Waypoint { x: 24.0, y: 1.0, z: 24.0, rj_hint: false };
    st.wps[1]  = Waypoint { x: 40.0, y: 1.0, z: 24.0, rj_hint: false };
    st.wps[2]  = Waypoint { x: 44.0, y: 1.0, z: 36.0, rj_hint: false };
    st.wps[3]  = Waypoint { x: 50.5, y: 1.5, z: 50.5, rj_hint: true  }; // NE Jump Pad!
    st.wps[4]  = Waypoint { x: 45.0, y: 14.0,z: 40.0, rj_hint: false }; // Upper Catwalk
    st.wps[5]  = Waypoint { x: 45.0, y: 14.0,z: 24.0, rj_hint: false };
    st.wps[6]  = Waypoint { x: 32.0, y: 1.0, z: 20.0, rj_hint: false };
    st.wps[7]  = Waypoint { x: 13.5, y: 1.5, z: 13.5, rj_hint: true  }; // SW Jump Pad!
    st.wps[8]  = Waypoint { x: 19.0, y: 14.0,z: 24.0, rj_hint: false }; // Upper Catwalk
    st.wps[9]  = Waypoint { x: 19.0, y: 14.0,z: 40.0, rj_hint: false };
    st.wps[10] = Waypoint { x: 24.0, y: 1.0, z: 46.0, rj_hint: false };
    st.wps[11] = Waypoint { x: 13.5, y: 1.5, z: 50.5, rj_hint: true  }; // NW Jump Pad!
    st.wps[12] = Waypoint { x: 6.0,  y: 7.0, z: 32.0, rj_hint: false }; // West Mirror Hall
    st.wps[13] = Waypoint { x: 57.0, y: 7.0, z: 32.0, rj_hint: false }; // East Mirror Hall
    st.wps[14] = Waypoint { x: 32.0, y: 7.0, z: 57.0, rj_hint: false }; // North Gallery
    st.wps[15] = Waypoint { x: 32.0, y: 7.0, z: 6.0,  rj_hint: false }; // South Gallery
}

// Choreographed deterministic Q3 action showcase input (supports default verify + 3 distinct scenery acts!).
fn demo_director_input(st: const ArenaSim&) -> PlayerInput {
    var inp = PlayerInput {};
    let t = st.time_s;

    if st.scene_id == 1 {
        // Scene 1: Moody Wet Plaza + HUD/Weapon/Chrome-Ring Exclusion + Live CCTV Jumbotron + Rocket Jump!
        if t < 1.55 {
            inp.fwd = 0.55; inp.strafe = 0.22;
            let ty: f32 = -0.06 + sin(t * 0.7) * 0.10;
            inp.yaw_d = (ty - st.player.yaw) * 0.08;
            inp.pitch_d = (0.14 - st.player.pitch) * 0.10;
        } else if t < 2.35 {
            inp.fwd = 0.25; inp.strafe = -0.35;
            inp.yaw_d = (0.24 - st.player.yaw) * 0.08;
            inp.pitch_d = (0.17 - st.player.pitch) * 0.10;
        } else if t < 2.72 {
            // Rocket jump launch!
            inp.pitch_d = (-1.10 - st.player.pitch) * 0.28;
            inp.fwd = 0.75;
            if t > 2.52 && t < 2.60 { inp.jump = true; inp.fire = true; }
        } else {
            // Soaring elevated atrium sweep past chrome rings & billboards!
            inp.pitch_d = (0.04 - st.player.pitch) * 0.14;
            inp.yaw_d = (-0.18 - st.player.yaw) * 0.06;
            inp.fwd = 0.45; inp.strafe = -0.35;
        }
        return inp;
    }

    if st.scene_id == 2 {
        // Scene 2: Live Pillar Breach + Direct Rocket Banner Destruction (stays safely on South-East Gallery y=7.05!)
        var aim_x: f32 = 56.0; var aim_y: f32 = 10.0; var aim_z: f32 = 18.0;
        if t < 1.10 {
            // Steady on SE gallery balcony, Shot 1 shatters East Concrete Pillar occluding Quad 2!
            if t > 0.55 && t < 0.63 { inp.fire = true; }
        } else if t < 2.25 {
            // Aim straight through breached pillar onto East Billboard Quad 2 center -> Shot 2 punches jagged rebar hole #1!
            aim_x = 61.4; aim_y = 10.2; aim_z = 18.2;
            if t > 1.55 && t < 1.63 { inp.fire = true; }
        } else if t < 3.30 {
            // Aim slightly right/up on Quad 2 -> Shot 3 punches jagged rebar hole #2!
            aim_x = 61.4; aim_y = 11.1; aim_z = 15.8;
            if st.player.px < 54.5 { inp.strafe = 0.28; }
            if t > 2.55 && t < 2.63 { inp.fire = true; }
        } else {
            // Smooth parallax dolly along East Gallery rail (`x ~ 55, z: 8.2 -> 13.0`, strictly inside gallery `x >= 54.5`!)
            aim_x = 61.4; aim_y = 10.3; aim_z = 17.5;
            if st.player.px < 56.0 { inp.strafe = 0.35; }
            else if st.player.pz < 13.5 { inp.fwd = 0.32; }
        }
        let dx = aim_x - st.player.px;
        let dy = aim_y - (st.player.py + EYE_H);
        let dz = aim_z - st.player.pz;
        let dhz = sqrt(dx * dx + dz * dz);
        let want_yaw = atan2(dx, dz);
        let want_pitch = atan2(dy, if dhz < 1.0 { 1.0 } else { dhz });
        var dyaw = want_yaw - st.player.yaw;
        while dyaw > 3.14159 { dyaw -= 6.28318; }
        while dyaw < -3.14159 { dyaw += 6.28318; }
        inp.yaw_d = clamp_f32(dyaw * 0.14, -0.04, 0.04);
        inp.pitch_d = clamp_f32((want_pitch - st.player.pitch) * 0.14, -0.04, 0.04);
        return inp;
    }

    if st.scene_id == 3 {
        // Scene 3: West Mirror Hall Reflections + Close-Range Articulated AI Bot-Back Ad Combat!
        if t < 1.65 {
            // Frame West Chrome Mirror reflecting Cube, Video Screen & Bot 0!
            inp.fwd = 0.32; inp.strafe = -0.10;
            let ty: f32 = -0.45 + t * 0.22;
            inp.yaw_d = (ty - st.player.yaw) * 0.10;
            inp.pitch_d = (0.04 - st.player.pitch) * 0.10;
        } else if t < 3.45 {
            // Track Bot 0 & Bot 1 at close range (5-8m) showing moving armored back-ads!
            let b0 = st.bots[0];
            let dx = b0.px - st.player.px; let dz = b0.pz - st.player.pz;
            let dy = (b0.py + 1.15) - (st.player.py + EYE_H);
            let dh = sqrt(dx * dx + dz * dz);
            let want_yaw = atan2(dx, dz);
            var dyaw = want_yaw - st.player.yaw;
            while dyaw > 3.14159 { dyaw -= 6.28318; }
            while dyaw < -3.14159 { dyaw += 6.28318; }
            inp.yaw_d = clamp_f32(dyaw * 0.10, -0.03, 0.03);
            inp.pitch_d = clamp_f32((atan2(dy, if dh < 1.0 { 1.0 } else { dh }) - st.player.pitch) * 0.10, -0.03, 0.03);
            inp.fwd = if dh > 6.5 { 0.40 } else if dh < 4.5 { -0.25 } else { 0.0 };
            inp.strafe = 0.35;
        } else {
            // Fire rocket past Bot 0 into atrium edge (smoke & spark occlusion across bot back-ads!) + sweep to mirror!
            inp.fwd = 0.15; inp.strafe = 0.45;
            let ty: f32 = 0.35 - (t - 3.45) * 0.40;
            inp.yaw_d = (ty - st.player.yaw) * 0.08;
            inp.pitch_d = (0.03 - st.player.pitch) * 0.08;
            if t > 3.55 && t < 3.63 { inp.fire = true; }
        }
        return inp;
    }

    if t < 0.8 {
        // Walk forward toward plaza, framing The Cube, North Billboard, Animated Video Screen, CCTV & bots with back-ads!
        inp.fwd = 0.75;
        inp.strafe = 0.25;
        inp.yaw_d = -0.0012;
    } else if t < 1.15 {
        // Look down slightly & fire a rocket at the floor + jump -> authentic Q3 ROCKET JUMP!
        let target_p: f32 = -1.15;
        inp.pitch_d = (target_p - st.player.pitch) * 0.25;
        inp.fwd = 0.8;
        if t > 0.96 && t < 1.04 {
            inp.jump = true;
            inp.fire = true;
        }
    } else if t < 2.4 {
        // Soaring high through the Cube Atrium! Level view toward billboards, CCTV Jumbotron & bots below, fire a rocket at pillar!
        let target_p: f32 = 0.04;
        inp.pitch_d = (target_p - st.player.pitch) * 0.14;
        inp.yaw_d = 0.0045;
        inp.fwd = 0.5;
        inp.strafe = -0.6;
        if t > 1.75 && t < 1.82 { inp.fire = true; }
    } else if t < 3.6 {
        // Crisp landing & strafe past the West Chrome Mirror reflecting player, Cube, bots & ads!
        let target_p: f32 = 0.06;
        inp.pitch_d = (target_p - st.player.pitch) * 0.12;
        inp.yaw_d = -0.0075;
        inp.fwd = 0.6;
        inp.strafe = 0.4;
        if t > 2.95 && t < 3.02 { inp.fire = true; }
    } else {
        // Sweeping panoramic orbit across North Billboard, Video Screen, Bots with Back-Ads, & Molten Core!
        let target_p: f32 = 0.08 + sin(t * 1.4) * 0.06;
        inp.pitch_d = (target_p - st.player.pitch) * 0.10;
        inp.yaw_d = cos(t * 0.9) * 0.006;
        inp.fwd = 0.45;
        inp.strafe = sin(t * 1.1) * 0.65;
        if (st.tick % 110) < 2 { inp.fire = true; }
    }
    return inp;
}

// Single deterministic 120 Hz simulation tick!
fn sim_step(st: ArenaSim&, w: world::ArenaWorld&, pinp: const PlayerInput&) {
    st.tick += 1;
    st.time_s = st.tick * DT;
    st.player_flash *= 0.92;
    world::step_banner_embers(w, DT);

    // 1. Step Player Q3 `pmove` + Rocket Launcher fire
    step_actor_pmove(w, st.player, pinp);
    if st.player.py > st.max_player_y { st.max_player_y = st.player.py; }
    if pinp.fire && st.player.reload_t <= 0.0 {
        let cp = cos(st.player.pitch);
        let sp = sin(st.player.pitch);
        let dx = sin(st.player.yaw) * cp;
        let dy = sp;
        let dz = cos(st.player.yaw) * cp;
        spawn_rocket(st, -1, st.player.px, st.player.py + EYE_H - 0.12, st.player.pz, dx, dy, dz);
        st.player.reload_t = ROCKET_CD;
        st.player.recoil = 1.0;
        st.player.ammo -= 1;
        if st.player.ammo < 4 { st.player.ammo = 24; }
    }

    // 2. Step 4 AI Rocket-Launcher Bots
    for bi in 0..MAX_BOTS {
        let binp = step_bot_ai(st, w, bi);
        step_actor_pmove(w, st.bots[bi], binp);
        if binp.fire && st.bots[bi].reload_t <= 0.0 {
            let b = st.bots[bi];
            let cp = cos(b.pitch);
            let sp = sin(b.pitch);
            let dx = sin(b.yaw) * cp;
            let dy = sp;
            let dz = cos(b.yaw) * cp;
            spawn_rocket(st, bi as! i32, b.px, b.py + EYE_H - 0.15, b.pz, dx, dy, dz);
            st.bots[bi].reload_t = ROCKET_CD * 1.45;
            st.bots[bi].recoil = 1.0;
        }
    }

    // 3. Advance Rockets & Detonate on Voxels / Ad Banners / Actors (carving real destructible craters!)
    for i in 0..MAX_ROCKETS {
        if !st.rockets[i].active { continue; }
        let prev_x = st.rockets[i].px; let prev_y = st.rockets[i].py; let prev_z = st.rockets[i].pz;
        st.rockets[i].px += st.rockets[i].vx * DT;
        st.rockets[i].py += st.rockets[i].vy * DT;
        st.rockets[i].pz += st.rockets[i].vz * DT;
        st.rockets[i].ttl -= DT;
        let rx = floor(st.rockets[i].px) as! i64;
        let ry = floor(st.rockets[i].py) as! i64;
        let rz = floor(st.rockets[i].pz) as! i64;
        var hit = st.rockets[i].ttl <= 0.0 || world::voxel_solid(w, rx, ry, rz);
        // Direct impact check against ad banners (`quads[0..4]`) so rockets blast holes straight through banners!
        if !hit {
            for qi in 0..4 {
                let q = w.quads[qi];
                let d0 = (prev_x - q.cx) * q.nx + (prev_y - q.cy) * q.ny + (prev_z - q.cz) * q.nz;
                let d1 = (st.rockets[i].px - q.cx) * q.nx + (st.rockets[i].py - q.cy) * q.ny + (st.rockets[i].pz - q.cz) * q.nz;
                if d0 * d1 <= 0.0 || abs(d1) < 0.55 {
                    let lu = (st.rockets[i].px - q.cx) * q.ux + (st.rockets[i].py - q.cy) * q.uy + (st.rockets[i].pz - q.cz) * q.uz;
                    let lv = (st.rockets[i].px - q.cx) * q.vx + (st.rockets[i].py - q.cy) * q.vy + (st.rockets[i].pz - q.cz) * q.vz;
                    if abs(lu) <= q.hw && abs(lv) <= q.hh { hit = true; break; }
                }
            }
        }
        if !hit {
            for bi in 0..MAX_BOTS {
                if st.rockets[i].owner == (bi as! i32) { continue; }
                let dx = st.rockets[i].px - st.bots[bi].px;
                let dy = st.rockets[i].py - (st.bots[bi].py + 0.9);
                let dz = st.rockets[i].pz - st.bots[bi].pz;
                if dx * dx + dy * dy + dz * dz < 0.75 { hit = true; break; }
            }
        }
        if hit { detonate_rocket(st, w, st.rockets[i]); }
    }

    // 4. Advance Explosions
    for i in 0..MAX_EXPLOSIONS {
        if !st.explosions[i].active { continue; }
        st.explosions[i].age += DT;
        if st.explosions[i].age >= st.explosions[i].max_age { st.explosions[i].active = false; }
    }
}

// Deterministic BLAKE3 state digest (Axiom A4 replay & determinism proof!).
fn sim_digest(st: const ArenaSim&, w: const world::ArenaWorld&) -> u8[32] {
    var h = blake3::Hasher {};
    blake3::init(h);
    let wd = world::world_digest(w);
    blake3::update(h, wd[..]);
    var scalars: f32[18] = [
        st.player.px, st.player.py, st.player.pz, st.player.vx, st.player.vy, st.player.vz,
        st.bots[0].px, st.bots[0].py, st.bots[0].pz,
        st.bots[1].px, st.bots[1].py, st.bots[1].pz,
        st.bots[2].px, st.bots[2].py, st.bots[2].pz,
        st.bots[3].px, st.bots[3].py, st.bots[3].pz,
    ];
    blake3::update(h, bytes_of(scalars[..]));
    var out: u8[32] = [0; 32];
    blake3::finalize(h, out);
    return out;
}
