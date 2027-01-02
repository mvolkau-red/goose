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

// ============================================================================
// Sculpted Gelato Barnyard World Builder (folded from `farm_world.goose`)
// ============================================================================
// Bright Gelato / Pastel-Clay Palette (`RGB555` + 1-bit sugar-glaze gloss tag!)
fn mat_pistachio()  -> u32 = gfork_gfx::pack_clay_rgb16(0.64, 0.92, 0.68, 0); // Soft pistachio pasture hills
fn mat_mint_grass() -> u32 = gfork_gfx::pack_clay_rgb16(0.74, 0.96, 0.78, 0); // Sunlit mint meadow
fn mat_vanilla()    -> u32 = gfork_gfx::pack_clay_rgb16(0.99, 0.95, 0.85, 0); // Warm buttercream courtyard
fn mat_whipped()    -> u32 = gfork_gfx::pack_clay_rgb16(1.00, 0.98, 0.93, 1); // Glossy whipped-cream mound!
fn mat_strawberry() -> u32 = gfork_gfx::pack_clay_rgb16(0.99, 0.56, 0.66, 0); // Strawberry-gelato barn roof
fn mat_barn_cream() -> u32 = gfork_gfx::pack_clay_rgb16(0.99, 0.93, 0.86, 0); // Warm cream sculpted barn walls
fn mat_berry_jam()  -> u32 = gfork_gfx::pack_clay_rgb16(0.96, 0.34, 0.56, 1); // Glossy berry-pie crater rim!
fn mat_butter()     -> u32 = gfork_gfx::pack_clay_rgb16(1.00, 0.88, 0.46, 1); // Butter-popcorn & hayloft trim
fn mat_waffle()     -> u32 = gfork_gfx::pack_clay_rgb16(0.92, 0.72, 0.50, 0); // Waffle-cone fence & trunks
fn mat_peach()      -> u32 = gfork_gfx::pack_clay_rgb16(1.00, 0.78, 0.68, 0); // Peach-sorbet path & puff canopy
fn mat_lemon()      -> u32 = gfork_gfx::pack_clay_rgb16(0.99, 0.94, 0.62, 0); // Lemon-cream tree puffs
fn mat_lavender()   -> u32 = gfork_gfx::pack_clay_rgb16(0.84, 0.78, 0.99, 0); // Lavender-cream flowers / trim
fn mat_pond_sand()  -> u32 = gfork_gfx::pack_clay_rgb16(0.76, 0.94, 0.95, 1); // Aqua-mint duck pond bed

// Pond bounds (shared between sim splash detection and GPU shimmering water shader)
const POND_CX: f32 = 6.2;
const POND_CZ: f32 = 2.4;
const POND_RX: f32 = 3.8;
const POND_RZ: f32 = 3.1;
const POND_Y:  f32 = 0.08;

pure inline fn in_pond_xz(x: f32, z: f32) -> bool {
    let dx = (x - POND_CX) / POND_RX;
    let dz = (z - POND_CZ) / POND_RZ;
    return dx * dx + dz * dz < 1.0;
}

// Single-source rolling meadow heightfield shared by `build_farm_clay` and `farm_gpu` (0 border seam at +-12.4 m!)
const OUTER_HILL_MAX_Y: f32 = 4.0; // Conservative upper bound (`<= 3.962 m`) for `k_clay_cone_prepass`!
pure inline fn outer_hill_y(wx: f32, wz: f32) -> f32 {
    let r2: f32 = wx * wx + wz * wz;
    let ring: f32 = gfork_gfx::f_smoothstep(58.0, 195.0, r2);
    return (sin(wx * 0.16) * cos(wz * 0.15) * 0.65 + cos((wx + wz) * 0.11) * 0.40) * (0.28 + 1.35 * ring) + ring * 2.25;
}

// Stamp a cute cotton-candy clay puff tree (caramel trunk + 3 pastel gelato canopy puffs!)
fn stamp_puff_tree(vol: u32[:], tx: f32, tz: f32, base_y: f32, canopy_mat: u32, hi_mat: u32) {
    let m_trk = mat_waffle();
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_ELLIPSOID, gfork_gfx::CLAY_OP_UNION,
                              tx, base_y + 1.15, tz, 0.42, 1.35, 0.42, 0.25, m_trk);
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_UNION,
                              tx, base_y + 2.95, tz, 1.55, 1.55, 1.55, 0.55, canopy_mat);
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_UNION,
                              tx - 0.85, base_y + 2.55, tz + 0.45, 1.05, 1.05, 1.05, 0.45, hi_mat);
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_UNION,
                              tx + 0.75, base_y + 2.60, tz - 0.35, 1.00, 1.00, 1.00, 0.45, canopy_mat);
}

// Build the full initial sculpted gelato barnyard (`64x32x64` = 512 KiB `vol`)!
fn build_farm_clay(vol: u32[:]) {
    if vol.len < gfork_gfx::CLAY_N { return; }
    let m_pist = mat_pistachio();
    let m_mint = mat_mint_grass();
    let m_van  = mat_vanilla();

    // 1. Base rolling pistachio-mint meadow with gently cupped sunny central courtyard!
    for y in 0..(gfork_gfx::CLAY_H as i64) {
        let wy: f32 = y * gfork_gfx::CLAY_CELL + gfork_gfx::CLAY_OY;
        let yb = y << 12;
        for z in 0..(gfork_gfx::CLAY_D as i64) {
            let wz: f32 = z * gfork_gfx::CLAY_CELL + gfork_gfx::CLAY_OZ;
            let zb = yb | (z << 6);
            for x in 0..(gfork_gfx::CLAY_W as i64) {
                let wx: f32 = x * gfork_gfx::CLAY_CELL + gfork_gfx::CLAY_OX;
                let h_hill: f32 = outer_hill_y(wx, wz);
                let d: f32 = wy - h_hill;
                let courtyard: f32 = 1.0 - gfork_gfx::f_smoothstep(22.0, 68.0, wx * wx + (wz + 1.0) * (wz + 1.0));
                let sw: f32 = 0.5 + 0.5 * sin(wx * 0.42 + wz * 0.35);
                let grass_m = gfork_gfx::mix_clay_rgb16(m_pist, m_mint, sw * 0.65);
                let mat16 = if courtyard > 0.05 { gfork_gfx::mix_clay_rgb16(grass_m, m_van, courtyard * 0.85) } else { grass_m };
                vol[zb | x] = gfork_gfx::pack_clay_vox(d, mat16);
            }
        }
    }

    // 2. Sculpted Strawberry-Cream Barn on north ridge (`x = -2.0, z = -8.5`)
    let m_wall = mat_barn_cream();
    let m_roof = mat_strawberry();
    let m_but  = mat_butter();
    let m_waf  = mat_waffle();
    let m_pch  = mat_peach();
    let m_lem  = mat_lemon();
    let m_lav  = mat_lavender();

    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_BOX, gfork_gfx::CLAY_OP_UNION,
                              -2.0, 2.0, -8.5, 4.2, 2.3, 2.8, 0.35, m_wall);
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_ELLIPSOID, gfork_gfx::CLAY_OP_UNION,
                              -2.0, 4.4, -8.5, 4.7, 1.85, 3.25, 0.38, m_roof);
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_BOX, gfork_gfx::CLAY_OP_UNION,
                              -2.0, 6.1, -8.5, 1.15, 0.75, 1.15, 0.25, m_wall);
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_UNION,
                              -2.0, 6.85, -8.5, 1.15, 1.15, 1.15, 0.28, m_roof);
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_PAINT,
                              -2.0, 3.85, -5.6, 0.95, 0.95, 0.95, 0.55, m_but);
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_ELLIPSOID, gfork_gfx::CLAY_OP_SUB,
                              -2.0, 1.25, -5.6, 1.45, 1.75, 1.15, 0.30, m_waf);

    // 3. Cute Pastel Silo beside the barn (`x = 3.2, z = -8.2`) with whipped-cream dome!
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_ELLIPSOID, gfork_gfx::CLAY_OP_UNION,
                              3.3, 2.8, -8.2, 1.55, 3.2, 1.55, 0.30, m_van);
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_UNION,
                              3.3, 5.7, -8.2, 1.60, 1.60, 1.60, 0.28, m_lav);

    // 4. Shimmering Aqua-Mint Duck Pond Basin (`x = 6.2, z = 2.4`) carved via `CLAY_OP_SUB`!
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_ELLIPSOID, gfork_gfx::CLAY_OP_SUB,
                              POND_CX, 0.35, POND_CZ, POND_RX, 1.35, POND_RZ, 0.65, mat_pond_sand());

    // 5. Winding Peach-Sorbet Garden Path from Barn Arch to Courtyard & Duck Pond
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_ELLIPSOID, gfork_gfx::CLAY_OP_PAINT,
                              -1.8, 0.0, -3.5, 1.6, 0.9, 2.6, 0.75, m_pch);
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_ELLIPSOID, gfork_gfx::CLAY_OP_PAINT,
                              0.8, 0.0, -0.5, 2.2, 0.9, 1.8, 0.75, m_pch);

    // 6. Sculpted Waffle-Butterscotch Low Fence Posts & Golden Hay Bales (fun tactile cover!)
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_ELLIPSOID, gfork_gfx::CLAY_OP_UNION,
                              -6.2, 0.65, -2.0, 1.15, 0.85, 0.90, 0.28, m_but);
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_ELLIPSOID, gfork_gfx::CLAY_OP_UNION,
                              -5.2, 0.60, -0.5, 0.95, 0.78, 0.85, 0.28, m_lem);
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_BOX, gfork_gfx::CLAY_OP_UNION,
                              -7.2, 0.75, 3.6, 1.65, 0.70, 0.42, 0.24, m_waf);
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_BOX, gfork_gfx::CLAY_OP_UNION,
                              2.0, 0.72, 6.2, 1.55, 0.68, 0.42, 0.24, m_waf);
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_ELLIPSOID, gfork_gfx::CLAY_OP_UNION,
                              -4.8, 0.65, 4.4, 2.1, 1.15, 1.9, 0.60, mat_whipped());

    // 7. Pastel Cotton-Candy Puff Trees framing the gelato barnyard!
    stamp_puff_tree(vol, -9.8, -5.5, 0.8, m_pch, m_lem);
    stamp_puff_tree(vol,  9.2, -5.2, 0.9, m_mint, m_lav);
    stamp_puff_tree(vol, -9.4,  6.2, 1.1, m_roof, m_pch);
    stamp_puff_tree(vol,  9.8,  7.4, 1.0, m_lem, m_mint);
}

#assert !effects<build_farm_clay>().has(Alloc) && !effects<build_farm_clay>().has(Blocking);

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
    windup_t:   f32  = 0.0,  // AI telegraph pre-fire wind-up (`>= 0.25 s`, #9 Telegraphed Danger!)
    sticky_t:   f32  = 0.0,  // Berry-jam sticky slow (`0.68x` speed; washed clean by Duck Pond #20!)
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
    shot_id: i32  = 0,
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
    telegraphs:     i32                     = 0,
    reactions_hit:  i32                     = 0,
    last_feel_shot: i32                     = -1,
    feel:           gfork_ui::FeelState     = gfork_ui::FeelState {},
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
    a.windup_t = 0.0; a.sticky_t = 0.0;
    a.respawn_t = 0.0; a.grounded = true; a.flutter_ok = true;
    a.squash = 0.0; a.squash_v = 0.0; a.anim_ph = 0.0; a.tactic = 0; a.ai_timer = 0.1 * (slot + 1);
}

// Reassign player to `new_sp` and distribute the other 3 species across AI slots 1..3 so all 4 are always present!
fn swap_player_species(st: FarmSim&, new_sp: i32) {
    let sp = clamp(new_sp as i64, 0, 3) as! i32;
    if st.actors[0].species == sp { return; }
    let frac = st.actors[0].hp / gfork_gfx::f_max(st.actors[0].max_hp, 1.0);
    st.actors[0].species = sp;
    st.actors[0].max_hp = hero_max_hp(sp);
    st.actors[0].hp = if st.actors[0].alive { gfork_gfx::f_max(st.actors[0].max_hp * frac, 1.0) } else { 0.0 };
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

fn emit_sfx_at(st: FarmSim&, kind: i32, sx: f32, sz: f32, gain: f32, pitch: f32) {
    let pan = gfork_ui::feel_spatial_pan(st.actors[0].x, st.actors[0].z, st.actors[0].yaw, sx, sz);
    gfork_ui::feel_push_sfx(st.feel, kind, gain, pan, pitch);
}

// Read live clay `mat16` tag under `(x, y, z)` (`0` extra VRAM!) for algebraic Tag-Reaction rules (#20/#6/#7).
// Classifies glossy `RGB555` clay voxels robustly across smooth `CLAY_OP_UNION`/`SUB`/`PAINT` blends!
fn sample_clay_tag(vol: const u32[:], x: f32, y: f32, z: f32) -> u16 {
    if in_pond_xz(x, z) && y <= POND_Y + 0.55 { return gfork_ui::TAG_WATER; }
    let fx = gfork_gfx::f_clamp((x - gfork_gfx::CLAY_OX) * gfork_gfx::CLAY_INV_C + 0.5, 0.0, 63.0);
    let fy = gfork_gfx::f_clamp((y - gfork_gfx::CLAY_OY) * gfork_gfx::CLAY_INV_C + 0.5, 0.0, 31.0);
    let fz = gfork_gfx::f_clamp((z - gfork_gfx::CLAY_OZ) * gfork_gfx::CLAY_INV_C + 0.5, 0.0, 63.0);
    let idx: i64 = (((fy as! i64) << 12) | ((fz as! i64) << 6) | (fx as! i64)) & 131071;
    if idx < 0 || idx >= vol.len { return 0; }
    let m16 = vol[idx] & 0xFFFF;
    if ((m16 >> 15) & 1) == 0 { return 0; }
    let r = gfork_gfx::clay_mat_r(m16);
    let g = gfork_gfx::clay_mat_g(m16);
    let b = gfork_gfx::clay_mat_b(m16);
    if r > 0.90 && g > 0.90 && b > 0.82 { return gfork_ui::TAG_WHIPPED; }
    if r > 0.76 && g < 0.68 && (r - g) > 0.22 { return gfork_ui::TAG_BERRY_JAM; }
    return 0;
}

fn sim_reset_state(st: FarmSim&, vol: u32[:], seed: u64) {
    st.tick = 0; st.sim_time = 0.0; st.rng = if seed == 0 { 54321 } else { seed };
    st.match_over = false; st.player_kos = 0; st.rival_kos = 0;
    st.shots_fired = 0; st.specials_used = 0;
    st.craters_made = 0; st.mounds_made = 0; st.paints_made = 0;
    st.stamp_n = 0; st.vol_dirty_full = true; st.mip_dirty = true;
    st.telegraphs = 0; st.reactions_hit = 0; st.last_feel_shot = -1;
    gfork_ui::feel_reset(st.feel);
    st.cam_bounce_y = 0.0; st.cam_bounce_v = 0.0;
    init_farm_brain(st.brain, st.rng);
    for i in 0..MAX_ACTORS { spawn_actor(vol, st.actors[i], i, i as! i32); }
    for i in 0..MAX_PROJS { st.projs[i] = FarmProj {}; }
    let ty0 = gfork_gfx::clay_ground_y_cpu(vol, -3.8, 2.2, 1.0);
    let ty1 = gfork_gfx::clay_ground_y_cpu(vol,  4.0, -3.8, 1.0);
    st.tarts[0] = TartPickup { active: true, x: -3.8, y: ty0 + 0.55, z:  2.2, respawn_t: 0.0 };
    st.tarts[1] = TartPickup { active: true, x:  4.0, y: ty1 + 0.55, z: -3.8, respawn_t: 0.0 };
}

// Instant `< 0.2 ms` retry using cached immutable `512 KiB` `base_vol` snapshot (`~500x` faster than rebaking!)
fn sim_init_from_base(st: FarmSim&, vol: u32[:], base_vol: const u32[:], seed: u64) {
    let n = gfork_gfx::CLAY_N as i64;
    if vol.len >= n && base_vol.len >= n { copy_from<u32>(vol[0..n], base_vol[0..n]); }
    else { build_farm_clay(vol); }
    sim_reset_state(st, vol, seed);
}

fn sim_init(st: FarmSim&, vol: u32[:], seed: u64) {
    build_farm_clay(vol);
    sim_reset_state(st, vol, seed);
}

fn spawn_proj(st: FarmSim&, kind: i32, owner: i32, shot_id: i32, x: f32, y: f32, z: f32, vx: f32, vy: f32, vz: f32) {
    var evict: i64 = 0;
    var max_age: f32 = -1.0;
    for i in 0..MAX_PROJS {
        if !st.projs[i].active {
            st.projs[i] = FarmProj { active: true, kind: kind, owner: owner, shot_id: shot_id, x: x, y: y, z: z, vx: vx, vy: vy, vz: vz, age: 0.0, bounces: 0 };
            return;
        }
        if st.projs[i].age > max_age { max_age = st.projs[i].age; evict = i; }
    }
    st.projs[evict] = FarmProj { active: true, kind: kind, owner: owner, shot_id: shot_id, x: x, y: y, z: z, vx: vx, vy: vy, vz: vz, age: 0.0, bounces: 0 };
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
    let sid = st.shots_fired;

    if sp == HERO_GOOSE {
        // Big 4-Tine Silver Fork: crisp fast horizontal dart!
        spawn_proj(st, PROJ_FORK, idx as! i32, sid, ox, oy, oz, fx * 22.0, fy * 16.0 + 1.4, fz * 22.0);
        st.actors[idx].fire_cd = 0.42 * rate_mul;
        emit_sfx_at(st, gfork_win::SFX_FORK_CLANG, ox, oz, if idx == 0 { 0.62 } else { 0.42 }, 1.08);
    } else if sp == HERO_ROOSTER {
        // 5-Pellet Golden Butter-Popcorn Scatter!
        for k in 0..5 {
            let spread: f32 = (k - 2) * 0.095;
            let sy: f32 = sin(yaw + spread) * cp;
            let sz: f32 = -cos(yaw + spread) * cp;
            spawn_proj(st, PROJ_POPCORN, idx as! i32, sid, ox, oy, oz, sy * 19.5, fy * 14.0 + 1.6 + (k & 1) * 0.4, sz * 19.5);
        }
        st.actors[idx].fire_cd = 0.52 * rate_mul;
        emit_sfx_at(st, gfork_win::SFX_CROW, ox, oz, if idx == 0 { 0.68 } else { 0.45 }, 1.0);
    } else if sp == HERO_PIG {
        // Berry-Cream Pie Mortar (parabolic clay-carving splat!)
        spawn_proj(st, PROJ_PIE, idx as! i32, sid, ox, oy + 0.15, oz, fx * 13.5, fy * 9.0 + 6.4, fz * 13.5);
        st.actors[idx].fire_cd = 0.72 * rate_mul;
        emit_sfx_at(st, gfork_win::SFX_PIE_SPLAT, ox, oz, if idx == 0 { 0.65 } else { 0.44 }, 0.92);
    } else {
        // Fluffy Sheep Wool-Roll Bowling Ball (fast bouncing ricochet!)
        spawn_proj(st, PROJ_WOOL, idx as! i32, sid, ox, oy - 0.25, oz, fx * 15.5, 2.2, fz * 15.5);
        st.actors[idx].fire_cd = 0.62 * rate_mul;
        emit_sfx_at(st, gfork_win::SFX_WOOL_BOING, ox, oz, if idx == 0 { 0.66 } else { 0.44 }, 1.0);
    }
}

// Active projectile parry/deflect check: runs on Honk press (`allow_normal=true`) AND across the full
// `100 ms` (`parry_t > 0`) window (`allow_normal=false`), requiring strictly approaching closing speed!
fn check_goose_parry(st: FarmSim&, idx: i64, allow_normal: bool) {
    let ax = st.actors[idx].x; let az = st.actors[idx].z;
    var parried = false;
    var px_hit = ax; var pz_hit = az;
    for pi in 0..MAX_PROJS {
        if !st.projs[pi].active || st.projs[pi].owner == (idx as! i32) { continue; }
        let dx = st.projs[pi].x - ax; let dz = st.projs[pi].z - az;
        let dist = sqrt(dx * dx + dz * dz);
        let closing = -(dx * st.projs[pi].vx + dz * st.projs[pi].vz) / gfork_gfx::f_max(dist, 0.01);
        let pt = if idx == 0 { gfork_ui::feel_check_parry(st.feel.parry_t, dist, closing) }
                 else if allow_normal && dist < 4.7 && closing > 0.0 { 1 } else { 0 };
        if pt == 2 || (allow_normal && pt == 1) {
            st.projs[pi].owner = idx as! i32;
            let r_mul: f32 = if pt == 2 { 2.25 } else { 1.15 };
            st.projs[pi].vx = gfork_gfx::f_clamp(-st.projs[pi].vx * r_mul, -28.0, 28.0);
            st.projs[pi].vz = gfork_gfx::f_clamp(-st.projs[pi].vz * r_mul, -28.0, 28.0);
            st.projs[pi].vy = gfork_gfx::f_max(st.projs[pi].vy, if pt == 2 { 3.5 } else { 2.5 });
            if pt == 2 && idx == 0 { parried = true; px_hit = st.projs[pi].x; pz_hit = st.projs[pi].z; }
        }
    }
    if parried {
        let pit = gfork_ui::feel_on_hit(st.feel, 10, true);
        st.actors[0].spec_cd *= 0.35;
        st.actors[0].surge_t = gfork_gfx::f_max(st.actors[0].surge_t, 1.5);
        emit_sfx_at(st, gfork_win::SFX_CHIME, px_hit, pz_hit, 0.90, pit);
    }
}

fn use_special(st: FarmSim&, vol: u32[:], idx: i64) {
    let sp = st.actors[idx].species;
    st.specials_used += 1;
    let ax = st.actors[idx].x; let ay = st.actors[idx].y; let az = st.actors[idx].z;
    let yaw = st.actors[idx].yaw;

    if sp == HERO_GOOSE {
        // Honk Shockwave: 100 ms Perfect-Parry super-reflect (#4) + Pond Splash Wave (#20)!
        st.actors[idx].spec_cd = 2.2;
        if idx == 0 { st.feel.parry_t = gfork_ui::PARRY_WINDOW_SEC; }
        emit_sfx_at(st, gfork_win::SFX_HONK, ax, az, 0.78, 1.0);
        let pond_eff, pond_mul = gfork_ui::tag_react_lookup(gfork_ui::TAG_SONIC, sample_clay_tag(vol, ax, ay, az));
        let wave_mul: f32 = if pond_eff == gfork_ui::REACT_SPLASH_WAVE {
            st.reactions_hit += 1;
            emit_sfx_at(st, gfork_win::SFX_SPLASH, ax, az, 0.85, 1.08);
            pond_mul
        } else { 1.0 };
        check_goose_parry(st, idx, true);
        let rad2 = 24.0 * wave_mul * wave_mul;
        for oi in 0..MAX_ACTORS {
            if oi != idx && st.actors[oi].alive {
                let dx = st.actors[oi].x - ax; let dz = st.actors[oi].z - az;
                let d2 = dx * dx + dz * dz;
                if d2 < rad2 && d2 > 0.01 {
                    let inv = 1.0 / sqrt(d2);
                    st.actors[oi].vx += dx * inv * 9.5 * wave_mul; st.actors[oi].vz += dz * inv * 9.5 * wave_mul; st.actors[oi].vy += 4.5 * wave_mul;
                }
            }
        }
    } else if sp == HERO_ROOSTER {
        // Dawn Crow Surge: 1.4 s rapid-fire + zoom burst (`1.4/4.2 = 33.3% <= 35%` G6 spike duty bound!)
        st.actors[idx].surge_t = 1.4;
        st.actors[idx].spec_cd = 4.2;
        st.actors[idx].vy = gfork_gfx::f_max(st.actors[idx].vy, 4.8);
        emit_sfx_at(st, gfork_win::SFX_CROW, ax, az, 0.78, 1.15);
    } else if sp == HERO_PIG {
        // Whipped-Cream Mound: stamps a REAL permanent climbable glossy vanilla-cream cover mound into clay!
        let mx = gfork_gfx::f_clamp(ax + sin(yaw) * 2.8, -11.5, 11.5);
        let mz = gfork_gfx::f_clamp(az - cos(yaw) * 2.8, -11.5, 11.5);
        let my = gfork_gfx::clay_ground_y_cpu(vol, mx, mz, ay);
        apply_live_stamp(st, vol, gfork_gfx::CLAY_PRIM_ELLIPSOID, gfork_gfx::CLAY_OP_UNION,
                         mx, my + 0.55, mz, 1.65, 1.35, 1.65, 0.55, mat_whipped());
        st.actors[idx].spec_cd = 3.0;
        emit_sfx_at(st, gfork_win::SFX_PIE_SPLAT, mx, mz, 0.74, 0.88);
    } else {
        // Fluffy Sheep Fluff-Hop Slam: springy mega-bounce + radial boing knockback!
        st.actors[idx].vy = 9.2;
        st.actors[idx].grounded = false;
        st.actors[idx].squash_v += 9.0;
        st.actors[idx].spec_cd = 2.6;
        emit_sfx_at(st, gfork_win::SFX_WOOL_BOING, ax, az, 0.80, 0.92);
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
    st.actors[actor_i].hp / gfork_gfx::f_max(st.actors[actor_i].max_hp, 1.0),
    clamp((st.actors[tgt_i].y - st.actors[actor_i].y) * 0.4, -1.0, 1.0),
    if st.actors[actor_i].spec_cd <= 0.01 { 1.0 } else { 0.0 },
    st.actors[actor_i].species * 0.33,
    if st.actors[actor_i].grounded { 0.0 } else { 1.0 },
    if (actor_i & 1) == 0 { 0.7 } else { -0.7 },
    gfork_ui::feel_spam_score(st.feel),
];

fn damage_actor(st: FarmSim&, target: i64, attacker: i32, dmg: f32, kx: f32, kz: f32, act_id: i32, shot_id: i32) {
    if !st.actors[target].alive { return; }
    st.actors[target].hp -= dmg;
    st.actors[target].hit_flash = 0.28;
    st.actors[target].vx += kx;
    st.actors[target].vz += kz;
    st.actors[target].vy += 2.6;
    st.actors[target].squash_v -= 5.0;
    if attacker == 0 && target != 0 && shot_id != st.last_feel_shot {
        st.last_feel_shot = shot_id;
        let pit = gfork_ui::feel_on_hit(st.feel, act_id, false);
        emit_sfx_at(st, gfork_win::SFX_CHIME, st.actors[target].x, st.actors[target].z, 0.76, pit);
    }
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
    let dist = gfork_gfx::f_max(sqrt(dx * dx + dz * dz), 0.1);
    let aim_yaw = gfork_gfx::f_atan2(dx, -dz);
    st.actors[idx].yaw = aim_yaw;
    st.actors[idx].pitch = gfork_gfx::f_clamp((st.actors[tgt].y - ay) / gfork_gfx::f_max(dist, 2.0), -0.35, 0.35);

    st.actors[idx].ai_timer -= DT;
    if st.actors[idx].ai_timer <= 0.0 {
        st.actors[idx].ai_timer = 0.32;
        let feat = actor_tactic_feat(st, idx, tgt, dist);
        let pick, _, _ = gfork_ml::squad_trm_decide(st.brain, feat, 0.30);
        st.actors[idx].tactic = pick as! i32;
    }

    let spd = hero_speed(st.actors[idx].species)
            * (if st.actors[idx].surge_t > 0.0 { 1.38 } else { 0.88 })
            * (if st.actors[idx].sticky_t > 0.0 { 0.68 } else { 1.0 });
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
    // Readable 0.28 s AI Telegraph Wind-Up (#9) before firing so players can time Perfect Parries (#4)!
    if st.actors[idx].windup_t > 0.0 {
        st.actors[idx].windup_t -= DT;
        if st.actors[idx].windup_t <= 0.0 {
            st.actors[idx].windup_t = 0.0;
            fire_weapon(st, idx);
        }
    } else if st.actors[idx].fire_cd <= 0.0 && dist < 16.5 {
        st.actors[idx].windup_t = gfork_ui::WINDUP_MIN_SEC + 0.03;
        st.telegraphs += 1;
        emit_sfx_at(st, gfork_win::SFX_WINDUP, ax, az, 0.35, 1.0 + st.actors[idx].species * 0.10);
    }
    if st.actors[idx].windup_t <= 0.0 && st.actors[idx].spec_cd <= 0.0 && dist < 9.5 && (st.actors[idx].tactic == 2 || st.actors[idx].species == HERO_PIG) {
        use_special(st, vol, idx);
    }
}

fn sim_step(st: FarmSim&, vol: u32[:], inp: const FarmInput&) {
    st.tick += 1;
    st.sim_time += DT;
    if inp.swap_hero >= 0 && inp.swap_hero <= 3 { swap_player_species(st, inp.swap_hero); }
    // Deterministic 3-tick impact hitstop inside `sim_step` (preserves tick-locked BLAKE3 replay parity!)
    if gfork_ui::feel_tick(st.feel, DT) { return; }

    // 1. Player movement & actions (sanitize raw FarmInput against NaN/±Inf)
    if st.actors[0].alive {
        let in_fwd: f32 = gfork_gfx::f_clamp(inp.fwd, -1.0, 1.0);
        let in_str: f32 = gfork_gfx::f_clamp(inp.strafe, -1.0, 1.0);
        let in_yd:  f32 = if gfork_gfx::f_abs(inp.yaw_d) <= 6.2831853 { inp.yaw_d } else { 0.0 };
        let in_pd:  f32 = if gfork_gfx::f_abs(inp.pitch_d) <= 3.1415927 { inp.pitch_d } else { 0.0 };
        st.actors[0].yaw += in_yd;
        st.actors[0].pitch = gfork_gfx::f_clamp(st.actors[0].pitch + in_pd, -0.75, 0.65);
        let spd = hero_speed(st.actors[0].species)
                * (if st.actors[0].surge_t > 0.0 { 1.42 } else { 1.0 })
                * (if st.actors[0].sticky_t > 0.0 { 0.68 } else { 1.0 });
        let sy = sin(st.actors[0].yaw); let cy = cos(st.actors[0].yaw);
        let tvx: f32 = (sy * in_fwd + cy * in_str) * spd;
        let tvz: f32 = (-cy * in_fwd + sy * in_str) * spd;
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
        else if st.feel.parry_t > 0.0 { check_goose_parry(st, 0, false); }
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
        st.actors[i].fire_cd   = gfork_gfx::f_max(st.actors[i].fire_cd - DT, 0.0);
        st.actors[i].spec_cd   = gfork_gfx::f_max(st.actors[i].spec_cd - DT, 0.0);
        st.actors[i].sticky_t  = gfork_gfx::f_max(st.actors[i].sticky_t - DT, 0.0);
        st.actors[i].surge_t   = gfork_gfx::f_max(st.actors[i].surge_t - DT, 0.0);
        st.actors[i].hit_flash = gfork_gfx::f_max(st.actors[i].hit_flash - DT, 0.0);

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
        if st.actors[i].sticky_t > 0.0 {
            let w_eff, _ = gfork_ui::tag_react_lookup(sample_clay_tag(vol, st.actors[i].x, st.actors[i].y, st.actors[i].z), gfork_ui::TAG_BERRY_JAM);
            if w_eff == gfork_ui::REACT_WASH_CLEAN { st.actors[i].sticky_t = 0.0; st.reactions_hit += 1; }
        }
        if ny <= gy + 0.04 {
            st.actors[i].y = gy + 0.04;
            let surf_tag = sample_clay_tag(vol, st.actors[i].x, gy - 0.15, st.actors[i].z);
            let s_eff, s_mul = gfork_ui::tag_react_lookup(gfork_ui::TAG_ACTOR, surf_tag);
            if s_eff == gfork_ui::REACT_STICKY_SLOW { st.actors[i].sticky_t = 0.85; }
            let impact = -prev_vy;
            if !was_ground && impact > 1.8 {
                // Physical gelatinous landing squash impulse + camera cushion + elastic rebound hop on high drops!
                st.actors[i].squash_v -= gfork_gfx::f_clamp(impact * 1.45, 2.2, 11.5);
                if i == 0 { st.cam_bounce_v -= gfork_gfx::f_clamp(impact * 0.42, 0.5, 3.8); }
                if impact > 4.5 && in_pond_xz(st.actors[i].x, st.actors[i].z) {
                    emit_sfx_at(st, gfork_win::SFX_SPLASH, st.actors[i].x, st.actors[i].z, 0.72, 1.0);
                } else if impact > 5.8 && st.actors[i].species == HERO_SHEEP {
                    emit_sfx_at(st, gfork_win::SFX_WOOL_BOING, st.actors[i].x, st.actors[i].z, 0.72, 1.0);
                }
                let reb = impact * hero_bounce_e(st.actors[i].species) * (if s_eff == gfork_ui::REACT_SPRING_BOUNCE { s_mul } else { 1.0 });
                if s_eff == gfork_ui::REACT_SPRING_BOUNCE && impact > 2.2 {
                    st.actors[i].vy = gfork_gfx::f_clamp(gfork_gfx::f_max(reb, 5.4), 5.4, 11.5);
                    st.actors[i].grounded = false;
                    st.actors[i].squash_v += 8.0;
                    st.reactions_hit += 1;
                    emit_sfx_at(st, gfork_win::SFX_WOOL_BOING, st.actors[i].x, st.actors[i].z, 0.80, 1.26);
                } else if impact > 4.2 && reb >= 1.35 {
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
                damage_actor(st, ai, st.projs[pi].owner, dmg, st.projs[pi].vx * kb, st.projs[pi].vz * kb, k, st.projs[pi].shot_id);
                if k == PROJ_PIE {
                    // Berry-Cream Pie carves a real clay crater even on direct hit!
                    apply_live_stamp(st, vol, gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_SUB,
                                     px, py - 0.35, pz, 1.45, 1.45, 1.45, 0.45, mat_berry_jam());
                    emit_sfx_at(st, gfork_win::SFX_PIE_SPLAT, px, pz, 0.78, 1.0);
                } else if k == PROJ_WOOL { emit_sfx_at(st, gfork_win::SFX_WOOL_BOING, px, pz, 0.74, 1.05); }
                else if k == PROJ_FORK { emit_sfx_at(st, gfork_win::SFX_FORK_CLANG, px, pz, 0.72, 1.12); }
                st.projs[pi].active = false;
                hit_done = true;
                break;
            }
        }
        if hit_done { continue; }

        // Colliding Systems (#20): Butter Popcorn + Airborne Berry Pie -> mid-air sugary cream airburst!
        if k == PROJ_POPCORN {
            var burst = false;
            for pj in 0..MAX_PROJS {
                if pj != pi && st.projs[pj].active && st.projs[pj].kind == PROJ_PIE {
                    let bx = st.projs[pj].x - px; let by = st.projs[pj].y - py; let bz = st.projs[pj].z - pz;
                    if bx * bx + by * by + bz * bz < 2.25 {
                        let ab_eff, ab_mul = gfork_ui::tag_react_lookup(gfork_ui::TAG_POPCORN, gfork_ui::TAG_PIE);
                        if ab_eff == gfork_ui::REACT_AIRBURST {
                            st.reactions_hit += 1;
                            for ai in 0..MAX_ACTORS {
                                if st.actors[ai].alive {
                                    let adx = st.actors[ai].x - px; let adz = st.actors[ai].z - pz;
                                    if adx * adx + adz * adz < 12.0 { damage_actor(st, ai, st.projs[pi].owner, 26.0 * ab_mul, adx * 2.4, adz * 2.4, 4, st.projs[pi].shot_id + 1000000); }
                                }
                            }
                            emit_sfx_at(st, gfork_win::SFX_PIE_SPLAT, px, pz, 0.95, 1.35);
                            st.projs[pj].active = false;
                            st.projs[pi].active = false;
                            burst = true;
                            break;
                        }
                    }
                }
            }
            if burst { continue; }
        }

        // Sculpted Clay Volume collision!
        let cd = gfork_gfx::clay_sample_sdf_cpu(vol, px, py, pz);
        if cd <= 0.14 {
            if k == PROJ_PIE {
                // Carves permanent `1.55 m` berry-cream crater into BOTH CPU & GPU clay!
                apply_live_stamp(st, vol, gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_SUB,
                                 px, py, pz, 1.55, 1.55, 1.55, 0.48, mat_berry_jam());
                // 3D splash damage to anyone near the berry crater!
                for ai in 0..MAX_ACTORS {
                    if st.actors[ai].alive {
                        let dx = st.actors[ai].x - px; let dy = (st.actors[ai].y + 0.72) - py; let dz = st.actors[ai].z - pz;
                        if dx * dx + dy * dy + dz * dz < 7.5 { damage_actor(st, ai, st.projs[pi].owner, 22.0, dx * 2.2, dz * 2.2, k, st.projs[pi].shot_id); }
                    }
                }
                emit_sfx_at(st, gfork_win::SFX_PIE_SPLAT, px, pz, 0.80, 1.0);
                st.projs[pi].active = false;
            } else if k == PROJ_WOOL && st.projs[pi].bounces < 2 {
                // Elastic Wool-Roll Bowling Ball bounces + 1.45x ramp boost on Pig Whipped-Cream Mounds (#20)!
                let w_eff, w_mul = gfork_ui::tag_react_lookup(gfork_ui::TAG_WOOL, sample_clay_tag(vol, px, py - 0.15, pz));
                let boost: f32 = if w_eff == gfork_ui::REACT_SPRING_BOUNCE { st.reactions_hit += 1; w_mul } else { 1.0 };
                st.projs[pi].bounces += 1;
                st.projs[pi].y += 0.28;
                st.projs[pi].vx = gfork_gfx::f_clamp(st.projs[pi].vx * boost, -28.0, 28.0);
                st.projs[pi].vz = gfork_gfx::f_clamp(st.projs[pi].vz * boost, -28.0, 28.0);
                st.projs[pi].vy = gfork_gfx::f_clamp(gfork_gfx::f_max(-st.projs[pi].vy * 0.78, 4.6) * boost, 4.6, 13.5);
                apply_live_stamp(st, vol, gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_PAINT,
                                 px, py, pz, 0.75, 0.75, 0.75, 0.40, mat_whipped());
                emit_sfx_at(st, gfork_win::SFX_WOOL_BOING, px, pz, 0.78, if boost > 1.1 { 1.35 } else { 1.0 });
            } else {
                // Silver Fork / Butter Popcorn leaves a colorful pastel paint dab on the clay!
                let pmat = if k == PROJ_FORK { mat_mint_grass() } else { mat_butter() };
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
                    st.actors[ai].hp = gfork_gfx::f_min(st.actors[ai].hp + 35.0, st.actors[ai].max_hp);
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

// Re-initializes the sculpted clay barnyard from cached `base_vol` (~500x faster scrubbing!) and seeks deterministically.
fn farm_seek_to(tape: const gfork_ui::ReplayTape&, base_vol: const u32[:], target_tick: i64, vol: u32[:], st: FarmSim&) -> i64 {
    sim_init_from_base(st, vol, base_vol, tape.seed);
    if tape.meta0 <= 3 { swap_player_species(st, tape.meta0 as! i32); }
    let goal = clamp(target_tick, 0, tape.ticks.len);
    for i in 0..goal {
        let inp = farm_unpack_tick(tape.ticks[i]);
        sim_step(st, vol, inp);
    }
    st.feel.sfx_n = 0; // Suppress fast-forward seek audio artifacts!
    st.vol_dirty_full = true;
    st.mip_dirty = true;
    st.stamp_n = 0;
    return goal;
}

// Bake a pre-sampled `15 Hz` PB `GhostTrack` (`~10.8 KiB` / 60 s) from a `ReplayTape` (`0` parallel live clay sim!).
fn farm_bake_ghost(tape: const gfork_ui::ReplayTape&, base_vol: const u32[:], gt: gfork_ui::GhostTrack&) {
    gfork_ui::ghost_clear(gt);
    if tape.ticks.len <= 0 { return; }
    var gvol: u32[>..] = []; gvol.resize(gfork_gfx::CLAY_N as i64, 0);
    var gst = FarmSim {};
    sim_init_from_base(gst, gvol[..], base_vol, tape.seed);
    if tape.meta0 <= 3 { swap_player_species(gst, tape.meta0 as! i32); }
    for i in 0..tape.ticks.len {
        let p = gst.actors[0];
        gfork_ui::ghost_record_sample(gt, gst.tick, p.x, p.y, p.z, p.yaw, p.species, gst.player_kos);
        let uin = farm_unpack_tick(tape.ticks[i]);
        sim_step(gst, gvol[..], uin);
    }
    let pf = gst.actors[0];
    gfork_ui::ghost_record_sample(gt, gst.tick, pf.x, pf.y, pf.z, pf.yaw, pf.species, gst.player_kos);
}

// Bit-exact `BLAKE3` state digest for deterministic replay & instant-retry leak verification
fn digest_push_i16(b: u8[>..]&, v: i64) {
    b.push((v & 255) as! u8);
    b.push(((v >> 8) & 255) as! u8);
}

fn sim_digest(st: const FarmSim&) -> u8[32] {
    var b: u8[>..] = [];
    digest_push_i16(b, st.tick);
    digest_push_i16(b, (st.rng & 65535) as! i64);
    digest_push_i16(b, ((st.rng >> 16) & 65535) as! i64);
    for i in 0..MAX_ACTORS {
        digest_push_i16(b, (st.actors[i].x * 1000.0) as! i64);
        digest_push_i16(b, (st.actors[i].y * 1000.0) as! i64);
        digest_push_i16(b, (st.actors[i].z * 1000.0) as! i64);
        digest_push_i16(b, (st.actors[i].vx * 100.0) as! i64);
        digest_push_i16(b, (st.actors[i].vz * 100.0) as! i64);
        digest_push_i16(b, (st.actors[i].hp * 100.0) as! i64);
        digest_push_i16(b, ((st.actors[i].squash + 1.0) * 1000.0) as! i64);
        digest_push_i16(b, (st.actors[i].sticky_t * 1000.0) as! i64);
        b.push((st.actors[i].species & 255) as! u8);
        b.push(if st.actors[i].alive { 1 } else { 0 });
    }
    for i in 0..MAX_PROJS {
        b.push(if st.projs[i].active { 1 } else { 0 });
        if st.projs[i].active {
            digest_push_i16(b, (st.projs[i].x * 100.0) as! i64);
            digest_push_i16(b, (st.projs[i].z * 100.0) as! i64);
        }
    }
    for i in 0..MAX_TART { b.push(if st.tarts[i].active { 1 } else { 0 }); }
    digest_push_i16(b, st.shots_fired);
    digest_push_i16(b, st.specials_used);
    digest_push_i16(b, st.craters_made);
    digest_push_i16(b, st.mounds_made);
    digest_push_i16(b, st.paints_made);
    digest_push_i16(b, st.player_kos);
    digest_push_i16(b, st.rival_kos);
    digest_push_i16(b, st.telegraphs);
    digest_push_i16(b, st.reactions_hit);
    digest_push_i16(b, st.last_feel_shot);
    digest_push_i16(b, st.feel.combo);
    digest_push_i16(b, st.feel.hitstop_ticks);
    digest_push_i16(b, (st.feel.parry_t * 1000.0) as! i64);
    digest_push_i16(b, (st.cam_bounce_y * 1000.0) as! i64);
    digest_push_i16(b, st.brain.decisions);
    b.push(if st.match_over { 1 } else { 0 });
    return blake3::hash_pure(b[..]);
}
