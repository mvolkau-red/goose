// FORKY-GOOSE: "GFORK COVE" — Open Coastal Summer Anime Sanctuary World (`examples/forky_goose/world.goose`)
// Analytic continuous heightfield + crystal turquoise coral lagoon + coastal boardwalk/railway +
// mirror rain-puddle lane + sculpted cedar hipped pavilion + wooden arch cove bridge + 5 Ghibli puff trees.
// Identical `terrain_h(x, z)` shared by CPU physics and GPU raymarching -> 0 CPU/GPU desync!
namespace world;

import std, math;
import gfork_gfx from "../../packages/gfork_gfx";

const WATER_Y:      f32 = 0.0;
const ARENA_LIM:    f32 = 34.0;
const MAX_TREES:    i64 = 5;
const MAX_PUDDLES:  i64 = 5;
const MAX_PICKUPS:  i64 = 6;

// Pavilion bounds (sculpted Japanese coastal timber hipped-pyramid overlook deck)
const PAV_CX: f32 = -10.5;
const PAV_CZ: f32 = -9.0;
const PAV_HX: f32 = 3.4;
const PAV_HZ: f32 = 2.8;
const PAV_FLOOR_Y: f32 = 2.65;
const PAV_ROOF_Y:  f32 = 5.45;
const PAV_ROOF_EX: f32 = 4.45; // PAV_HX (3.4) + 1.05 eave overhang
const PAV_ROOF_EZ: f32 = 3.85; // PAV_HZ (2.8) + 1.05 eave overhang
const PAV_RIDGE_X: f32 = 0.85;

// Wooden arch bridge spanning the crystal turquoise lagoon to the rocky coral islet
const BRG_X0: f32 = 11.2;
const BRG_X1: f32 = 22.8;
const BRG_CZ: f32 = 8.5;
const BRG_HZ: f32 = 1.45;

// Coastal timber railway / sunlit boardwalk running along x = -3.8 + 1.8*sin(z*0.09)
const LANE_Y: f32 = 2.08;

struct TreeSpec {
    x:        f32  = 0.0,
    z:        f32  = 0.0,
    trunk_h:  f32  = 4.2,
    canopy_r: f32  = 3.1,
    is_clue:  bool = false, // Grand Overlook Tree with subtle 4-tine Gfork branch silhouette!
}

struct PuddleSpec {
    x:       f32  = 0.0,
    z:       f32  = 0.0,
    rx:      f32  = 2.6,
    rz:      f32  = 1.8,
    y:       f32  = 2.09,
    is_clue: bool = false, // Tranquil shrine puddle revealing subtle inverted Gfork rune!
}

const PICKUP_BREAD:  i32 = 0; // Golden Breadcrumb Heal (+35 HP)
const PICKUP_PLUME:  i32 = 1; // Sky-Plume Feather Shield (+30 Shield)
const PICKUP_FORKS:  i32 = 2; // Gleaming Silver Fork Quiver (+6 Forks)

struct PickupSpec {
    x:    f32 = 0.0,
    y:    f32 = 2.5,
    z:    f32 = 0.0,
    kind: i32 = 0,
}

pure inline fn lane_center_x(z: f32) -> f32 = -3.8 + 1.85 * sin(z * 0.095);

// Single-source-of-truth analytic coastal headland heightfield (called directly by BOTH CPU & GPU `#gpu::kernel`!)
pure inline fn terrain_h(x: f32, z: f32) -> f32 {
    let hx = (x + 5.2) / 21.5;
    let hz = (z + 2.5) / 20.0;
    let r_head = sqrt(hx * hx + hz * hz);
    let head = 2.55 * (1.0 - gfork_gfx::f_smoothstep(0.62, 1.18, r_head));

    let hills = 0.72 * sin(x * 0.13 + 0.4) * cos(z * 0.12 - 0.3)
              + 0.38 * sin(x * 0.27 - z * 0.21 + 1.1)
              + 0.18 * cos(x * 0.49 + z * 0.41);
    let meadow = head + hills * (1.0 - gfork_gfx::f_smoothstep(0.85, 1.35, r_head));

    let ridge_w = 2.4 * gfork_gfx::f_smoothstep(-16.0, -25.0, x) * (1.0 - gfork_gfx::f_smoothstep(14.0, 24.0, z));
    let ridge_n = 2.8 * gfork_gfx::f_smoothstep(-15.5, -24.5, z) * (1.0 - gfork_gfx::f_smoothstep(12.0, 22.0, x));

    let lx = (x - 16.5) / 14.0;
    let lz = (z - 9.5) / 13.5;
    let lagoon_cut = -2.85 * (1.0 - gfork_gfx::f_smoothstep(0.55, 1.22, sqrt(lx * lx + lz * lz)));

    let ix = (x - 24.5) / 5.4;
    let iz = (z - 8.5) / 5.0;
    let islet = 2.45 * (1.0 - gfork_gfx::f_smoothstep(0.35, 1.05, sqrt(ix * ix + iz * iz)));

    let sx = (x - 15.8) / 2.2;
    let sz = (z - 16.2) / 2.0;
    let stack = 2.35 * (1.0 - gfork_gfx::f_smoothstep(0.28, 0.92, sqrt(sx * sx + sz * sz)));

    let outer_sea = -3.2 * gfork_gfx::f_smoothstep(29.0, 44.0, sqrt(x * x + z * z));
    var y = meadow + ridge_w + ridge_n + lagoon_cut + islet + stack + outer_sea;

    let d_lane = gfork_gfx::f_abs(x - lane_center_x(z));
    let lane_m = (1.0 - gfork_gfx::f_smoothstep(1.9, 4.4, d_lane))
               * (1.0 - gfork_gfx::f_smoothstep(11.5, 16.5, gfork_gfx::f_abs(z)));
    y = y + (LANE_Y - y) * lane_m;

    let dp = gfork_gfx::f_max(gfork_gfx::f_abs(x - PAV_CX) - 4.2, gfork_gfx::f_abs(z - PAV_CZ) - 3.6);
    let pav_m = 1.0 - gfork_gfx::f_smoothstep(0.0, 2.8, dp);
    y = y + ((PAV_FLOOR_Y - 0.15) - y) * pav_m;
    return y;
}

pure inline fn bridge_deck_y(x: f32) -> f32 {
    let t = gfork_gfx::f_clamp01((x - BRG_X0) / (BRG_X1 - BRG_X0));
    return 1.32 + sin(t * 3.14159265) * 1.15;
}

pure inline fn pav_roof_u(lx: f32, lz: f32) -> f32 {
    let ux = gfork_gfx::f_max(gfork_gfx::f_abs(lx) - PAV_RIDGE_X, 0.0) / (PAV_ROOF_EX - PAV_RIDGE_X);
    let uz = gfork_gfx::f_abs(lz) / PAV_ROOF_EZ;
    return gfork_gfx::f_clamp01(gfork_gfx::f_max(ux, uz));
}

pure inline fn pav_roof_y(lx: f32, lz: f32) -> f32 {
    let u = pav_roof_u(lx, lz);
    // Graceful Japanese coastal hipped-pyramid slope (`+2.10 m` peak with concave sori eaves flare!)
    return PAV_ROOF_Y + 0.14 + 2.10 * (1.0 - u) * (1.0 - 0.22 * u);
}

// Effective walkable ground height (exact CPU/GPU parity on terrain, bridge, & hipped wooden pavilion roof!)
pure fn walkable_y(x: f32, z: f32, cur_y: f32) -> f32 {
    var gy = terrain_h(x, z);
    if gy < -0.35 { gy = -0.35; }
    if x >= BRG_X0 - 0.4 && x <= BRG_X1 + 0.4 && gfork_gfx::f_abs(z - BRG_CZ) <= BRG_HZ {
        let by = bridge_deck_y(x);
        if cur_y >= by - 0.75 && by > gy { gy = by; }
    }
    let px_a = gfork_gfx::f_abs(x - PAV_CX);
    let pz_a = gfork_gfx::f_abs(z - PAV_CZ);
    if px_a <= PAV_HX && pz_a <= PAV_HZ && PAV_FLOOR_Y > gy { gy = PAV_FLOOR_Y; }
    if cur_y >= PAV_ROOF_Y - 0.10 && px_a <= PAV_ROOF_EX && pz_a <= PAV_ROOF_EZ {
        let roof_top = pav_roof_y(x - PAV_CX, z - PAV_CZ);
        if roof_top > gy && cur_y >= roof_top - 0.42 { gy = roof_top; }
    }
    return gy;
}

fn fill_trees(out: TreeSpec[:]) {
    if out.len < MAX_TREES { return; }
    // Tree 0: Grand Overlook Tree (subtle 4-tine Gfork branch silhouette!)
    out[0] = TreeSpec { x: 8.8,   z: -9.8,  trunk_h: 4.9, canopy_r: 3.55, is_clue: true };
    // Tree 1: Western Cliff Summer Oak
    out[1] = TreeSpec { x: -16.8, z:  4.2,  trunk_h: 4.5, canopy_r: 3.30, is_clue: false };
    // Tree 2: Northern Meadow Canopy
    out[2] = TreeSpec { x: -2.5,  z: -16.2, trunk_h: 4.3, canopy_r: 3.15, is_clue: false };
    // Tree 3: Southern Coastal Pine/Oak overlooking the reef
    out[3] = TreeSpec { x: -11.5, z: 12.8,  trunk_h: 4.1, canopy_r: 2.95, is_clue: false };
    // Tree 4: Coral Islet Sanctuary Tree
    out[4] = TreeSpec { x: 25.4,  z:  6.2,  trunk_h: 3.9, canopy_r: 2.85, is_clue: false };
}

fn fill_puddles(out: PuddleSpec[:]) {
    if out.len < MAX_PUDDLES { return; }
    // Puddle 0: Tranquil Shrine Mirror Puddle (subtle inverted Gfork reflection rune!)
    out[0] = PuddleSpec { x: -3.2, z:  4.8, rx: 2.35, rz: 2.45, y: LANE_Y + 0.015, is_clue: true };
    // Puddle 1: Sunlit Railway Lane Puddle (north)
    out[1] = PuddleSpec { x: -4.9, z: -4.8, rx: 2.40, rz: 1.85, y: LANE_Y + 0.015, is_clue: false };
    // Puddle 2: Southern Coastal Boardwalk Puddle
    out[2] = PuddleSpec { x: -2.2, z: 10.6, rx: 2.30, rz: 1.70, y: LANE_Y + 0.015, is_clue: false };
    // Puddle 3: Pavilion Forecourt Rain Mirror
    out[3] = PuddleSpec { x: -6.2, z: -8.6, rx: 1.95, rz: 1.55, y: 2.52, is_clue: false };
    // Puddle 4: Meadow Stepping-Stone Pool
    out[4] = PuddleSpec { x:  3.8, z:  1.4, rx: 2.10, rz: 1.60, y: terrain_h(3.8, 1.4) + 0.03, is_clue: false };
}

fn fill_pickups(out: PickupSpec[:]) {
    if out.len < MAX_PICKUPS { return; }
    out[0] = PickupSpec { x: -10.5, y: PAV_FLOOR_Y + 0.65, z: -9.0, kind: PICKUP_BREAD };
    out[1] = PickupSpec { x:  24.2, y: terrain_h(24.2, 9.2) + 0.65, z: 9.2, kind: PICKUP_PLUME };
    out[2] = PickupSpec { x:  -3.5, y: LANE_Y + 0.65, z: 1.0, kind: PICKUP_FORKS };
    out[3] = PickupSpec { x:   7.5, y: terrain_h(7.5, -5.5) + 0.65, z: -5.5, kind: PICKUP_BREAD };
    out[4] = PickupSpec { x: -12.0, y: terrain_h(-12.0, 6.5) + 0.65, z: 6.5, kind: PICKUP_FORKS };
    out[5] = PickupSpec { x:  17.0, y: bridge_deck_y(17.0) + 0.65, z: BRG_CZ, kind: PICKUP_PLUME };
}

// Fast CPU solid collision check against tree trunks & pavilion columns
pure fn collides_solid(x: f32, y: f32, z: f32, rad: f32, trees: const TreeSpec[:]) -> bool {
    // Tree trunks
    for i in 0..min(trees.len, MAX_TREES) {
        let tr = trees[i];
        let gy = terrain_h(tr.x, tr.z);
        if y < gy + tr.trunk_h + 0.4 {
            let dx = x - tr.x; let dz = z - tr.z;
            let mr = 0.48 + rad;
            if dx * dx + dz * dz < mr * mr { return true; }
        }
    }
    // Pavilion 4 corner pillars
    if y >= PAV_FLOOR_Y - 0.3 && y <= PAV_ROOF_Y + 0.2 {
        let px0 = PAV_CX - (PAV_HX - 0.35);
        let px1 = PAV_CX + (PAV_HX - 0.35);
        let pz0 = PAV_CZ - (PAV_HZ - 0.35);
        let pz1 = PAV_CZ + (PAV_HZ - 0.35);
        let mr = 0.28 + rad;
        let mr2 = mr * mr;
        if (x - px0) * (x - px0) + (z - pz0) * (z - pz0) < mr2 { return true; }
        if (x - px1) * (x - px1) + (z - pz0) * (z - pz0) < mr2 { return true; }
        if (x - px0) * (x - px0) + (z - pz1) * (z - pz1) < mr2 { return true; }
        if (x - px1) * (x - px1) + (z - pz1) * (z - pz1) < mr2 { return true; }
    }
    return false;
}

// Fast raycast against heightfield, bridge, pavilion, and trees for exact crosshair aim convergence
fn raycast_world(ox: f32, oy: f32, oz: f32, dx: f32, dy: f32, dz: f32,
                 max_d: f32, trees: const TreeSpec[:]) -> f32 {
    var t: f32 = 0.6;
    while t < max_d {
        let px = ox + dx * t;
        let py = oy + dy * t;
        let pz = oz + dz * t;
        let gy = walkable_y(px, pz, py);
        if py <= gy || collides_solid(px, py, pz, 0.08, trees) {
            return t;
        }
        let step = gfork_gfx::f_clamp((py - gy) * 0.45, 0.22, 1.4);
        t += step;
    }
    return max_d;
}
