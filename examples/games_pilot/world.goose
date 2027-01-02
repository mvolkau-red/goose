// SECTOR-09: THE CUBE ATRIUM — 2-Level Brickmap Voxel World + Destructible Craters + Analytic Quads
// (`examples/games_pilot/world.goose`)
// Layout: 64x32x64 voxels @ 1.0m = 16x8x16 macro L0 grid (8 KiB) + <=1024 4x4x4 L1 bricks (64 KiB).
namespace world;

import std, math, blake3;

const WX: i64 = 64;
const WY: i64 = 32;
const WZ: i64 = 64;
const MX: i64 = 16; // WX >> 2
const MY: i64 = 8;  // WY >> 2
const MZ: i64 = 16; // WZ >> 2
const MACRO_N: i64 = MX * MY * MZ; // 2048 u32 = 8 KiB
const MAX_BRICKS: i64 = 1024;      // 1024 * 16 u32 = 64 KiB
const BRICK_U32S: i64 = 16;        // 64 voxels / 4 bytes per u32

// Voxel material IDs (u8)
const MAT_AIR:        u8 = 0;
const MAT_CONCRETE:   u8 = 1; // Brutalist dark concrete
const MAT_WET_FLOOR:  u8 = 2; // Rain-slick obsidian plaza (procedural Fresnel puddles)
const MAT_BRASS:      u8 = 3; // Atomic Heart 2 oxidized Soviet-brass ribs
const MAT_HOT_CORE:   u8 = 4; // Molten industrial floor conduit / hot zone
const MAT_DESTR_CONC: u8 = 5; // Destructible cracked concrete pillars/cover
const MAT_DESTR_CRYO: u8 = 6; // Destructible cryo-glass crates
const MAT_JUMPPAD:    u8 = 7; // Glowing cyan Q3 Jump Pad
const MAT_MIRROR:     u8 = 8; // True 1-bounce planar chrome mirror wall
const MAT_CATWALK:    u8 = 9; // Upper brutalist steel catwalk

// In-world planar display / ad billboard quad (`5` static surfaces: 3 billboards + 1 video screen + 1 live CCTV Jumbotron)
const MAX_STATIC_QUADS: i64 = 5;
const MAX_BANNER_CRATERS: i64 = 8;
const MAX_WORLD_CRATERS:  i64 = 8;
const QUAD_KIND_BILLBOARD: u32 = 1;
const QUAD_KIND_VIDEO_AD:  u32 = 2;
const QUAD_KIND_CCTV:      u32 = 3;

struct WorldQuad {
    cx: f32 = 0.0, cy: f32 = 0.0, cz: f32 = 0.0,
    ux: f32 = 1.0, uy: f32 = 0.0, uz: f32 = 0.0, // unit right axis
    vx: f32 = 0.0, vy: f32 = 1.0, vz: f32 = 0.0, // unit up axis
    nx: f32 = 0.0, ny: f32 = 0.0, nz: f32 = 1.0, // unit front normal
    hw: f32 = 1.0, hh: f32 = 1.0,                // half-width, half-height
    kind: u32 = 1,
    surf_id: u32 = 0,
}

struct BannerCrater {
    active:  bool = false,
    quad_id: i32  = -1,
    lu:      f32  = 0.0, // local quad X in meters [-hw, +hw]
    lv:      f32  = 0.0, // local quad Y in meters [-hh, +hh]
    rad:     f32  = 1.2, // crater radius in meters
    ember:   f32  = 0.0, // smolder heat (1.0 -> 0.28)
    seed:    f32  = 0.0, // jagged rip noise seed
}

struct WorldCrater {
    active: bool = false,
    cx:     f32  = 0.0,
    cy:     f32  = 0.0,
    cz:     f32  = 0.0,
    rad:    f32  = 1.5,
}

root struct ArenaWorld {
    macro_grid:           u32[2048]       = [0; 2048],   // 0=empty, (id+1)=L1 brick index
    bricks:               u32[16384]      = [0; 16384],  // MAX_BRICKS * 16 u32 (4 voxels/u32)
    brick_count:          i64             = 0,
    quads:                WorldQuad[5]    = [WorldQuad {}; 5],
    banner_craters:       BannerCrater[8] = [BannerCrater {}; 8],
    crater_head:          i64             = 0,
    world_craters:        WorldCrater[MAX_WORLD_CRATERS] = [WorldCrater {}; MAX_WORLD_CRATERS],
    wcrater_head:         i64             = 0,
    banner_holes_punched: i64             = 0,
    carved_vox:           i64             = 0,
    rev:                  u64             = 1,
    dirty_gpu:            bool            = true,
}

pure inline fn macro_idx(mx: i64, my: i64, mz: i64) -> i64 =
    (my * MZ + mz) * MX + mx;

pure inline fn in_bounds(x: i64, y: i64, z: i64) -> bool =
    x >= 0 && x < WX && y >= 0 && y < WY && z >= 0 && z < WZ;

pure fn voxel_get(w: const ArenaWorld&, x: i64, y: i64, z: i64) -> u8 {
    if !in_bounds(x, y, z) { return MAT_CONCRETE; }
    let entry = w.macro_grid[macro_idx(x >> 2, y >> 2, z >> 2)];
    if entry == 0 { return MAT_AIR; }
    let bid = (entry - 1) as i64;
    if bid < 0 || bid >= w.brick_count { return MAT_AIR; }
    let lx = x & 3;
    let ly = y & 3;
    let lz = z & 3;
    let lv = (ly << 4) | (lz << 2) | lx;
    let word = w.bricks[bid * BRICK_U32S + (lv >> 2)];
    return ((word >> (((lv & 3) << 3) as! u32)) & 255) as! u8;
}

pure inline fn voxel_solid(w: const ArenaWorld&, x: i64, y: i64, z: i64) -> bool =
    voxel_get(w, x, y, z) != MAT_AIR;

fn voxel_set(w: ArenaWorld&, x: i64, y: i64, z: i64, mat: u8) {
    if !in_bounds(x, y, z) { return; }
    let midx = macro_idx(x >> 2, y >> 2, z >> 2);
    var entry = w.macro_grid[midx];
    if entry == 0 {
        if mat == MAT_AIR || w.brick_count >= MAX_BRICKS { return; }
        let bid = w.brick_count;
        w.brick_count += 1;
        let base = bid * BRICK_U32S;
        for i in 0..BRICK_U32S { w.bricks[base + i] = 0; }
        entry = (bid + 1) as! u32;
        w.macro_grid[midx] = entry;
    }
    let bid = (entry - 1) as i64;
    let lx = x & 3;
    let ly = y & 3;
    let lz = z & 3;
    let lv = (ly << 4) | (lz << 2) | lx;
    let wi = bid * BRICK_U32S + (lv >> 2);
    let sh = ((lv & 3) << 3) as! u32;
    let mask = ~(255 as u32 << sh);
    w.bricks[wi] = (w.bricks[wi] & mask) | ((mat as u32) << sh);
}

fn fill_box(w: ArenaWorld&, x0: i64, y0: i64, z0: i64, x1: i64, y1: i64, z1: i64, mat: u8) {
    let ax = clamp(x0, 0, WX); let bx = clamp(x1, 0, WX);
    let ay = clamp(y0, 0, WY); let by = clamp(y1, 0, WY);
    let az = clamp(z0, 0, WZ); let bz = clamp(z1, 0, WZ);
    for y in ay..by {
        for z in az..bz {
            for x in ax..bx {
                voxel_set(w, x, y, z, mat);
            }
        }
    }
}

// Re-checks macro occupancy after carving so empty 4x4x4 bricks become 0 (instant DDA empty-space skip!)
fn refresh_macro_cell(w: ArenaWorld&, mx: i64, my: i64, mz: i64) {
    if mx < 0 || mx >= MX || my < 0 || my >= MY || mz < 0 || mz >= MZ { return; }
    let midx = macro_idx(mx, my, mz);
    let entry = w.macro_grid[midx];
    if entry == 0 || (entry - 1) >= (MAX_BRICKS as u32) { return; }
    let base = (entry - 1) * BRICK_U32S;
    var any_nz: u32 = 0;
    for i in 0..BRICK_U32S { any_nz |= w.bricks[base + i]; }
    if any_nz == 0 { w.macro_grid[midx] = 0; }
}

// Real-time spherical rocket crater carving on destructible materials (`MAT_DESTR_CONC`, `MAT_DESTR_CRYO`)!
fn carve_sphere(w: ArenaWorld&, cx: f32, cy: f32, cz: f32, radius: f32) -> i64 {
    if !is_finite(cx) || !is_finite(cy) || !is_finite(cz) || !is_finite(radius) || radius <= 0.0 { return 0; }
    let rad = if radius > 32.0 { 32.0 } else { radius };
    let r2 = rad * rad;
    let x0 = clamp((floor(clamp(cx - rad, 0.0, WX)) as! i64), 1, WX - 2);
    let x1 = clamp((ceil(clamp(cx + rad, 0.0, WX)) as! i64), 1, WX - 2);
    let y0 = clamp((floor(clamp(cy - rad, 0.0, WY)) as! i64), 1, WY - 2);
    let y1 = clamp((ceil(clamp(cy + rad, 0.0, WY)) as! i64), 1, WY - 2);
    let z0 = clamp((floor(clamp(cz - rad, 0.0, WZ)) as! i64), 1, WZ - 2);
    let z1 = clamp((ceil(clamp(cz + rad, 0.0, WZ)) as! i64), 1, WZ - 2);
    var carved: i64 = 0;
    for y in y0..(y1 + 1) {
        let dy: f32 = (y + 0.5) - cy;
        for z in z0..(z1 + 1) {
            let dz: f32 = (z + 0.5) - cz;
            for x in x0..(x1 + 1) {
                let dx: f32 = (x + 0.5) - cx;
                if dx * dx + dy * dy + dz * dz <= r2 {
                    let m = voxel_get(w, x, y, z);
                    if m == MAT_DESTR_CONC || m == MAT_DESTR_CRYO {
                        voxel_set(w, x, y, z, MAT_AIR);
                        carved += 1;
                    }
                }
            }
        }
    }
    if carved > 0 {
        for my in (y0 >> 2)..((y1 >> 2) + 1) {
            for mz in (z0 >> 2)..((z1 >> 2) + 1) {
                for mx in (x0 >> 2)..((x1 >> 2) + 1) {
                    refresh_macro_cell(w, mx, my, mz);
                }
            }
        }
        let wslot = w.wcrater_head % MAX_WORLD_CRATERS;
        w.wcrater_head += 1;
        w.world_craters[wslot] = WorldCrater { active: true, cx: cx, cy: cy, cz: cz, rad: rad };
        w.carved_vox += carved;
        w.rev += 1;
        w.dirty_gpu = true;
    }
    return carved;
}

// Punches real jagged blast craters directly through any ad billboard (`quads[0..4]`) within `blast_r`!
fn damage_banners(w: ArenaWorld&, ex: f32, ey: f32, ez: f32, blast_r: f32) -> i64 {
    if !is_finite(ex) || !is_finite(ey) || !is_finite(ez) || !is_finite(blast_r) || blast_r <= 0.0 { return 0; }
    var punched: i64 = 0;
    for qi in 0..4 {
        let q = w.quads[qi];
        let dx = ex - q.cx; let dy = ey - q.cy; let dz = ez - q.cz;
        let dn = dx * q.nx + dy * q.ny + dz * q.nz;
        let adn = abs(dn);
        if adn >= blast_r { continue; }
        let lu = dx * q.ux + dy * q.uy + dz * q.uz;
        let lv = dx * q.vx + dy * q.vy + dz * q.vz;
        if abs(lu) > q.hw + 0.8 || abs(lv) > q.hh + 0.8 { continue; }
        let r2 = blast_r * blast_r - adn * adn;
        let r_raw = sqrt(if r2 > 0.01 { r2 } else { 0.01 }) * 0.72;
        let rad: f32 = if r_raw < 0.95 { 0.95 } else if r_raw > 2.05 { 2.05 } else { r_raw };
        let ci = w.crater_head % MAX_BANNER_CRATERS;
        w.crater_head += 1;
        w.banner_craters[ci] = BannerCrater {
            active: true,
            quad_id: qi as! i32,
            lu: lu, lv: lv, rad: rad,
            ember: 1.0,
            seed: (w.banner_holes_punched * 3.7 + qi * 1.9 + 0.5) as! f32,
        };
        w.banner_holes_punched += 1;
        punched += 1;
    }
    return punched;
}

fn step_banner_embers(w: ArenaWorld&, dt: f32) {
    if !is_finite(dt) || dt <= 0.0 { return; }
    for i in 0..MAX_BANNER_CRATERS {
        if w.banner_craters[i].active && w.banner_craters[i].ember > 0.28 {
            w.banner_craters[i].ember -= dt * 0.14;
            if w.banner_craters[i].ember < 0.28 { w.banner_craters[i].ember = 0.28; }
        }
    }
}

// Builds `SECTOR-09: THE CUBE ATRIUM` (Atomic Heart 2 megastructure x Blade Runner wet noir plaza).
fn build_sector09(w: ArenaWorld&) {
    for i in 0..MACRO_N { w.macro_grid[i] = 0; }
    w.brick_count = 0;
    w.carved_vox = 0;
    w.crater_head = 0;
    w.wcrater_head = 0;
    w.banner_holes_punched = 0;
    for i in 0..MAX_BANNER_CRATERS { w.banner_craters[i] = BannerCrater {}; }
    for i in 0..MAX_WORLD_CRATERS  { w.world_craters[i] = WorldCrater {}; }

    // 1. Rain-slick wet obsidian lower plaza floor (y = 0) + hot molten central reactor ring!
    fill_box(w, 0, 0, 0, WX, 1, WZ, MAT_WET_FLOOR);
    // Central sunken hot-core glow ring around (32, 0, 32)
    for z in 24..40 {
        for x in 24..40 {
            let dx = x - 32; let dz = z - 32;
            let d2 = dx * dx + dz * dz;
            if d2 >= 36 && d2 <= 58 { voxel_set(w, x, 0, z, MAT_HOT_CORE); }
            else if d2 < 20 { voxel_set(w, x, 0, z, MAT_BRASS); }
        }
    }
    // Raised central altar pad under The Cube (rocket-jump showcase platform!)
    fill_box(w, 29, 1, 29, 35, 2, 35, MAT_BRASS);
    fill_box(w, 30, 1, 30, 34, 2, 34, MAT_HOT_CORE);

    // 2. Outer brutalist perimeter walls (y = 1..30) + oxidized Soviet-brass structural ribs!
    fill_box(w, 0, 1, 0, WX, 30, 1, MAT_CONCRETE);
    fill_box(w, 0, 1, WZ - 1, WX, 30, WZ, MAT_CONCRETE);
    fill_box(w, 0, 1, 1, 1, 30, WZ - 1, MAT_CONCRETE);
    fill_box(w, WX - 1, 1, 1, WX, 30, WZ - 1, MAT_CONCRETE);
    // Brass vertical ribs every 12m around perimeter
    var rb: i64 = 8;
    while rb < 60 {
        fill_box(w, rb, 1, 1, rb + 2, 28, 2, MAT_BRASS);
        fill_box(w, rb, 1, WZ - 2, rb + 2, 28, WZ - 1, MAT_BRASS);
        fill_box(w, 1, 1, rb, 2, 28, rb + 2, MAT_BRASS);
        fill_box(w, WX - 2, 1, rb, WX - 1, 28, rb + 2, MAT_BRASS);
        rb += 12;
    }
    // Skylight roof ribs (y = 30..32) leaving rain & volumetric shafts open!
    fill_box(w, 0, 30, 0, WX, 32, 10, MAT_CONCRETE);
    fill_box(w, 0, 30, 54, WX, 32, WZ, MAT_CONCRETE);
    fill_box(w, 0, 30, 10, 10, 32, 54, MAT_CONCRETE);
    fill_box(w, 54, 30, 10, WX, 32, 54, MAT_CONCRETE);
    fill_box(w, 22, 30, 10, 24, 31, 54, MAT_BRASS);
    fill_box(w, 40, 30, 10, 42, 31, 54, MAT_BRASS);

    // 3. Mid Gallery Tier (y = 6..7) along North/South/East/West perimeters + 4 broad stepped ramps!
    fill_box(w, 1, 6, 1, WX - 1, 7, 10, MAT_CONCRETE);
    fill_box(w, 1, 6, 54, WX - 1, 7, WZ - 1, MAT_CONCRETE);
    fill_box(w, 1, 6, 10, 10, 7, 54, MAT_CONCRETE);
    fill_box(w, 54, 6, 10, WX - 1, 7, 54, MAT_CONCRETE);
    // Brass gallery safety trim
    fill_box(w, 10, 6, 10, 54, 7, 11, MAT_BRASS);
    fill_box(w, 10, 6, 53, 54, 7, 54, MAT_BRASS);
    // 4 smooth stepped ramps (1m per step, smooth step_up!)
    for st in 0..6 {
        let h = st + 1;
        // North-West ramp climbing up to North gallery
        fill_box(w, 14, 1, 46 + st, 19, h, 47 + st, MAT_CONCRETE);
        // South-East ramp climbing up to South gallery
        fill_box(w, 45, 1, 17 - st, 50, h, 18 - st, MAT_CONCRETE);
        // West-South ramp
        fill_box(w, 10 + (5 - st), 1, 18, 11 + (5 - st), h, 23, MAT_CONCRETE);
        // East-North ramp
        fill_box(w, 53 - (5 - st), 1, 41, 54 - (5 - st), h, 46, MAT_CONCRETE);
    }

    // 4. Two HUGE Real 1-Bounce Planar Chrome Mirror Walls on East & West Mid Gallery (y=7..14, z=24..40)!
    fill_box(w, 2, 7, 24, 3, 14, 40, MAT_MIRROR);
    fill_box(w, 61, 7, 24, 62, 14, 40, MAT_MIRROR);
    // Brass framing around mirrors
    fill_box(w, 2, 14, 24, 3, 15, 40, MAT_BRASS);
    fill_box(w, 61, 14, 24, 62, 15, 40, MAT_BRASS);

    // 5. Four Glowing Cyan Q3 Jump Pads (launch up to Mid Gallery & Hot-Core Upper Catwalks!)
    fill_box(w, 12, 1, 12, 15, 2, 15, MAT_JUMPPAD);
    fill_box(w, 49, 1, 12, 52, 2, 15, MAT_JUMPPAD);
    fill_box(w, 12, 1, 49, 15, 2, 52, MAT_JUMPPAD);
    fill_box(w, 49, 1, 49, 52, 2, 52, MAT_JUMPPAD);

    // 6. Upper Hot-Core Steel Catwalks (y = 13..14) — Rocket-Jump & Jump-Pad high ground!
    fill_box(w, 16, 13, 18, 22, 14, 46, MAT_CATWALK);
    fill_box(w, 42, 13, 18, 48, 14, 46, MAT_CATWALK);
    fill_box(w, 22, 13, 18, 42, 14, 22, MAT_CATWALK);
    fill_box(w, 22, 13, 42, 42, 14, 46, MAT_CATWALK);

    // 7. Destructible Cracked Concrete Pillars (`MAT_DESTR_CONC`) & Cryo-Glass Crates (`MAT_DESTR_CRYO`)!
    // 4 arena cover pillars (including one partially occluding East Ad #2 — blow it up with rockets!)
    fill_box(w, 20, 1, 20, 23, 13, 23, MAT_DESTR_CONC);
    fill_box(w, 41, 1, 20, 44, 13, 23, MAT_DESTR_CONC);
    fill_box(w, 20, 1, 41, 23, 13, 44, MAT_DESTR_CONC);
    fill_box(w, 41, 1, 41, 44, 13, 44, MAT_DESTR_CONC);
    // Extra destructible pillar on East mid gallery in front of East Billboard #2
    fill_box(w, 55, 7, 17, 57, 13, 19, MAT_DESTR_CONC);
    // Cryo-glass tactical crates on lower deck (rocket-jump stepping stones + smashable cover!)
    fill_box(w, 26, 1, 14, 29, 3, 17, MAT_DESTR_CRYO);
    fill_box(w, 35, 1, 47, 38, 3, 50, MAT_DESTR_CRYO);
    fill_box(w, 14, 1, 31, 17, 3, 34, MAT_DESTR_CRYO);
    fill_box(w, 47, 1, 30, 50, 3, 33, MAT_DESTR_CRYO);

    // 8. Five In-World Analytic Display / Ad Quads (3 Static Billboards + 1 Animated Video Ad + 1 Live CCTV Jumbotron)!
    // Quad 0: North Giant Moist-Zone Megastructure Billboard (`14m x 6.5m`, facing -Z)
    w.quads[0] = WorldQuad {
        cx: 32.0, cy: 11.5, cz: 61.6,
        ux: -1.0, uy: 0.0, uz: 0.0,
        vx: 0.0,  vy: 1.0, vz: 0.0,
        nx: 0.0,  ny: 0.0, nz: -1.0,
        hw: 7.0, hh: 3.25, kind: QUAD_KIND_BILLBOARD, surf_id: 0,
    };
    // Quad 1: South Hot-Core Reactor Billboard (`14m x 6.5m`, facing +Z)
    w.quads[1] = WorldQuad {
        cx: 32.0, cy: 11.5, cz: 2.4,
        ux: 1.0, uy: 0.0, uz: 0.0,
        vx: 0.0, vy: 1.0, vz: 0.0,
        nx: 0.0, ny: 0.0, nz: 1.0,
        hw: 7.0, hh: 3.25, kind: QUAD_KIND_BILLBOARD, surf_id: 1,
    };
    // Quad 2: East Pillar-Occluded & Mirror-Visible Billboard (`10m x 5.0m`, facing -X)
    w.quads[2] = WorldQuad {
        cx: 61.4, cy: 10.2, cz: 18.0,
        ux: 0.0, uy: 0.0, uz: -1.0,
        vx: 0.0, vy: 1.0, vz: 0.0,
        nx: -1.0, ny: 0.0, nz: 0.0,
        hw: 5.0, hh: 2.5, kind: QUAD_KIND_BILLBOARD, surf_id: 2,
    };
    // Quad 3: NW Cantilever Animated Video Ad Screen (`11m x 5.5m`, angled toward center)
    w.quads[3] = WorldQuad {
        cx: 13.5, cy: 11.5, cz: 51.5,
        ux: 0.707107, uy: 0.0, uz: 0.707107,
        vx: 0.0,      vy: 1.0, vz: 0.0,
        nx: 0.707107, ny: 0.0, nz: -0.707107,
        hw: 5.5, hh: 2.75, kind: QUAD_KIND_VIDEO_AD, surf_id: 3,
    };
    // Quad 4: SE Live Arena CCTV Drone Jumbotron (`10.5m x 5.6m`, angled toward center)
    w.quads[4] = WorldQuad {
        cx: 50.5, cy: 11.5, cz: 51.5,
        ux: 0.707107,  uy: 0.0, uz: -0.707107,
        vx: 0.0,       vy: 1.0, vz: 0.0,
        nx: -0.707107, ny: 0.0, nz: -0.707107,
        hw: 5.25, hh: 2.8, kind: QUAD_KIND_CCTV, surf_id: 4,
    };

    w.rev += 1;
    w.dirty_gpu = true;
}

pure inline fn canon_wf32(v: f32) -> f32 =
    if is_finite(v) { if v == 0.0 { 0.0 } else { v } } else { 0.0 };

// Deterministic BLAKE3 digest over voxel geometry + live world/banner craters (Axiom A4 replay check).
fn world_digest(w: const ArenaWorld&) -> u8[32] {
    var st = blake3::Hasher {};
    blake3::init(st);
    blake3::update(st, bytes_of(w.macro_grid[..]));
    let n_u32 = clamp(w.brick_count, 0, MAX_BRICKS) * BRICK_U32S;
    if n_u32 > 0 {
        blake3::update(st, bytes_of(w.bricks[0..n_u32]));
    }
    var cr_f: f32[32] = [0.0; 32];
    for i in 0..MAX_BANNER_CRATERS {
        if w.banner_craters[i].active {
            cr_f[i * 4 + 0] = canon_wf32(w.banner_craters[i].quad_id);
            cr_f[i * 4 + 1] = canon_wf32(w.banner_craters[i].lu);
            cr_f[i * 4 + 2] = canon_wf32(w.banner_craters[i].lv);
            cr_f[i * 4 + 3] = canon_wf32(w.banner_craters[i].rad);
        }
    }
    blake3::update(st, bytes_of(cr_f[..]));
    var wcr_f: f32[32] = [0.0; 32];
    for i in 0..MAX_WORLD_CRATERS {
        if w.world_craters[i].active {
            wcr_f[i * 4 + 0] = canon_wf32(w.world_craters[i].cx);
            wcr_f[i * 4 + 1] = canon_wf32(w.world_craters[i].cy);
            wcr_f[i * 4 + 2] = canon_wf32(w.world_craters[i].cz);
            wcr_f[i * 4 + 3] = canon_wf32(w.world_craters[i].rad);
        }
    }
    blake3::update(st, bytes_of(wcr_f[..]));
    var out: u8[32] = [0; 32];
    blake3::finalize(st, out);
    return out;
}
