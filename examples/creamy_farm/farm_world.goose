// CREAMY FARM: Sculpted Gelato Barnyard World Builder (`examples/creamy_farm/farm_world.goose`)
// Stamps a bright, colorful, tactile ice-creamy farmyard into the L2-resident `64x32x64` (`512 KiB`) clay volume
// using single-source `gfork_gfx::clay_stamp_cpu` -> exact 1:1 CPU physics & GPU raymarch parity!
namespace farm_world;

import math;
import gfork_gfx from "../../packages/gfork_gfx";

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

    // Main cream barn body + arched strawberry-gelato gambrel roof + cute cupola!
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_BOX, gfork_gfx::CLAY_OP_UNION,
                              -2.0, 2.0, -8.5, 4.2, 2.3, 2.8, 0.35, m_wall);
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_ELLIPSOID, gfork_gfx::CLAY_OP_UNION,
                              -2.0, 4.4, -8.5, 4.7, 1.85, 3.25, 0.38, m_roof);
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_BOX, gfork_gfx::CLAY_OP_UNION,
                              -2.0, 6.1, -8.5, 1.15, 0.75, 1.15, 0.25, m_wall);
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_UNION,
                              -2.0, 6.85, -8.5, 1.15, 1.15, 1.15, 0.28, m_roof);
    // Warm butter-yellow round hayloft window trim & carved inviting barn archway!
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
    // Cozy stepping-stone whipped-cream knoll on west side for high-ground jumps!
    gfork_gfx::clay_stamp_cpu(vol, gfork_gfx::CLAY_PRIM_ELLIPSOID, gfork_gfx::CLAY_OP_UNION,
                              -4.8, 0.65, 4.4, 2.1, 1.15, 1.9, 0.60, mat_whipped());

    // 7. Pastel Cotton-Candy Puff Trees framing the gelato barnyard!
    stamp_puff_tree(vol, -9.8, -5.5, 0.8, m_pch, m_lem);
    stamp_puff_tree(vol,  9.2, -5.2, 0.9, m_mint, m_lav);
    stamp_puff_tree(vol, -9.4,  6.2, 1.1, m_roof, m_pch);
    stamp_puff_tree(vol,  9.8,  7.4, 1.0, m_lem, m_mint);
}
