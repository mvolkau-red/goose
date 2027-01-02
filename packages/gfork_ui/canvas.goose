// Zero-Alloc Immediate-Mode BGRA `u32[:]` Canvas & PPM Exporter (`packages/gfork_ui/canvas.goose`)
namespace gfork_ui;

import std, fs;

pure inline fn blend_px(dst: u32, r: i64, g: i64, b: i64, a256: i64) -> u32 {
    let a = clamp(a256, 0, 256);
    let ia = 256 - a;
    let dr: i64 = (dst >> 16) & 255;
    let dg: i64 = (dst >> 8) & 255;
    let db: i64 = dst & 255;
    let rr = clamp((dr * ia + r * a) >> 8, 0, 255) as! u32;
    let rg = clamp((dg * ia + g * a) >> 8, 0, 255) as! u32;
    let rb = clamp((db * ia + b * a) >> 8, 0, 255) as! u32;
    return 0xFF000000 | (rr << 16) | (rg << 8) | rb;
}

fn fill_rect_alpha(fb: u32[:], w: i64, h: i64, r: UiRect, cr: i64, cg: i64, cb: i64, a256: i64) {
    if w <= 0 || h <= 0 || w > 65536 || h > 65536 || fb.len / w < h || r.w <= 0 || r.h <= 0 { return; }
    let x0 = clamp(r.x, 0, w); let x1 = clamp(r.x + r.w, 0, w);
    let y0 = clamp(r.y, 0, h); let y1 = clamp(r.y + r.h, 0, h);
    for y in y0..y1 {
        let row = y * w;
        for x in x0..x1 { fb[row + x] = blend_px(fb[row + x], cr, cg, cb, a256); }
    }
}

fn stroke_rect(fb: u32[:], w: i64, h: i64, r: UiRect, col: u32) {
    if w <= 0 || h <= 0 || w > 65536 || h > 65536 || fb.len / w < h || r.w < 2 || r.h < 2 { return; }
    let rx0 = r.x; let rx1 = r.x + r.w - 1;
    let ry0 = r.y; let ry1 = r.y + r.h - 1;
    if rx1 < 0 || rx0 >= w || ry1 < 0 || ry0 >= h { return; }
    let x0 = clamp(rx0, 0, w - 1); let x1 = clamp(rx1, 0, w - 1);
    let y0 = clamp(ry0, 0, h - 1); let y1 = clamp(ry1, 0, h - 1);
    if ry0 >= 0 && ry0 < h { for x in x0..(x1 + 1) { fb[ry0 * w + x] = col; } }
    if ry1 >= 0 && ry1 < h { for x in x0..(x1 + 1) { fb[ry1 * w + x] = col; } }
    if rx0 >= 0 && rx0 < w { for y in y0..(y1 + 1) { fb[y * w + rx0] = col; } }
    if rx1 >= 0 && rx1 < w { for y in y0..(y1 + 1) { fb[y * w + rx1] = col; } }
}

// Legacy 5x7 bitmap font superseded by `slug_font.goose` (`draw_text_bgra` / `draw_text_rgb`)!

fn write_ppm_bgra(path: const u8[:], fb: const u32[:], w: i64, h: i64) -> bool {
    if w <= 0 || h <= 0 || w > 65536 || h > 65536 || fb.len / w < h { return false; }
    var out = str("P6\n", w, " ", h, "\n255\n");
    let n = w * h;
    let base = out.len;
    out.resize(base + n * 3, 0);
    for i in 0..n {
        let p = fb[i];
        let o = base + i * 3;
        out[o]     = ((p >> 16) & 255) as! u8;
        out[o + 1] = ((p >> 8) & 255) as! u8;
        out[o + 2] = (p & 255) as! u8;
    }
    return write_file(path, out[..]);
}
