// Zero-Alloc Immediate-Mode BGRA `u32[:]` Canvas, 5x7 Pixel Font & PPM Exporter
// (`packages/gfork_ui/canvas.goose`)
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
    if w <= 0 || h <= 0 || fb.len < w * h { return; }
    let x0 = clamp(r.x, 0, w); let x1 = clamp(r.x + r.w, 0, w);
    let y0 = clamp(r.y, 0, h); let y1 = clamp(r.y + r.h, 0, h);
    for y in y0..y1 {
        let row = y * w;
        for x in x0..x1 { fb[row + x] = blend_px(fb[row + x], cr, cg, cb, a256); }
    }
}

fn stroke_rect(fb: u32[:], w: i64, h: i64, r: UiRect, col: u32) {
    if w <= 0 || h <= 0 || fb.len < w * h || r.w < 2 || r.h < 2 { return; }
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

pure fn glyph_bits(ch: u8) -> u64 {
    let c = if ch >= 'a' && ch <= 'z' { ch - 32 } else { ch };
    if c == 'A' { return 0x0E11111F111111; }
    if c == 'B' { return 0x1E11111E11111E; }
    if c == 'C' { return 0x0E11101010110E; }
    if c == 'D' { return 0x1C12111111121C; }
    if c == 'E' { return 0x1F10101E10101F; }
    if c == 'F' { return 0x1F10101E101010; }
    if c == 'G' { return 0x0E11101711110F; }
    if c == 'H' { return 0x1111111F111111; }
    if c == 'I' { return 0x0E04040404040E; }
    if c == 'J' { return 0x0702020212120C; }
    if c == 'K' { return 0x11121418141211; }
    if c == 'L' { return 0x1010101010101F; }
    if c == 'M' { return 0x111B1515111111; }
    if c == 'N' { return 0x11191513111111; }
    if c == 'O' { return 0x0E11111111110E; }
    if c == 'P' { return 0x1E11111E101010; }
    if c == 'Q' { return 0x0E11111115120D; }
    if c == 'R' { return 0x1E11111E141211; }
    if c == 'S' { return 0x0F10100E01011E; }
    if c == 'T' { return 0x1F040404040404; }
    if c == 'U' { return 0x1111111111110E; }
    if c == 'V' { return 0x11111111110A04; }
    if c == 'W' { return 0x11111115151B11; }
    if c == 'X' { return 0x11110A040A1111; }
    if c == 'Y' { return 0x11110A04040404; }
    if c == 'Z' { return 0x1F01020408101F; }
    if c == '0' { return 0x0E11131519110E; }
    if c == '1' { return 0x040C040404040E; }
    if c == '2' { return 0x0E11010204081F; }
    if c == '3' { return 0x1E01010E01011E; }
    if c == '4' { return 0x02060A121F0202; }
    if c == '5' { return 0x1F101E0101110E; }
    if c == '6' { return 0x0E101E1111110E; }
    if c == '7' { return 0x1F010204080808; }
    if c == '8' { return 0x0E11110E11110E; }
    if c == '9' { return 0x0E11110F01021C; }
    if c == '#' { return 0x0A0A1F0A1F0A0A; }
    if c == '/' { return 0x01020204080810; }
    if c == '-' { return 0x0000001F000000; }
    if c == '+' { return 0x0004041F040400; }
    if c == '.' { return 0x00000000000C0C; }
    if c == '%' { return 0x191A0204080B13; }
    if c == '|' { return 0x04040404040404; }
    if c == ':' { return 0x000C0C000C0C00; }
    if c == '!' { return 0x04040404040004; }
    if c == '<' { return 0x02040810080402; }
    if c == '>' { return 0x08040201020408; }
    if c == '[' { return 0x0E08080808080E; }
    if c == ']' { return 0x0E02020202020E; }
    if c == '(' { return 0x04081010100804; }
    if c == ')' { return 0x04020101010204; }
    if c == '=' { return 0x00001F001F0000; }
    if c == ',' { return 0x00000000040408; }
    return 0;
}

fn draw_text_bgra(fb: u32[:], w: i64, h: i64, x0: i64, y0: i64, sc: i64,
                  txt: const u8[:], col_bgra: u32) {
    if w <= 0 || h <= 0 || sc <= 0 || fb.len < w * h { return; }
    var cx = x0;
    for ci in 0..txt.len {
        let bits = glyph_bits(txt[ci]);
        if bits != 0 {
            for row in 0..7 {
                let rbits = (bits >> (((6 - row) * 8) as! u64)) & 31;
                for col in 0..5 {
                    if ((rbits >> ((4 - col) as! u64)) & 1) != 0 {
                        for sy in 0..sc {
                            let py = y0 + row * sc + sy;
                            if py < 0 || py >= h { continue; }
                            for sx in 0..sc {
                                let px = cx + col * sc + sx;
                                if px < 0 || px >= w { continue; }
                                fb[py * w + px] = col_bgra;
                            }
                        }
                    }
                }
            }
        }
        cx += 6 * sc;
    }
}

fn write_ppm_bgra(path: const u8[:], fb: const u32[:], w: i64, h: i64) -> bool {
    if w <= 0 || h <= 0 || fb.len < w * h { return false; }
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
