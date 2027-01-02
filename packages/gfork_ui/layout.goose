// Zero-Trap Declarative 2D UI Layout Algebra + Futamura 1st-Projection Code Emitter
// (`packages/gfork_ui/layout.goose` — strict `import std;`, WASM/TUI/GUI portable)
namespace gfork_ui;

import std;

struct UiRect {
    x: i64 = 0,
    y: i64 = 0,
    w: i64 = 0,
    h: i64 = 0,
}

const CON_LEN:  i64 = 0;
const CON_PCT:  i64 = 1;
const CON_FILL: i64 = 2;

struct UiConstraint {
    kind: i64 = 0,
    val:  i64 = 0,
}

pure fn rect_inset(r: UiRect, mx: i64, my: i64) -> UiRect {
    let pw = max(0, r.w);
    let ph = max(0, r.h);
    let ex = clamp(mx, 0, pw / 2);
    let ey = clamp(my, 0, ph / 2);
    return UiRect { x: r.x + ex, y: r.y + ey, w: max(0, pw - ex * 2), h: max(0, ph - ey * 2) };
}

pure fn rect_contains(r: UiRect, px: i64, py: i64) -> bool =
    px >= r.x && px < r.x + r.w && py >= r.y && py < r.y + r.h;

pure fn rect_disjoint(a: UiRect, b: UiRect) -> bool =
    (a.x + a.w <= b.x) || (b.x + b.w <= a.x) || (a.y + a.h <= b.y) || (b.y + b.h <= a.y);

pure fn rect_inside(inner: UiRect, outer: UiRect) -> bool =
    inner.x >= outer.x && inner.y >= outer.y
    && inner.x + inner.w <= outer.x + outer.w
    && inner.y + inner.h <= outer.y + outer.h;

// Unified deterministic 1-D constraint splitter along X (`horiz=true`) or Y (`horiz=false`).
// Zero-trap: output sums never exceed parent extent, and all sibling rects are strictly disjoint.
fn split_axis(parent: UiRect, cons: const UiConstraint[:], gap: i64, horiz: bool, out: UiRect[:]) -> i64 {
    let lim = min(min(cons.len, out.len), 16);
    if lim <= 0 { return 0; }
    let pw = max(0, parent.w);
    let ph = max(0, parent.h);
    let span = if horiz { pw } else { ph };
    let eff_gap = if lim > 1 { min(max(0, gap), span / (lim - 1)) } else { 0 };
    let avail = max(0, span - eff_gap * max(0, lim - 1));
    var used: i64 = 0;
    var fill_n: i64 = 0;
    var sz: i64[16] = [0; 16];
    for i in 0..lim {
        if cons[i].kind == CON_LEN {
            sz[i] = clamp(cons[i].val, 0, max(0, avail - used));
            used += sz[i];
        } else if cons[i].kind == CON_PCT {
            let pct = clamp(cons[i].val, 0, 100);
            sz[i] = clamp((avail * pct) / 100, 0, max(0, avail - used));
            used += sz[i];
        } else if cons[i].kind == CON_FILL {
            fill_n += 1;
        }
    }
    let each_fill = if fill_n > 0 { max(0, avail - used) / fill_n } else { 0 };
    var cur = if horiz { parent.x } else { parent.y };
    for i in 0..lim {
        let cs = if cons[i].kind == CON_FILL { each_fill } else { sz[i] };
        out[i] = if horiz {
            UiRect { x: cur, y: parent.y, w: cs, h: ph }
        } else {
            UiRect { x: parent.x, y: cur, w: pw, h: cs }
        };
        cur += cs + eff_gap;
    }
    return lim;
}

fn split_v(parent: UiRect, cons: const UiConstraint[:], gap: i64, out: UiRect[:]) -> i64 =
    split_axis(parent, cons, gap, false, out);

fn split_h(parent: UiRect, cons: const UiConstraint[:], gap: i64, out: UiRect[:]) -> i64 =
    split_axis(parent, cons, gap, true, out);

fn verify_siblings(parent: UiRect, rects: const UiRect[:], n: i64) {
    let lim = min(max(0, n), rects.len);
    for i in 0..lim {
        assert(rect_inside(rects[i], parent));
        for j in (i + 1)..lim {
            assert(rect_disjoint(rects[i], rects[j]));
        }
    }
}

fn emit_rect_table(code: u8[>..]&, name: const u8[:], rects: const UiRect[:], n: i64) {
    let lim = min(max(0, n), rects.len);
    code.append(str("const ", name, ": i64[", lim * 4, "] = [\n")[..]);
    for i in 0..lim {
        let r = rects[i];
        code.append(str("    ", r.x, ", ", r.y, ", ", r.w, ", ", r.h, ",\n")[..]);
    }
    code.append("];\n");
}

pure inline fn rect_from_milli(tbl: const i64[:], idx: i64, w: i64, h: i64) -> UiRect {
    if idx < 0 || idx >= tbl.len / 4 { return UiRect {}; }
    let b = idx * 4;
    return UiRect {
        x: (tbl[b + 0] * w) / 1000, y: (tbl[b + 1] * h) / 1000,
        w: (tbl[b + 2] * w) / 1000, h: (tbl[b + 3] * h) / 1000,
    };
}
