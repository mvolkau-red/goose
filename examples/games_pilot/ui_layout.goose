// Pure Zero-Trap Declarative UI Layout Algebra + Futamura 1st-Projection Specializer
// (`examples/games_pilot/ui_layout.goose` — strict `import std;`, 0 OS/GPU deps, WASM/TUI/GUI portable!)
// Inspired by CleverLang's `clever-tui` (`Rect`, `Constraint`, `split_v`, `split_h`, zero-trap bounds)
// fused with Gfork `#insert #run emit(...)` compile-time specialization & static non-overlap `#assert` proofs!
namespace ui_layout;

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
    let nw = max(0, r.w - mx * 2);
    let nh = max(0, r.h - my * 2);
    return UiRect { x: r.x + mx, y: r.y + my, w: nw, h: nh };
}

pure fn rect_contains(r: UiRect, px: i64, py: i64) -> bool =
    px >= r.x && px < r.x + r.w && py >= r.y && py < r.y + r.h;

pure fn rect_disjoint(a: UiRect, b: UiRect) -> bool =
    (a.x + a.w <= b.x) || (b.x + b.w <= a.x) || (a.y + a.h <= b.y) || (b.y + b.h <= a.y);

pure fn rect_inside(inner: UiRect, outer: UiRect) -> bool =
    inner.x >= outer.x && inner.y >= outer.y
    && inner.x + inner.w <= outer.x + outer.w
    && inner.y + inner.h <= outer.y + outer.h;

// Deterministic vertical constraint splitter (zero-trap, exact sum <= parent.h!)
fn split_v(parent: UiRect, cons: const UiConstraint[:], gap: i64, out: UiRect[:]) -> i64 {
    let lim = min(min(cons.len, out.len), 16);
    if lim <= 0 { return 0; }
    let tot_gap = gap * max(0, lim - 1);
    let avail = max(0, parent.h - tot_gap);
    var used: i64 = 0;
    var fill_n: i64 = 0;
    var hs: i64[16] = [0; 16];
    for i in 0..lim {
        if cons[i].kind == CON_LEN {
            hs[i] = clamp(cons[i].val, 0, max(0, avail - used));
            used += hs[i];
        } else if cons[i].kind == CON_PCT {
            hs[i] = clamp((avail * cons[i].val) / 100, 0, max(0, avail - used));
            used += hs[i];
        } else {
            fill_n += 1;
        }
    }
    let rem = max(0, avail - used);
    let each_fill = if fill_n > 0 { rem / fill_n } else { 0 };
    var cy = parent.y;
    for i in 0..lim {
        let ch = if cons[i].kind == CON_FILL { each_fill } else { hs[i] };
        out[i] = UiRect { x: parent.x, y: cy, w: parent.w, h: ch };
        cy += ch + gap;
    }
    return lim;
}

// Futamura 1st-Projection: solves the Sector-09 11-slot modal layout ONCE at compile time (`#run`),
// proves bounds-inclusion + pairwise disjointness, and emits static constant tables + `#assert` proofs!
fn bake_menu_layout() -> u8[>..] {
    let vp = UiRect { x: 0, y: 0, w: 1000, h: 1000 };
    let card = UiRect { x: 200, y: 78, w: 600, h: 844 };
    let body = rect_inset(card, 26, 24);
    let cons: UiConstraint[11] = [
        UiConstraint { kind: CON_LEN,  val: 88 },  // 0: Title & subtitle header
        UiConstraint { kind: CON_FILL, val: 1 },   // 1: Row 0 — PLAY / RESUME
        UiConstraint { kind: CON_FILL, val: 1 },   // 2: Row 1 — DIFFICULTY
        UiConstraint { kind: CON_FILL, val: 1 },   // 3: Row 2 — AI OPPONENTS
        UiConstraint { kind: CON_FILL, val: 1 },   // 4: Row 3 — STREAM AD EMULATE
        UiConstraint { kind: CON_FILL, val: 1 },   // 5: Row 4 — AD BLEND MOOD
        UiConstraint { kind: CON_FILL, val: 1 },   // 6: Row 5 — AD CREATIVE PRESET
        UiConstraint { kind: CON_FILL, val: 1 },   // 7: Row 6 — CUSTOM HEADLINE
        UiConstraint { kind: CON_FILL, val: 1 },   // 8: Row 7 — CUSTOM SUBLINE
        UiConstraint { kind: CON_FILL, val: 1 },   // 9: Row 8 — RESTART / QUIT
        UiConstraint { kind: CON_LEN,  val: 40 },  // 10: Footer hotkeys bar
    ];
    var rects: UiRect[11] = [UiRect {}; 11];
    let n = split_v(body, cons[..], 10, rects[..]);
    assert(n == 11);
    assert(rect_inside(card, vp));
    for i in 0..11 {
        assert(rect_inside(rects[i], card));
        for j in (i + 1)..11 {
            assert(rect_disjoint(rects[i], rects[j]));
        }
    }
    var code: u8[>..] = [];
    code.append("const UI_CARD_M: i64[4] = [");
    code.append(str(card.x, ", ", card.y, ", ", card.w, ", ", card.h)[..]);
    code.append("];\nconst UI_SLOTS_M: i64[44] = [\n");
    for i in 0..11 {
        let r = rects[i];
        code.append(str("    ", r.x, ", ", r.y, ", ", r.w, ", ", r.h, ",\n")[..]);
    }
    code.append("];\n");
    code.append(str("const UI_CARD_X: i64 = ", card.x, "; const UI_CARD_Y: i64 = ", card.y,
                    "; const UI_CARD_W: i64 = ", card.w, "; const UI_CARD_H: i64 = ", card.h, ";\n")[..]);
    code.append("#assert UI_CARD_X >= 0 && UI_CARD_X + UI_CARD_W <= 1000;\n");
    code.append("#assert UI_CARD_Y >= 0 && UI_CARD_Y + UI_CARD_H <= 1000;\n");
    return code;
}
