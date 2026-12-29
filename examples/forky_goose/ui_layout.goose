// FORKY-GOOSE Compile-Time Futamura 1st-Projection Menu Layout (`examples/forky_goose/ui_layout.goose`)
namespace ui_layout;

import std;

struct UiRect { x: i64 = 0, y: i64 = 0, w: i64 = 0, h: i64 = 0 }
struct UiCon  { kind: i64 = 0, val: i64 = 0 } // 0=LEN, 1=FILL

pure fn rect_inset(r: UiRect, mx: i64, my: i64) -> UiRect =
    UiRect { x: r.x + mx, y: r.y + my, w: max(0, r.w - mx * 2), h: max(0, r.h - my * 2) };

pure fn rect_disjoint(a: UiRect, b: UiRect) -> bool =
    (a.x + a.w <= b.x) || (b.x + b.w <= a.x) || (a.y + a.h <= b.y) || (b.y + b.h <= a.y);

pure fn rect_inside(a: UiRect, b: UiRect) -> bool =
    a.x >= b.x && a.y >= b.y && a.x + a.w <= b.x + b.w && a.y + a.h <= b.y + b.h;

fn split_v(parent: UiRect, cons: const UiCon[:], gap: i64, out: UiRect[:]) -> i64 {
    let n = min(min(cons.len, out.len), 12);
    if n <= 0 { return 0; }
    let avail = max(0, parent.h - gap * max(0, n - 1));
    var used: i64 = 0;
    var fn_cnt: i64 = 0;
    for i in 0..n {
        if cons[i].kind == 0 { used += cons[i].val; } else { fn_cnt += 1; }
    }
    let fill_h = if fn_cnt > 0 { max(0, avail - used) / fn_cnt } else { 0 };
    var cur = parent.y;
    for i in 0..n {
        let ch = if cons[i].kind == 0 { cons[i].val } else { fill_h };
        out[i] = UiRect { x: parent.x, y: cur, w: parent.w, h: ch };
        cur += ch + gap;
    }
    return n;
}

fn emit_tbl(code: u8[>..]&, name: const u8[:], rects: const UiRect[:], n: i64) {
    code.append(str("const ", name, ": i64[", n * 4, "] = [\n")[..]);
    for i in 0..n {
        let r = rects[i];
        code.append(str("    ", r.x, ", ", r.y, ", ", r.w, ", ", r.h, ",\n")[..]);
    }
    code.append("];\n");
}

fn bake_forky_menu() -> u8[>..] {
    let vp = UiRect { x: 0, y: 0, w: 1000, h: 1000 };
    let card = UiRect { x: 210, y: 95, w: 580, h: 810 };
    let body = rect_inset(card, 26, 20);
    let cons: UiCon[10] = [
        UiCon { kind: 0, val: 88 }, // 0: Header
        UiCon { kind: 1, val: 1 },  // 1: Row 0 — PLAY / RESUME
        UiCon { kind: 1, val: 1 },  // 2: Row 1 — DIFFICULTY
        UiCon { kind: 1, val: 1 },  // 3: Row 2 — AI GEESE (1..6)
        UiCon { kind: 1, val: 1 },  // 4: Row 3 — CAMERA (1ST / 3RD GOOSE)
        UiCon { kind: 1, val: 1 },  // 5: Row 4 — ANIME INK OUTLINES
        UiCon { kind: 1, val: 1 },  // 6: Row 5 — SHINKAI TINYMLP SHADER
        UiCon { kind: 1, val: 1 },  // 7: Row 6 — RESTART MATCH
        UiCon { kind: 1, val: 1 },  // 8: Row 7 — QUIT
        UiCon { kind: 0, val: 38 }, // 9: Footer controls
    ];
    var rects: UiRect[10] = [UiRect {}; 10];
    assert(split_v(body, cons[..], 10, rects[..]) == 10);
    assert(rect_inside(card, vp));
    for i in 0..10 {
        assert(rect_inside(rects[i], card));
        for j in (i + 1)..10 { assert(rect_disjoint(rects[i], rects[j])); }
    }
    var code: u8[>..] = [];
    let ca: UiRect[1] = [card];
    emit_tbl(code, "FK_CARD_M", ca[..], 1);
    emit_tbl(code, "FK_SLOTS_M", rects[..], 10);
    return code;
}
