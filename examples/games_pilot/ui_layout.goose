// Pure Zero-Trap Declarative 2D UI Layout Algebra + Futamura 1st-Projection Specializer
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

pure fn rect_inset(r: UiRect, mx: i64, my: i64) -> UiRect = UiRect {
    x: r.x + mx, y: r.y + my, w: max(0, r.w - mx * 2), h: max(0, r.h - my * 2),
};

pure fn rect_contains(r: UiRect, px: i64, py: i64) -> bool =
    px >= r.x && px < r.x + r.w && py >= r.y && py < r.y + r.h;

pure fn rect_disjoint(a: UiRect, b: UiRect) -> bool =
    (a.x + a.w <= b.x) || (b.x + b.w <= a.x) || (a.y + a.h <= b.y) || (b.y + b.h <= a.y);

pure fn rect_inside(inner: UiRect, outer: UiRect) -> bool =
    inner.x >= outer.x && inner.y >= outer.y
    && inner.x + inner.w <= outer.x + outer.w
    && inner.y + inner.h <= outer.y + outer.h;

// Unified deterministic 1-D constraint splitter along X (`horiz=true`) or Y (`horiz=false`)!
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
            sz[i] = clamp((avail * cons[i].val) / 100, 0, max(0, avail - used));
            used += sz[i];
        } else {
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
    for i in 0..n {
        assert(rect_inside(rects[i], parent));
        for j in (i + 1)..n {
            assert(rect_disjoint(rects[i], rects[j]));
        }
    }
}

fn emit_rect_table(code: u8[>..]&, name: const u8[:], rects: const UiRect[:], n: i64) {
    code.append(str("const ", name, ": i64[", n * 4, "] = [\n")[..]);
    for i in 0..n {
        let r = rects[i];
        code.append(str("    ", r.x, ", ", r.y, ", ", r.w, ", ", r.h, ",\n")[..]);
    }
    code.append("];\n");
}

// Futamura 1st-Projection: solves the Sector-09 13-slot modal menu, horizontal Pause Row split,
// AND 4-widget Replay Player transport + Ad-Embed Hood bar ONCE at compile time (`#run`),
// proves bounds-inclusion & pairwise disjointness, and emits static 0-alloc coordinate tables!
fn bake_menu_layout() -> u8[>..] {
    let vp = UiRect { x: 0, y: 0, w: 1000, h: 1000 };
    let card = UiRect { x: 190, y: 54, w: 620, h: 892 };
    let body = rect_inset(card, 24, 20);
    let cons: UiConstraint[13] = [
        UiConstraint { kind: CON_LEN,  val: 80 },  // 0: Title & subtitle header
        UiConstraint { kind: CON_FILL, val: 1 },   // 1: Row 0 — START / RESUME
        UiConstraint { kind: CON_FILL, val: 1 },   // 2: Row 1 — PLAY RECORDING / EXIT REPLAY
        UiConstraint { kind: CON_FILL, val: 1 },   // 3: Row 2 — RECORD MATCH (ON/OFF)
        UiConstraint { kind: CON_FILL, val: 1 },   // 4: Row 3 — DIFFICULTY
        UiConstraint { kind: CON_FILL, val: 1 },   // 5: Row 4 — AI OPPONENTS
        UiConstraint { kind: CON_FILL, val: 1 },   // 6: Row 5 — AD EMBED HOOD
        UiConstraint { kind: CON_FILL, val: 1 },   // 7: Row 6 — AD BLEND MOOD
        UiConstraint { kind: CON_FILL, val: 1 },   // 8: Row 7 — AD CREATIVE PRESET
        UiConstraint { kind: CON_FILL, val: 1 },   // 9: Row 8 — CUSTOM HEADLINE
        UiConstraint { kind: CON_FILL, val: 1 },   // 10: Row 9 — CUSTOM SUBLINE
        UiConstraint { kind: CON_FILL, val: 1 },   // 11: Row 10 — RESTART / QUIT
        UiConstraint { kind: CON_LEN,  val: 34 },  // 12: Footer hotkeys bar
    ];
    var rects: UiRect[13] = [UiRect {}; 13];
    assert(split_v(body, cons[..], 8, rects[..]) == 13);
    assert(rect_inside(card, vp));
    verify_siblings(card, rects[..], 13);

    // Horizontal 2-column split for Pause Row 10 (`[RESTART MATCH | QUIT TO DESKTOP]`)
    let p_cons: UiConstraint[2] = [
        UiConstraint { kind: CON_FILL, val: 1 },
        UiConstraint { kind: CON_FILL, val: 1 },
    ];
    var p_btns: UiRect[2] = [UiRect {}; 2];
    assert(split_h(rects[11], p_cons[..], 10, p_btns[..]) == 2);
    verify_siblings(rects[11], p_btns[..], 2);

    // Bottom Interactive Replay Player Transport & Ad-Embed Hood Bar (`[PLAY/PAUSE | TIMELINE | SPEED | AD HOOD]`)
    let rbar = UiRect { x: 24, y: 904, w: 952, h: 74 };
    let rbody = rect_inset(rbar, 10, 10);
    let r_cons: UiConstraint[4] = [
        UiConstraint { kind: CON_PCT,  val: 16 }, // 0: PLAY / PAUSE button
        UiConstraint { kind: CON_FILL, val: 1 },  // 1: Clickable Timeline Scrubber
        UiConstraint { kind: CON_PCT,  val: 13 }, // 2: Speed (0.5X / 1.0X / 2.0X)
        UiConstraint { kind: CON_PCT,  val: 25 }, // 3: AD EMBED HOOD ON/OFF button
    ];
    var r_slots: UiRect[4] = [UiRect {}; 4];
    assert(split_h(rbody, r_cons[..], 10, r_slots[..]) == 4);
    assert(rect_inside(rbar, vp));
    verify_siblings(rbar, r_slots[..], 4);

    var code: u8[>..] = [];
    let card_arr: UiRect[1] = [card];
    let rbar_arr: UiRect[1] = [rbar];
    emit_rect_table(code, "UI_CARD_M", card_arr[..], 1);
    emit_rect_table(code, "UI_SLOTS_M", rects[..], 13);
    emit_rect_table(code, "UI_PAUSE_ROW_M", p_btns[..], 2);
    emit_rect_table(code, "UI_REPLAY_BAR_M", rbar_arr[..], 1);
    emit_rect_table(code, "UI_REPLAY_SLOTS_M", r_slots[..], 4);
    code.append(str("const UI_CARD_X: i64 = ", card.x, "; const UI_CARD_Y: i64 = ", card.y,
                    "; const UI_CARD_W: i64 = ", card.w, "; const UI_CARD_H: i64 = ", card.h, ";\n")[..]);
    code.append("#assert UI_CARD_X >= 0 && UI_CARD_X + UI_CARD_W <= 1000;\n");
    code.append("#assert UI_CARD_Y >= 0 && UI_CARD_Y + UI_CARD_H <= 1000;\n");
    return code;
}
