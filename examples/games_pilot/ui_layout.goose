// SECTOR-09 Futamura 1st-Projection Menu Layout (`examples/games_pilot/ui_layout.goose`)
// Uses shared `packages/gfork_ui/layout.goose` zero-trap layout algebra & compile-time non-overlap proofs!
namespace ui_layout;

import gfork_ui from "../../packages/gfork_ui";

// Futamura 1st-Projection: solves the Sector-09 13-slot modal menu, horizontal Pause Row split,
// AND 4-widget Replay Player transport + Ad-Embed Hood bar ONCE at compile time (`#run`),
// proves bounds-inclusion & pairwise disjointness, and emits static 0-alloc coordinate tables!
fn bake_menu_layout(vp: gfork_ui::UiRect) -> u8[>..] {
    let card = gfork_ui::UiRect { x: 190, y: 54, w: 620, h: 892 };
    let body = gfork_ui::rect_inset(card, 24, 20);
    let cons: gfork_ui::UiConstraint[13] = [
        gfork_ui::UiConstraint { kind: gfork_ui::CON_LEN,  val: 80 },  // 0: Title & subtitle header
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },   // 1: Row 0 — START / RESUME
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },   // 2: Row 1 — PLAY RECORDING / EXIT REPLAY
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },   // 3: Row 2 — RECORD MATCH (ON/OFF)
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },   // 4: Row 3 — DIFFICULTY
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },   // 5: Row 4 — AI OPPONENTS
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },   // 6: Row 5 — AD EMBED HOOD
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },   // 7: Row 6 — AD BLEND MOOD
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },   // 8: Row 7 — AD CREATIVE PRESET
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },   // 9: Row 8 — CUSTOM HEADLINE
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },   // 10: Row 9 — CUSTOM SUBLINE
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },   // 11: Row 10 — RESTART / QUIT
        gfork_ui::UiConstraint { kind: gfork_ui::CON_LEN,  val: 34 },  // 12: Footer hotkeys bar
    ];
    var rects: gfork_ui::UiRect[13] = [gfork_ui::UiRect {}; 13];
    assert(gfork_ui::split_v(body, cons[..], 8, rects[..]) == 13);
    assert(gfork_ui::rect_inside(card, vp));
    gfork_ui::verify_siblings(card, rects[..], 13);

    // Horizontal 2-column split for Pause Row 10 (`[RESTART MATCH | QUIT TO DESKTOP]`)
    let p_cons: gfork_ui::UiConstraint[2] = [
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },
    ];
    var p_btns: gfork_ui::UiRect[2] = [gfork_ui::UiRect {}; 2];
    assert(gfork_ui::split_h(rects[11], p_cons[..], 10, p_btns[..]) == 2);
    gfork_ui::verify_siblings(rects[11], p_btns[..], 2);

    // Bottom Interactive Replay Player Transport & Ad-Embed Hood Bar (`[PLAY/PAUSE | TIMELINE | SPEED | AD HOOD]`)
    let rbar = gfork_ui::UiRect { x: 24, y: 904, w: 952, h: 74 };
    let rbody = gfork_ui::rect_inset(rbar, 10, 10);
    let r_cons: gfork_ui::UiConstraint[4] = [
        gfork_ui::UiConstraint { kind: gfork_ui::CON_PCT,  val: 16 }, // 0: PLAY / PAUSE button
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },  // 1: Clickable Timeline Scrubber
        gfork_ui::UiConstraint { kind: gfork_ui::CON_PCT,  val: 13 }, // 2: Speed (0.5X / 1.0X / 2.0X)
        gfork_ui::UiConstraint { kind: gfork_ui::CON_PCT,  val: 25 }, // 3: AD EMBED HOOD ON/OFF button
    ];
    var r_slots: gfork_ui::UiRect[4] = [gfork_ui::UiRect {}; 4];
    assert(gfork_ui::split_h(rbody, r_cons[..], 10, r_slots[..]) == 4);
    assert(gfork_ui::rect_inside(rbar, vp));
    gfork_ui::verify_siblings(rbar, r_slots[..], 4);

    var code: u8[>..] = [];
    let card_arr: gfork_ui::UiRect[1] = [card];
    let rbar_arr: gfork_ui::UiRect[1] = [rbar];
    gfork_ui::emit_rect_table(code, "UI_CARD_M", card_arr[..], 1);
    gfork_ui::emit_rect_table(code, "UI_SLOTS_M", rects[..], 13);
    gfork_ui::emit_rect_table(code, "UI_PAUSE_ROW_M", p_btns[..], 2);
    gfork_ui::emit_rect_table(code, "UI_REPLAY_BAR_M", rbar_arr[..], 1);
    gfork_ui::emit_rect_table(code, "UI_REPLAY_SLOTS_M", r_slots[..], 4);
    code.append(str("const UI_CARD_X: i64 = ", card.x, "; const UI_CARD_Y: i64 = ", card.y,
                    "; const UI_CARD_W: i64 = ", card.w, "; const UI_CARD_H: i64 = ", card.h, ";\n")[..]);
    code.append("#assert UI_CARD_X >= 0 && UI_CARD_X + UI_CARD_W <= 1000;\n");
    code.append("#assert UI_CARD_Y >= 0 && UI_CARD_Y + UI_CARD_H <= 1000;\n");
    return code;
}
