// FORKY-GOOSE Compile-Time Futamura 1st-Projection Menu Layout (`examples/forky_goose/ui_layout.goose`)
// Uses shared `packages/gfork_ui/layout.goose` zero-trap layout algebra & compile-time non-overlap proofs!
namespace ui_layout;

import gfork_ui from "../../packages/gfork_ui";

fn bake_forky_menu(vp: gfork_ui::UiRect) -> u8[>..] {
    let card = gfork_ui::UiRect { x: 210, y: 95, w: 580, h: 810 };
    let body = gfork_ui::rect_inset(card, 26, 20);
    let cons: gfork_ui::UiConstraint[10] = [
        gfork_ui::UiConstraint { kind: gfork_ui::CON_LEN,  val: 88 }, // 0: Header
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },  // 1: Row 0 — PLAY / RESUME
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },  // 2: Row 1 — DIFFICULTY
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },  // 3: Row 2 — AI GEESE (1..6)
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },  // 4: Row 3 — CAMERA (1ST / 3RD GOOSE)
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },  // 5: Row 4 — ANIME INK OUTLINES
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },  // 6: Row 5 — SHINKAI TINYMLP SHADER
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },  // 7: Row 6 — RESTART MATCH
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },  // 8: Row 7 — QUIT
        gfork_ui::UiConstraint { kind: gfork_ui::CON_LEN,  val: 38 }, // 9: Footer controls
    ];
    var rects: gfork_ui::UiRect[10] = [gfork_ui::UiRect {}; 10];
    assert(gfork_ui::split_v(body, cons[..], 10, rects[..]) == 10);
    assert(gfork_ui::rect_inside(card, vp));
    gfork_ui::verify_siblings(card, rects[..], 10);

    var code: u8[>..] = [];
    let ca: gfork_ui::UiRect[1] = [card];
    gfork_ui::emit_rect_table(code, "FK_CARD_M", ca[..], 1);
    gfork_ui::emit_rect_table(code, "FK_SLOTS_M", rects[..], 10);
    return code;
}
