// FORKY-GOOSE: Summer Anime Start/Pause/Victory Overlay (`examples/forky_goose/ui_menu.goose`)
// Uses shared `packages/gfork_ui/` for zero-alloc BGRA rendering & compile-time Futamura rects!
namespace ui_menu;

import std;
import gfork_ui from "../../packages/gfork_ui";
#import comptime;
#import gfork_ui from "../../packages/gfork_ui";

// Compile-Time Futamura 1st-Projection Menu Layout (folded from `ui_layout.goose`)
// Uses shared `packages/gfork_ui/layout.goose` zero-trap layout algebra & compile-time non-overlap proofs!
#insert #run {
    let vp = gfork_ui::UiRect { x: 0, y: 0, w: 1000, h: 1000 };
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
    emit(code[..]);
};

const SCREEN_START: i64 = 0;
const SCREEN_PLAY:  i64 = 1;
const SCREEN_PAUSE: i64 = 2;
const SCREEN_END:   i64 = 3;
const MENU_ROWS:    i64 = 8;

struct MenuState {
    screen:       i64  = 0,
    focus_row:    i64  = 0,
    difficulty:   i64  = 1,    // 0=CALM, 1=BREEZY, 2=STORM
    bot_count:    i64  = 5,    // 1..6 white & gray geese
    third_person: bool = false,
    outlines_on:  bool = true,
    nn_mode:      i64  = 1,    // 0=OFF, 1=H16 R=1, 2=H16 R=2, 3=Wave-2 LUT9+NTC
    want_start:   bool = false,
    want_resume:  bool = false,
    want_restart: bool = false,
    want_quit:    bool = false,
    prev_mx:      i64  = -1,
    prev_my:      i64  = -1,
}

pure inline fn card_px(w: i64, h: i64) -> gfork_ui::UiRect =
    gfork_ui::rect_from_milli(FK_CARD_M[..], 0, w, h);

pure inline fn slot_px(idx: i64, w: i64, h: i64) -> gfork_ui::UiRect =
    gfork_ui::rect_from_milli(FK_SLOTS_M[..], clamp(idx, 0, 9), w, h);

pure fn diff_label(d: i64) -> const u8[:] =
    if d == 0 { "CALM SUMMER" } else if d == 2 { "ANIME STORM" } else { "BREEZY DUEL" };

pure fn nn_label(m: i64) -> const u8[:] =
    if m == 0 { "OFF (PROCEDURAL)" }
    else if m == 2 { "TINYMLP H16 R=2" }
    else if m == 3 { "WAVE-2 LUT9 + NTC" }
    else { "TINYMLP H16 R=1" };

fn step_delta(m: MenuState&, row: i64, dir: i64) {
    if row == 1 { m.difficulty = (m.difficulty + dir + 3) % 3; }
    else if row == 2 { m.bot_count = clamp(m.bot_count + dir, 1, 6); }
    else if row == 3 { m.third_person = !m.third_person; }
    else if row == 4 { m.outlines_on = !m.outlines_on; }
    else if row == 5 { m.nn_mode = (m.nn_mode + dir + 4) % 4; }
}

fn handle_input(m: MenuState&, w: i64, h: i64, mx: i64, my: i64, click_l: bool, nav: i32) {
    m.want_start = false; m.want_resume = false; m.want_restart = false; m.want_quit = false;
    let up    = (nav & (1 << 0)) != 0;
    let down  = (nav & (1 << 1)) != 0;
    let left  = (nav & (1 << 2)) != 0;
    let right = (nav & (1 << 3)) != 0;
    let enter = (nav & (1 << 4)) != 0;
    let esc   = (nav & (1 << 6)) != 0;

    if m.screen == SCREEN_END {
        if enter || click_l { m.want_restart = true; }
        else if esc { m.screen = SCREEN_START; m.focus_row = 0; }
        return;
    }
    if esc && m.screen == SCREEN_PAUSE { m.want_resume = true; return; }

    let mouse_moved = (m.prev_mx >= 0) && (mx != m.prev_mx || my != m.prev_my);
    m.prev_mx = mx;
    m.prev_my = my;
    var clicked: i64 = -1;
    var click_right = false;
    for r in 0..MENU_ROWS {
        let rr = slot_px(r + 1, w, h);
        if gfork_ui::rect_contains(rr, mx, my) {
            if mouse_moved || click_l { m.focus_row = r; }
            if click_l { clicked = r; click_right = mx >= (rr.x + rr.w / 2); }
        }
    }
    if up    { m.focus_row = (m.focus_row + MENU_ROWS - 1) % MENU_ROWS; }
    if down  { m.focus_row = (m.focus_row + 1) % MENU_ROWS; }
    if left  { step_delta(m, m.focus_row, -1); }
    if right { step_delta(m, m.focus_row, 1); }

    let act = if clicked >= 0 { clicked } else if enter { m.focus_row } else { -1 };
    if act == 0 {
        if m.screen == SCREEN_START { m.want_start = true; } else { m.want_resume = true; }
    } else if act >= 1 && act <= 5 {
        step_delta(m, act, if clicked >= 0 && !click_right { -1 } else { 1 });
    } else if act == 6 {
        m.want_restart = true;
    } else if act == 7 {
        m.want_quit = true;
    }
}

fn render_overlay(fb: u32[:], w: i64, h: i64, m: const MenuState&,
                  frags: i32, deaths: i32, target: i32, clues_mask: u32) {
    // Deep summer twilight cobalt scrim + frosted ivory-blue anime menu card
    gfork_ui::fill_rect_alpha(fb, w, h, gfork_ui::UiRect { x: 0, y: 0, w: w, h: h }, 14, 34, 72, 138);
    let card = card_px(w, h);
    gfork_ui::fill_rect_alpha(fb, w, h, card, 18, 46, 92, 224);
    gfork_ui::stroke_rect(fb, w, h, card, 0xFF88D8FF);

    let sc: i64 = if w >= 1200 { 2 } else { 1 };
    let hdr = slot_px(0, w, h);
    gfork_ui::draw_text_bgra(fb, w, h, hdr.x + 8, hdr.y + 4, sc + 1, "FORKY-GOOSE // GFORK COVE", 0xFFFFF6DC);
    let clues_n = ((clues_mask & 1) + ((clues_mask >> 1) & 1) + ((clues_mask >> 2) & 1)) as! i64;
    let sub = str("SUMMER ANIME GOOSE SHOOTER   |   HIDDEN GFORK CLUES: ", clues_n, "/3");
    gfork_ui::draw_text_bgra(fb, w, h, hdr.x + 8, hdr.y + 10 * (sc + 1) + 6, 1, sub[..], 0xFF9EE8FF);

    if m.screen == SCREEN_END {
        let r2 = slot_px(2, w, h);
        let s1 = str("HONK-KO VICTORY!  FRAGS: ", frags, "/", target, "   FALLS: ", deaths);
        gfork_ui::draw_text_bgra(fb, w, h, r2.x + 12, r2.y + 10, sc, s1[..], 0xFFFFE680);
        let r4 = slot_px(4, w, h);
        gfork_ui::fill_rect_alpha(fb, w, h, r4, 38, 118, 168, 220);
        gfork_ui::stroke_rect(fb, w, h, r4, 0xFFFFF2B0);
        gfork_ui::draw_text_bgra(fb, w, h, r4.x + 14, r4.y + r4.h / 2 - 4 * sc, sc, "ENTER / CLICK: PLAY AGAIN  |  ESC: MENU", 0xFFFFFFFF);
        return;
    }

    for r in 0..MENU_ROWS {
        let rr = slot_px(r + 1, w, h);
        let sel = (r == m.focus_row);
        if sel {
            gfork_ui::fill_rect_alpha(fb, w, h, rr, 46, 128, 184, 224);
            gfork_ui::stroke_rect(fb, w, h, rr, 0xFFFFE888);
        } else {
            gfork_ui::fill_rect_alpha(fb, w, h, rr, 22, 62, 114, 185);
            gfork_ui::stroke_rect(fb, w, h, rr, 0xFF5698C8);
        }
        let ty = rr.y + rr.h / 2 - 4 * sc;
        let tc: u32 = if sel { 0xFFFFFFFF } else { 0xFFD8F0FF };
        if r == 0 {
            let lbl = if m.screen == SCREEN_START { "> START SUMMER MATCH (GEESE VS FORKS)" } else { "> RESUME MATCH" };
            gfork_ui::draw_text_bgra(fb, w, h, rr.x + 14, ty, sc, lbl, tc);
        } else if r == 1 {
            let s = str("DIFFICULTY:   < ", diff_label(m.difficulty), " >");
            gfork_ui::draw_text_bgra(fb, w, h, rr.x + 14, ty, sc, s[..], tc);
        } else if r == 2 {
            let s = str("AI GEESE (WHITE+GRAY):   < ", m.bot_count, " >");
            gfork_ui::draw_text_bgra(fb, w, h, rr.x + 14, ty, sc, s[..], tc);
        } else if r == 3 {
            let cam = if m.third_person { "3RD PERSON GOOSE" } else { "1ST PERSON FORK" };
            let s = str("CAMERA [V]:   < ", cam, " >");
            gfork_ui::draw_text_bgra(fb, w, h, rr.x + 14, ty, sc, s[..], tc);
        } else if r == 4 {
            let ol = if m.outlines_on { "ON (COBALT INK)" } else { "OFF (PURE PAINT)" };
            let s = str("ANIME INK OUTLINES [T]:   < ", ol, " >");
            gfork_ui::draw_text_bgra(fb, w, h, rr.x + 14, ty, sc, s[..], tc);
        } else if r == 5 {
            let s = str("SHINKAI NEURAL [C]:   < ", nn_label(m.nn_mode), " >");
            gfork_ui::draw_text_bgra(fb, w, h, rr.x + 14, ty, sc, s[..], tc);
        } else if r == 6 {
            gfork_ui::draw_text_bgra(fb, w, h, rr.x + 14, ty, sc, "RESTART COVE MATCH", tc);
        } else {
            gfork_ui::draw_text_bgra(fb, w, h, rr.x + 14, ty, sc, "QUIT TO DESKTOP", 0xFFFFB8A8);
        }
    }

    let ftr = slot_px(9, w, h);
    gfork_ui::draw_text_bgra(fb, w, h, ftr.x + 8, ftr.y + 8, 1,
        "WASD  SPACEx2=FLAP  LMB=FORK  E/RMB=HONK  V=CAM  T=INK  C=TINYMLP", 0xFFB8E4FF);
}
