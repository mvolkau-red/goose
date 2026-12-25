// SECTOR-09: Zero-Trap Futamura-Compiled Declarative Pixel UI (`examples/games_pilot/ui_futamura.goose`)
// Inspired by CleverLang's `clever-tui` (`Rect` + `Constraint` layout algebra + zero-trap bounds proofs)
// fused with Gfork's Futamura 1st-Projection (`#insert #run emit(...)`):
//   - Declarative menu layout (`Length`, `Pct`, `Fill`, `Margin`) is solved ONCE at compile time (`#run`)!
//   - Compile-time `#assert` proves every widget rect is inside `[0..1000, 0..1000]` normalized space
//     and pairwise disjoint (0 layout overlaps, 0 runtime layout tree allocations, `checkfree` rendering!).
//   - Powers Start Menu, Live Pause/ESC Menu, Match-End Overlay, Stream Ad Emulation Toggle,
//     Difficulty / AI Bot Count Selectors, Fixed Ad Presets, and Live Custom Ad Text Editing!
namespace ui_futamura;

import std, comptime;
import ui_layout;
import p3_ml;

// ============================================================================
// 1. Futamura 1st-Projection: Compile-Time Layout Specialization + Static Proofs!
//    `ui_layout::bake_menu_layout()` solves the 11-slot modal layout ONCE at compile time (`#run`),
//    proves zero overflow & zero sibling overlap, and emits zero-alloc static coordinate tables!
// ============================================================================
const MENU_ROWS: i64 = 9;

#insert #run emit(ui_layout::bake_menu_layout()[..]);

pure inline fn slot_rect_px(slot: i64, w: i64, h: i64) -> ui_layout::UiRect {
    let b = clamp(slot, 0, 10) * 4;
    return ui_layout::UiRect {
        x: (UI_SLOTS_M[b + 0] * w) / 1000,
        y: (UI_SLOTS_M[b + 1] * h) / 1000,
        w: (UI_SLOTS_M[b + 2] * w) / 1000,
        h: (UI_SLOTS_M[b + 3] * h) / 1000,
    };
}

pure inline fn card_rect_px(w: i64, h: i64) -> ui_layout::UiRect = ui_layout::UiRect {
    x: (UI_CARD_M[0] * w) / 1000,
    y: (UI_CARD_M[1] * h) / 1000,
    w: (UI_CARD_M[2] * w) / 1000,
    h: (UI_CARD_M[3] * h) / 1000,
};

// ============================================================================
// 3. Interactive Game & Stream-Ad Menu State (Zero-Alloc Fixed Buffers!)
// ============================================================================
const SCREEN_START: i64 = 0;
const SCREEN_PLAY:  i64 = 1;
const SCREEN_PAUSE: i64 = 2;
const SCREEN_END:   i64 = 3;

const EMBED_LIVE:  i64 = 0; // Live black-box P3 ad embedding on stream
const EMBED_SPLIT: i64 = 1; // Side-by-side Raw Game | Simulated Altered Stream
const EMBED_MATTE: i64 = 2; // Live ML segmentation & occlusion matte overlay
const EMBED_OFF:   i64 = 3; // Raw un-altered game feed

struct MenuState {
    screen:          i64    = 0, // SCREEN_START on interactive launch
    focus_row:       i64    = 0, // 0..8
    editing_field:   i64    = 0, // 0=none, 1=headline, 2=subline
    difficulty:      i64    = 1, // 0=RECRUIT, 1=VETERAN, 2=NIGHTMARE
    bot_count:       i64    = 3, // 0..6 AI opponents
    embed_mode:      i64    = 0, // EMBED_LIVE | SPLIT | MATTE | OFF
    blend_mood:      i64    = 0, // 0=CALM CINEMA, 1=SUBTLE, 2=CLARITY, 3=VIVID
    ad_preset:       i64    = 0, // 0=GFORK SUITE, 1=GFORK Z3, 2=ATOMIC #SM, 3=FUTAMURA LIVE, 4=STUDIO, 5=CUSTOM TEXT
    custom_h1:       u8[24] = [0; 24],
    custom_h1_len:   i64    = 0,
    custom_h2:       u8[28] = [0; 28],
    custom_h2_len:   i64    = 0,
    ad_dirty:        bool   = false,
    want_start:      bool   = false,
    want_resume:     bool   = false,
    want_restart:    bool   = false,
    want_quit:       bool   = false,
    pause_quit_sel:  bool   = false, // Pause row 8 toggle: false=RESTART, true=QUIT
    prev_mx:         i64    = -1,
    prev_my:         i64    = -1,
    cursor_blink:    i64    = 0,
}

fn menu_init_defaults(m: MenuState&) {
    let d1 = "YOUR BRAND LIVE";
    m.custom_h1_len = min(d1.len, 16);
    for i in 0..m.custom_h1_len { m.custom_h1[i] = d1[i]; }
    let d2 = "BLACK-BOX STREAM AD";
    m.custom_h2_len = min(d2.len, 22);
    for i in 0..m.custom_h2_len { m.custom_h2[i] = d2[i]; }
    m.screen = SCREEN_START;
    m.focus_row = 0;
    m.editing_field = 0;
    m.pause_quit_sel = false;
    m.prev_mx = -1;
    m.prev_my = -1;
}

pure fn to_upper_ascii(ch: u8) -> u8 =
    if ch >= 'a' && ch <= 'z' { ch - 32 } else { ch };

pure fn is_allowed_ad_char(ch: u8) -> bool {
    let u = to_upper_ascii(ch);
    return (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9')
        || u == ' ' || u == '#' || u == '/' || u == '-' || u == '+'
        || u == '.' || u == '%' || u == '|' || u == ':' || u == '!';
}

fn menu_step_row_delta(m: MenuState&, row: i64, dir: i64) {
    if row == 1 {
        m.difficulty = (m.difficulty + dir + 3) % 3;
    } else if row == 2 {
        m.bot_count = clamp(m.bot_count + dir, 0, 6);
    } else if row == 3 {
        m.embed_mode = (m.embed_mode + dir + 4) % 4;
    } else if row == 4 {
        m.blend_mood = (m.blend_mood + dir + 4) % 4;
        m.ad_dirty = true;
    } else if row == 5 {
        m.ad_preset = (m.ad_preset + dir + 6) % 6;
        m.ad_dirty = true;
    } else if row == 8 && m.screen == SCREEN_PAUSE {
        m.pause_quit_sel = !m.pause_quit_sel;
    }
}

// Processes mouse hover/click, arrow/Enter/ESC nav, and WM_CHAR text typing!
fn menu_handle_input(m: MenuState&, w: i64, h: i64,
                     mx: i64, my: i64, click_l: bool, nav: i32,
                     chars: const i32[:], n_chars: i64) {
    m.want_start = false;
    m.want_resume = false;
    m.want_restart = false;
    m.want_quit = false;
    m.cursor_blink += 1;

    let nav_up    = (nav & (1 << 0)) != 0;
    let nav_down  = (nav & (1 << 1)) != 0;
    let nav_left  = (nav & (1 << 2)) != 0;
    let nav_right = (nav & (1 << 3)) != 0;
    let nav_enter = (nav & (1 << 4)) != 0;
    let nav_back  = (nav & (1 << 5)) != 0;
    let nav_esc   = (nav & (1 << 6)) != 0;

    if m.screen == SCREEN_END {
        if nav_enter || click_l { m.want_restart = true; }
        else if nav_esc { m.screen = SCREEN_START; m.focus_row = 0; }
        return;
    }

    // Active custom text input editing (Headline = field 1, Subline = field 2)
    if m.editing_field != 0 {
        if nav_back {
            if m.editing_field == 1 && m.custom_h1_len > 0 {
                m.custom_h1_len -= 1; m.ad_dirty = true; m.ad_preset = 5;
            } else if m.editing_field == 2 && m.custom_h2_len > 0 {
                m.custom_h2_len -= 1; m.ad_dirty = true; m.ad_preset = 5;
            }
        }
        for i in 0..n_chars {
            let c = to_upper_ascii((chars[i] & 127) as! u8);
            if !is_allowed_ad_char(c) { continue; }
            if m.editing_field == 1 && m.custom_h1_len < 16 {
                m.custom_h1[m.custom_h1_len] = c;
                m.custom_h1_len += 1;
                m.ad_preset = 5;
                m.ad_dirty = true;
            } else if m.editing_field == 2 && m.custom_h2_len < 22 {
                m.custom_h2[m.custom_h2_len] = c;
                m.custom_h2_len += 1;
                m.ad_preset = 5;
                m.ad_dirty = true;
            }
        }
        if nav_enter || nav_esc { m.editing_field = 0; return; }
        if nav_up { m.editing_field = 0; m.focus_row = (m.focus_row + MENU_ROWS - 1) % MENU_ROWS; return; }
        if nav_down { m.editing_field = 0; m.focus_row = (m.focus_row + 1) % MENU_ROWS; return; }
        if !click_l { return; }
        m.editing_field = 0;
    }

    // ESC in Pause Menu resumes match immediately
    if nav_esc && m.screen == SCREEN_PAUSE {
        m.want_resume = true;
        return;
    }

    // Mouse hover & click hit-testing against Futamura-compiled static slot rects!
    // Only steal focus on hover when the cursor actually moved (so keyboard UP/DOWN always works!).
    let mouse_moved = (m.prev_mx >= 0) && (mx != m.prev_mx || my != m.prev_my);
    m.prev_mx = mx;
    m.prev_my = my;
    var clicked_row: i64 = -1;
    var clicked_right = false;
    for r in 0..MENU_ROWS {
        let rr = slot_rect_px(r + 1, w, h);
        if ui_layout::rect_contains(rr, mx, my) {
            if mouse_moved || click_l { m.focus_row = r; }
            if click_l {
                clicked_row = r;
                clicked_right = mx >= (rr.x + rr.w / 2);
            }
        }
    }

    if nav_up { m.focus_row = (m.focus_row + MENU_ROWS - 1) % MENU_ROWS; }
    if nav_down { m.focus_row = (m.focus_row + 1) % MENU_ROWS; }
    if nav_left { menu_step_row_delta(m, m.focus_row, -1); }
    if nav_right { menu_step_row_delta(m, m.focus_row, 1); }

    let act_row = if clicked_row >= 0 { clicked_row } else if nav_enter { m.focus_row } else { -1 };
    if act_row >= 0 {
        if act_row == 0 {
            if m.screen == SCREEN_START { m.want_start = true; }
            else { m.want_resume = true; }
        } else if act_row >= 1 && act_row <= 5 {
            let dir: i64 = if clicked_row >= 0 && !clicked_right { -1 } else { 1 };
            menu_step_row_delta(m, act_row, dir);
        } else if act_row == 6 {
            m.editing_field = 1;
            if m.ad_preset != 5 { m.ad_preset = 5; m.ad_dirty = true; }
        } else if act_row == 7 {
            m.editing_field = 2;
            if m.ad_preset != 5 { m.ad_preset = 5; m.ad_dirty = true; }
        } else if act_row == 8 {
            if m.screen == SCREEN_START { m.want_quit = true; }
            else if (clicked_row >= 0 && clicked_right) || (clicked_row < 0 && m.pause_quit_sel) { m.want_quit = true; }
            else { m.want_restart = true; }
        }
    }
}

// ============================================================================
// 4. Calm Frosted-Glass Immediate-Mode Software Renderer (`0` Heap Allocs!)
// ============================================================================
pure inline fn blend_px(dst: u32, r: i64, g: i64, b: i64, a256: i64) -> u32 {
    let ia = 256 - a256;
    let dr: i64 = (dst >> 16) & 255;
    let dg: i64 = (dst >> 8) & 255;
    let db: i64 = dst & 255;
    let rr = clamp((dr * ia + r * a256) >> 8, 0, 255) as! u32;
    let rg = clamp((dg * ia + g * a256) >> 8, 0, 255) as! u32;
    let rb = clamp((db * ia + b * a256) >> 8, 0, 255) as! u32;
    return 0xFF000000 | (rr << 16) | (rg << 8) | rb;
}

fn fill_rect_alpha(fb: u32[:], w: i64, h: i64, r: ui_layout::UiRect, cr: i64, cg: i64, cb: i64, a256: i64) {
    let x0 = clamp(r.x, 0, w); let x1 = clamp(r.x + r.w, 0, w);
    let y0 = clamp(r.y, 0, h); let y1 = clamp(r.y + r.h, 0, h);
    for y in y0..y1 {
        let row = y * w;
        for x in x0..x1 {
            fb[row + x] = blend_px(fb[row + x], cr, cg, cb, a256);
        }
    }
}

fn stroke_rect(fb: u32[:], w: i64, h: i64, r: ui_layout::UiRect, col: u32) {
    if r.w < 2 || r.h < 2 { return; }
    let x0 = clamp(r.x, 0, w - 1); let x1 = clamp(r.x + r.w - 1, 0, w - 1);
    let y0 = clamp(r.y, 0, h - 1); let y1 = clamp(r.y + r.h - 1, 0, h - 1);
    for x in x0..(x1 + 1) {
        fb[y0 * w + x] = col;
        fb[y1 * w + x] = col;
    }
    for y in y0..(y1 + 1) {
        fb[y * w + x0] = col;
        fb[y * w + x1] = col;
    }
}

pure fn diff_name(d: i64) -> const u8[:] =
    if d == 0 { "RECRUIT" } else if d == 2 { "NIGHTMARE" } else { "VETERAN" };

pure fn embed_name(e: i64) -> const u8[:] =
    if e == EMBED_LIVE { "ON: LIVE STREAM" }
    else if e == EMBED_SPLIT { "ON: SPLIT RAW|P3" }
    else if e == EMBED_MATTE { "ON: ML MATTE" }
    else { "OFF: RAW GAME" };

pure fn mood_name(md: i64) -> const u8[:] =
    if md == 1 { "SUBTLE" } else if md == 2 { "CLARITY" } else if md == 3 { "VIVID" } else { "CALM CINEMA" };

pure fn preset_name(p: i64) -> const u8[:] =
    if p == 1 { "GFORK Z3" }
    else if p == 2 { "ATOMIC #SM" }
    else if p == 3 { "FUTAMURA LIVE" }
    else if p == 4 { "MINIMAL STUDIO" }
    else if p == 5 { "CUSTOM TEXT" }
    else { "GFORK SUITE" };

fn render_menu_overlay(fb: u32[:], w: i64, h: i64, m: const MenuState&,
                       frags: i32, deaths: i32, target_frags: i32, match_won: bool) {
    // Calm dark-slate veil over live 3D arena background
    fill_rect_alpha(fb, w, h, ui_layout::UiRect { x: 0, y: 0, w: w, h: h }, 12, 15, 19, 156);

    let card = card_rect_px(w, h);
    fill_rect_alpha(fb, w, h, card, 18, 22, 27, 232);
    stroke_rect(fb, w, h, card, 0xFF8C734B);

    let sc: i64 = if w >= 1200 { 2 } else { 1 };
    let sc_hdr: i64 = if w >= 1200 { 3 } else { 2 };

    if m.screen == SCREEN_END {
        let hdr = slot_rect_px(0, w, h);
        let title = if match_won { "MATCH VICTORY" } else { "MATCH OVER" };
        let tcol: u32 = if match_won { 0xFFD8B878 } else { 0xFFC86858 };
        p3_ml::draw_text_bgra(fb, w, h, hdr.x + 12, hdr.y + 8, sc_hdr, title, tcol);
        let s1 = str("FRAGS: ", frags, " / ", target_frags, "   DEATHS: ", deaths);
        let r2 = slot_rect_px(2, w, h);
        p3_ml::draw_text_bgra(fb, w, h, r2.x + 12, r2.y + 8, sc + 1, s1[..], 0xFFDCD8CE);
        let r3 = slot_rect_px(3, w, h);
        let s2 = str("DIFFICULTY: ", diff_name(m.difficulty), "   OPPONENTS: ", m.bot_count);
        p3_ml::draw_text_bgra(fb, w, h, r3.x + 12, r3.y + 8, sc, s2[..], 0xFFAAB4BC);
        let r5 = slot_rect_px(5, w, h);
        fill_rect_alpha(fb, w, h, r5, 62, 52, 34, 210);
        stroke_rect(fb, w, h, r5, 0xFFC8A464);
        p3_ml::draw_text_bgra(fb, w, h, r5.x + 14, r5.y + r5.h / 2 - 4 * sc, sc, "ENTER / CLICK: PLAY AGAIN   |   ESC: MAIN MENU", 0xFFEAE2D0);
        return;
    }

    // Header
    let hdr = slot_rect_px(0, w, h);
    p3_ml::draw_text_bgra(fb, w, h, hdr.x + 4, hdr.y + 2, sc_hdr, "SECTOR-09 // ARENA", 0xFFE2D8C4);
    let sub = if m.screen == SCREEN_START { "FUTAMURA ZERO-TRAP UI + LIVE BLACK-BOX STREAM AD SIM" }
              else { "PAUSED - EDIT ADS OR SETTINGS LIVE, ESC TO RESUME" };
    p3_ml::draw_text_bgra(fb, w, h, hdr.x + 4, hdr.y + 10 * sc_hdr + 4, 1, sub, 0xFF98A4AE);

    // 9 Futamura-laid-out interactive rows
    for r in 0..MENU_ROWS {
        let rr = slot_rect_px(r + 1, w, h);
        let focused = m.focus_row == r;
        let editing = (r == 6 && m.editing_field == 1) || (r == 7 && m.editing_field == 2);
        if editing {
            fill_rect_alpha(fb, w, h, rr, 52, 64, 58, 224);
            stroke_rect(fb, w, h, rr, 0xFF98C8A8);
        } else if focused {
            fill_rect_alpha(fb, w, h, rr, 56, 48, 34, 214);
            stroke_rect(fb, w, h, rr, 0xFFC4A060);
        } else {
            fill_rect_alpha(fb, w, h, rr, 28, 33, 39, 185);
            stroke_rect(fb, w, h, rr, 0xFF424A54);
        }
        let ty = rr.y + max(3, (rr.h - 7 * sc) / 2);
        let lx = rr.x + 10;
        let vx = rr.x + (rr.w * 48) / 100;
        let lcol: u32 = if focused { 0xFFEBE4D4 } else { 0xFFB8C0C8 };
        let vcol: u32 = if editing { 0xFFBCE6C8 } else if focused { 0xFFE4BC74 } else { 0xFFCFD6DC };

        if r == 0 {
            let lbl = if m.screen == SCREEN_START { "> START MATCH" } else { "> RESUME MATCH" };
            p3_ml::draw_text_bgra(fb, w, h, lx, ty, sc, lbl, 0xFFE8C882);
        } else if r == 1 {
            p3_ml::draw_text_bgra(fb, w, h, lx, ty, sc, "DIFFICULTY", lcol);
            let s = str("< ", diff_name(m.difficulty), " >");
            p3_ml::draw_text_bgra(fb, w, h, vx, ty, sc, s[..], vcol);
        } else if r == 2 {
            p3_ml::draw_text_bgra(fb, w, h, lx, ty, sc, "AI OPPONENTS", lcol);
            let s = str("< ", m.bot_count, " BOTS >");
            p3_ml::draw_text_bgra(fb, w, h, vx, ty, sc, s[..], vcol);
        } else if r == 3 {
            p3_ml::draw_text_bgra(fb, w, h, lx, ty, sc, "STREAM AD EMULATE", lcol);
            let s = str("< ", embed_name(m.embed_mode), " >");
            p3_ml::draw_text_bgra(fb, w, h, vx, ty, sc, s[..], vcol);
        } else if r == 4 {
            p3_ml::draw_text_bgra(fb, w, h, lx, ty, sc, "AD BLEND MOOD", lcol);
            let s = str("< ", mood_name(m.blend_mood), " >");
            p3_ml::draw_text_bgra(fb, w, h, vx, ty, sc, s[..], vcol);
        } else if r == 5 {
            p3_ml::draw_text_bgra(fb, w, h, lx, ty, sc, "AD CREATIVE", lcol);
            let s = str("< ", preset_name(m.ad_preset), " >");
            p3_ml::draw_text_bgra(fb, w, h, vx, ty, sc, s[..], vcol);
        } else if r == 6 {
            p3_ml::draw_text_bgra(fb, w, h, lx, ty, sc, "CUSTOM HEADLINE", lcol);
            var txt: u8[24] = [0; 24];
            var n_t = min(m.custom_h1_len, 22);
            for i in 0..n_t { txt[i] = m.custom_h1[i]; }
            if editing && ((m.cursor_blink / 18) & 1) == 0 { txt[n_t] = '|'; n_t += 1; }
            p3_ml::draw_text_bgra(fb, w, h, vx, ty, sc, txt[0..n_t], vcol);
        } else if r == 7 {
            p3_ml::draw_text_bgra(fb, w, h, lx, ty, sc, "CUSTOM SUBLINE", lcol);
            var txt: u8[28] = [0; 28];
            var n_t = min(m.custom_h2_len, 26);
            for i in 0..n_t { txt[i] = m.custom_h2[i]; }
            if editing && ((m.cursor_blink / 18) & 1) == 0 { txt[n_t] = '|'; n_t += 1; }
            p3_ml::draw_text_bgra(fb, w, h, vx, ty, sc, txt[0..n_t], vcol);
        } else {
            if m.screen == SCREEN_START {
                p3_ml::draw_text_bgra(fb, w, h, lx, ty, sc, "QUIT TO DESKTOP", 0xFFC88A78);
            } else {
                let r_lbl = if !m.pause_quit_sel { "> RESTART MATCH <" } else { "RESTART MATCH" };
                let q_lbl = if m.pause_quit_sel { "> QUIT TO DESKTOP <" } else { "QUIT TO DESKTOP" };
                let r_col: u32 = if !m.pause_quit_sel { 0xFFE4BC74 } else { 0xFFAAB2BA };
                let q_col: u32 = if m.pause_quit_sel { 0xFFD88878 } else { 0xFFAAB2BA };
                p3_ml::draw_text_bgra(fb, w, h, lx, ty, sc, r_lbl, r_col);
                p3_ml::draw_text_bgra(fb, w, h, rr.x + rr.w / 2 + 10, ty, sc, q_lbl, q_col);
            }
        }
    }

    // Footer hint (<= 84 chars so it fits strictly inside card width at 960x540!)
    let ftr = slot_rect_px(10, w, h);
    p3_ml::draw_text_bgra(fb, w, h, ftr.x + 4, ftr.y + 4, 1,
                          "CLICK/ARROWS | ROWS 7-8: TYPE AD | PLAY: T=AD, TAB=SPLIT, R=RELOAD, ESC=MENU",
                          0xFF94A0AA);
}

// Calm top-center gameplay HUD bar (interactive mode only, never pollutes headless capture!)
fn render_play_hud_bar(fb: u32[:], w: i64, h: i64, m: const MenuState&,
                       frags: i32, deaths: i32, target_frags: i32,
                       hp: i32, armor: i32, ammo: i32, clip: i32,
                       player_alive: bool, respawn_t: f32) {
    let bw = min(w - 24, 620);
    let bx = (w - bw) / 2;
    let bar = ui_layout::UiRect { x: bx, y: 10, w: bw, h: 24 };
    fill_rect_alpha(fb, w, h, bar, 16, 20, 25, 178);
    stroke_rect(fb, w, h, bar, 0xFF6B5D45);
    let emb = if m.embed_mode == EMBED_OFF { "OFF" }
              else if m.embed_mode == EMBED_SPLIT { "SPLIT" }
              else if m.embed_mode == EMBED_MATTE { "MATTE" }
              else { "LIVE" };
    let top = str("FRAGS ", frags, "/", target_frags, " | D ", deaths,
                  " | ", diff_name(m.difficulty), " | BOTS ", m.bot_count,
                  " | [T] STREAM AD: ", emb, " | [ESC] MENU");
    p3_ml::draw_text_bgra(fb, w, h, bx + 10, 18, 1, top[..], 0xFFDCD6C8);

    // Compact numeric readouts neatly aligned beside the bottom-left smoked-glass HUD
    let st_s = str("HP ", hp, "  AR ", armor, "  RL ", clip, "/4 (", ammo, ")");
    p3_ml::draw_text_bgra(fb, w, h, (w * 26) / 1000, (h * 775) / 1000, 1, st_s[..], 0xFFD2C8B2);

    if !player_alive {
        let rt10 = max(0, (respawn_t * 10.0) as! i64);
        let dead_r = ui_layout::UiRect { x: w / 2 - 140, y: h / 2 - 24, w: 280, h: 48 };
        fill_rect_alpha(fb, w, h, dead_r, 34, 16, 16, 210);
        stroke_rect(fb, w, h, dead_r, 0xFFB86252);
        let ds = str("ELIMINATED - RESPAWN ", rt10 / 10, ".", rt10 % 10, "S");
        p3_ml::draw_text_bgra(fb, w, h, w / 2 - 110, h / 2 - 4, 1, ds[..], 0xFFEED0C8);
    }
}
