// SECTOR-09: Zero-Trap Futamura-Compiled Declarative Pixel UI & Deterministic Replay (`examples/games_pilot/ui_futamura.goose`)
// Inlines `ui_layout` (#insert #run Futamura rects) + `replay` (`.s09rec` `S09R` tape adapter over `gfork_ui::ReplayTape`):
//   - Start Menu, Live Pause/ESC Menu, Match-End Overlay, AND Interactive Replay Player Transport Bar!
//   - Controls Difficulty, AI Opponents (0..6), Match Recording (ON/OFF), Replay Playback, Live Ad-Embed Hood
//     (ON/OFF, Split, Matte), Ad Blend Mood, Fixed Ad Presets, and Live Keyboard Custom Headline/Subline Editing!
namespace ui_futamura;

import std;
import gfork_ui from "../../packages/gfork_ui";
import world, gsim;
#import comptime;
#import gfork_ui from "../../packages/gfork_ui";

// Futamura 1st-Projection (inlined from `ui_layout.goose`): solves the 13-slot modal menu, horizontal
// Pause Row split, AND 4-widget Replay transport bar ONCE at compile time (`#run`), proves bounds-inclusion
// & pairwise disjointness, and emits static 0-alloc coordinate tables!
#insert #run {
    let vp = gfork_ui::UiRect { x: 0, y: 0, w: 1000, h: 1000 };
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

    let p_cons: gfork_ui::UiConstraint[2] = [
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },
        gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 },
    ];
    var p_btns: gfork_ui::UiRect[2] = [gfork_ui::UiRect {}; 2];
    assert(gfork_ui::split_h(rects[11], p_cons[..], 10, p_btns[..]) == 2);
    gfork_ui::verify_siblings(rects[11], p_btns[..], 2);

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
    emit(code[..]);
};

const MENU_ROWS: i64 = 11;

pure inline fn slot_rect_px(slot: i64, w: i64, h: i64) -> gfork_ui::UiRect =
    gfork_ui::rect_from_milli(UI_SLOTS_M[..], clamp(slot, 0, 12), w, h);

pure inline fn card_rect_px(w: i64, h: i64) -> gfork_ui::UiRect =
    gfork_ui::rect_from_milli(UI_CARD_M[..], 0, w, h);

pure inline fn pause_btn_px(idx: i64, w: i64, h: i64) -> gfork_ui::UiRect =
    gfork_ui::rect_from_milli(UI_PAUSE_ROW_M[..], clamp(idx, 0, 1), w, h);

pure inline fn replay_bar_px(w: i64, h: i64) -> gfork_ui::UiRect =
    gfork_ui::rect_from_milli(UI_REPLAY_BAR_M[..], 0, w, h);

pure inline fn replay_slot_px(idx: i64, w: i64, h: i64) -> gfork_ui::UiRect =
    gfork_ui::rect_from_milli(UI_REPLAY_SLOTS_M[..], clamp(idx, 0, 3), w, h);

// ============================================================================
// 1. Interactive Game, Recorder & Replay-Player State (Zero-Alloc Fixed Buffers)
// ============================================================================
const SCREEN_START:  i64 = 0;
const SCREEN_PLAY:   i64 = 1;
const SCREEN_PAUSE:  i64 = 2;
const SCREEN_END:    i64 = 3;
const SCREEN_REPLAY: i64 = 4;

const EMBED_LIVE:  i64 = 0;
const EMBED_SPLIT: i64 = 1;
const EMBED_MATTE: i64 = 2;
const EMBED_OFF:   i64 = 3;

struct MenuState {
    screen:           i64    = 0,
    focus_row:        i64    = 0, // 0..10
    editing_field:    i64    = 0, // 0=none, 1=headline, 2=subline
    difficulty:       i64    = 1, // 0=RECRUIT, 1=VETERAN, 2=NIGHTMARE
    bot_count:        i64    = 3, // 0..6 AI opponents
    record_enabled:   bool   = true,
    has_replay:       bool   = false,
    replay_sec:       i64    = 0,
    replay_active:    bool   = false, // true when Pause Menu was opened from SCREEN_REPLAY
    replay_paused:    bool   = false,
    replay_speed:     i64    = 1,     // 0=0.5x, 1=1.0x, 2=2.0x
    replay_seek_frac: f64    = -1.0,  // >=0.0 when user clicked timeline scrubber
    replay_seek_dt:   i64    = 0,     // +/- ticks from keyboard seek
    embed_mode:       i64    = 0,     // EMBED_LIVE | SPLIT | MATTE | OFF
    blend_mood:       i64    = 0,     // 0=CALM CINEMA, 1=SUBTLE, 2=CLARITY, 3=VIVID
    ad_preset:        i64    = 0,     // 0..5 (5=CUSTOM TEXT)
    custom_h1:        u8[24] = [0; 24],
    custom_h1_len:    i64    = 0,
    custom_h2:        u8[28] = [0; 28],
    custom_h2_len:    i64    = 0,
    ad_dirty:         bool   = false,
    want_start:       bool   = false,
    want_resume:      bool   = false,
    want_restart:     bool   = false,
    want_play_replay: bool   = false,
    want_exit_replay: bool   = false,
    want_quit:        bool   = false,
    pause_quit_sel:   bool   = false,
    prev_mx:          i64    = -1,
    prev_my:          i64    = -1,
    cursor_blink:     i64    = 0,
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
    if row == 2 {
        m.record_enabled = !m.record_enabled;
    } else if row == 3 {
        m.difficulty = ((m.difficulty + dir) % 3 + 3) % 3;
    } else if row == 4 {
        m.bot_count = clamp(m.bot_count + dir, 0, 6);
    } else if row == 5 {
        m.embed_mode = ((m.embed_mode + dir) % 4 + 4) % 4;
    } else if row == 6 {
        m.blend_mood = ((m.blend_mood + dir) % 4 + 4) % 4;
        m.ad_dirty = true;
    } else if row == 7 {
        m.ad_preset = ((m.ad_preset + dir) % 6 + 6) % 6;
        m.ad_dirty = true;
    } else if row == 10 && m.screen == SCREEN_PAUSE {
        m.pause_quit_sel = !m.pause_quit_sel;
    }
}

fn menu_handle_input(m: MenuState&, w: i64, h: i64,
                     mx: i64, my: i64, click_l: bool, nav: i32,
                     chars: const i32[:], n_chars: i64) {
    m.want_start = false;
    m.want_resume = false;
    m.want_restart = false;
    m.want_play_replay = false;
    m.want_exit_replay = false;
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

    if m.editing_field != 0 {
        if nav_back {
            if m.editing_field == 1 && m.custom_h1_len > 0 {
                m.custom_h1_len -= 1; m.ad_dirty = true; m.ad_preset = 5;
            } else if m.editing_field == 2 && m.custom_h2_len > 0 {
                m.custom_h2_len -= 1; m.ad_dirty = true; m.ad_preset = 5;
            }
        }
        for i in 0..min(max(0, n_chars), chars.len) {
            if chars[i] < 32 || chars[i] > 126 { continue; }
            let c = to_upper_ascii(chars[i] as! u8);
            if !is_allowed_ad_char(c) { continue; }
            if m.editing_field == 1 && m.custom_h1_len < 16 {
                m.custom_h1[m.custom_h1_len] = c; m.custom_h1_len += 1;
                m.ad_preset = 5; m.ad_dirty = true;
            } else if m.editing_field == 2 && m.custom_h2_len < 22 {
                m.custom_h2[m.custom_h2_len] = c; m.custom_h2_len += 1;
                m.ad_preset = 5; m.ad_dirty = true;
            }
        }
        if nav_enter || nav_esc { m.editing_field = 0; return; }
        if nav_up { m.editing_field = 0; m.focus_row = (m.focus_row + MENU_ROWS - 1) % MENU_ROWS; return; }
        if nav_down { m.editing_field = 0; m.focus_row = (m.focus_row + 1) % MENU_ROWS; return; }
        if !click_l { return; }
        m.editing_field = 0;
    }

    if nav_esc && m.screen == SCREEN_PAUSE {
        m.want_resume = true;
        return;
    }

    let mouse_moved = (m.prev_mx >= 0) && (mx != m.prev_mx || my != m.prev_my);
    m.prev_mx = mx;
    m.prev_my = my;
    var clicked_row: i64 = -1;
    var clicked_right = false;
    var clicked_pause_quit = false;
    for r in 0..MENU_ROWS {
        let rr = slot_rect_px(r + 1, w, h);
        if r == 10 && m.screen == SCREEN_PAUSE {
            let in_p0 = gfork_ui::rect_contains(pause_btn_px(0, w, h), mx, my);
            let in_p1 = gfork_ui::rect_contains(pause_btn_px(1, w, h), mx, my);
            if in_p0 || in_p1 {
                if mouse_moved || click_l {
                    m.focus_row = r;
                    m.pause_quit_sel = in_p1;
                }
                if click_l {
                    clicked_row = r;
                    clicked_pause_quit = in_p1;
                }
            }
        } else if gfork_ui::rect_contains(rr, mx, my) {
            if mouse_moved || click_l { m.focus_row = r; }
            if click_l {
                clicked_row = r;
                clicked_right = mx >= (rr.x + rr.w / 2);
            }
        }
    }

    if nav_up    { m.focus_row = (m.focus_row + MENU_ROWS - 1) % MENU_ROWS; }
    if nav_down  { m.focus_row = (m.focus_row + 1) % MENU_ROWS; }
    if nav_left  { menu_step_row_delta(m, m.focus_row, -1); }
    if nav_right { menu_step_row_delta(m, m.focus_row, 1); }

    let act_row = if clicked_row >= 0 { clicked_row } else if nav_enter { m.focus_row } else { -1 };
    if act_row >= 0 {
        if act_row == 0 {
            if m.screen == SCREEN_START { m.want_start = true; }
            else { m.want_resume = true; }
        } else if act_row == 1 {
            if m.replay_active { m.want_exit_replay = true; }
            else if m.has_replay { m.want_play_replay = true; }
        } else if act_row >= 2 && act_row <= 7 {
            let dir: i64 = if clicked_row >= 0 && !clicked_right { -1 } else { 1 };
            menu_step_row_delta(m, act_row, dir);
        } else if act_row == 8 {
            m.editing_field = 1;
            if m.ad_preset != 5 { m.ad_preset = 5; m.ad_dirty = true; }
        } else if act_row == 9 {
            m.editing_field = 2;
            if m.ad_preset != 5 { m.ad_preset = 5; m.ad_dirty = true; }
        } else if act_row == 10 {
            if m.screen == SCREEN_START { m.want_quit = true; }
            else if (clicked_row >= 0 && clicked_pause_quit) || (clicked_row < 0 && m.pause_quit_sel) { m.want_quit = true; }
            else { m.want_restart = true; }
        }
    }
}

// Interactive Replay Player Transport + Clickable Ad-Embed Hood Control Handler!
fn replay_handle_input(m: MenuState&, w: i64, h: i64,
                       mx: i64, my: i64, click_l: bool, nav: i32) {
    m.replay_seek_frac = -1.0;
    m.replay_seek_dt = 0;
    if (nav & (1 << 7)) != 0 { m.replay_paused = !m.replay_paused; } // Space
    if (nav & (1 << 2)) != 0 { m.replay_seek_dt = -240; }            // Left (-2s)
    if (nav & (1 << 3)) != 0 { m.replay_seek_dt = 240; }             // Right (+2s)
    if !click_l { return; }
    if gfork_ui::rect_contains(replay_slot_px(0, w, h), mx, my) {
        m.replay_paused = !m.replay_paused;
    } else if gfork_ui::rect_contains(replay_slot_px(1, w, h), mx, my) {
        let tr = replay_slot_px(1, w, h);
        m.replay_seek_frac = clamp((mx - tr.x) / max(1.0, tr.w * 1.0), 0.0, 1.0);
    } else if gfork_ui::rect_contains(replay_slot_px(2, w, h), mx, my) {
        m.replay_speed = (m.replay_speed + 1) % 3;
    } else if gfork_ui::rect_contains(replay_slot_px(3, w, h), mx, my) {
        m.embed_mode = if m.embed_mode == EMBED_OFF { EMBED_LIVE } else { EMBED_OFF };
    }
}

// ============================================================================
// 2. Calm Frosted-Glass Immediate-Mode Software Renderer (backed by `gfork_ui`)
// ============================================================================

pure fn diff_name(d: i64) -> const u8[:] =
    if d == 0 { "RECRUIT" } else if d == 2 { "NIGHTMARE" } else { "VETERAN" };

pure fn embed_name(e: i64) -> const u8[:] =
    if e == EMBED_LIVE { "ON: LIVE STREAM" }
    else if e == EMBED_SPLIT { "ON: SPLIT RAW|P3" }
    else if e == EMBED_MATTE { "ON: ML MATTE" }
    else { "OFF: RAW GAME" };

pure fn embed_short(e: i64) -> const u8[:] =
    if e == EMBED_OFF { "OFF" } else if e == EMBED_SPLIT { "SPLIT" } else if e == EMBED_MATTE { "MATTE" } else { "LIVE" };

pure fn mood_name(md: i64) -> const u8[:] =
    if md == 1 { "SUBTLE" } else if md == 2 { "CLARITY" } else if md == 3 { "VIVID" } else { "CALM CINEMA" };

pure fn preset_name(p: i64) -> const u8[:] =
    if p == 1 { "GFORK Z3" }
    else if p == 2 { "ATOMIC #SM" }
    else if p == 3 { "FUTAMURA LIVE" }
    else if p == 4 { "MINIMAL STUDIO" }
    else if p == 5 { "CUSTOM TEXT" }
    else { "GFORK SUITE" };

pure fn speed_name(sp: i64) -> const u8[:] =
    if sp == 0 { "0.5X" } else if sp == 2 { "2.0X" } else { "1.0X" };

fn fmt_mmss(sec: i64, out: u8[5]&) {
    let s = max(0, sec);
    let mm = min(99, s / 60);
    let ss = s % 60;
    out[0] = ('0' + (mm / 10)) as! u8;
    out[1] = ('0' + (mm % 10)) as! u8;
    out[2] = ':';
    out[3] = ('0' + (ss / 10)) as! u8;
    out[4] = ('0' + (ss % 10)) as! u8;
}

fn render_menu_overlay(fb: u32[:], w: i64, h: i64, m: const MenuState&,
                       frags: i32, deaths: i32, target_frags: i32, match_won: bool) {
    gfork_ui::fill_rect_alpha(fb, w, h, gfork_ui::UiRect { x: 0, y: 0, w: w, h: h }, 12, 15, 19, 156);
    let card = card_rect_px(w, h);
    gfork_ui::fill_rect_alpha(fb, w, h, card, 18, 22, 27, 232);
    gfork_ui::stroke_rect(fb, w, h, card, 0xFF8C734B);

    let sc: i64 = if w >= 1200 { 2 } else { 1 };
    let sc_hdr: i64 = if w >= 1200 { 3 } else { 2 };

    if m.screen == SCREEN_END {
        let hdr = slot_rect_px(0, w, h);
        let title = if match_won { "MATCH VICTORY" } else { "MATCH OVER" };
        let tcol: u32 = if match_won { 0xFFD8B878 } else { 0xFFC86858 };
        gfork_ui::draw_text_bgra(fb, w, h, hdr.x + 12, hdr.y + 8, sc_hdr, title, tcol);
        let s1 = str("FRAGS: ", frags, " / ", target_frags, "   DEATHS: ", deaths);
        let r2 = slot_rect_px(2, w, h);
        gfork_ui::draw_text_bgra(fb, w, h, r2.x + 12, r2.y + 8, sc + 1, s1[..], 0xFFDCD8CE);
        let r3 = slot_rect_px(3, w, h);
        let s2 = str("DIFFICULTY: ", diff_name(m.difficulty), "   OPPONENTS: ", m.bot_count);
        gfork_ui::draw_text_bgra(fb, w, h, r3.x + 12, r3.y + 8, sc, s2[..], 0xFFAAB4BC);
        let r5 = slot_rect_px(5, w, h);
        gfork_ui::fill_rect_alpha(fb, w, h, r5, 62, 52, 34, 210);
        gfork_ui::stroke_rect(fb, w, h, r5, 0xFFC8A464);
        gfork_ui::draw_text_bgra(fb, w, h, r5.x + 14, r5.y + r5.h / 2 - 4 * sc, sc, "ENTER / CLICK: PLAY AGAIN   |   ESC: MENU", 0xFFEAE2D0);
        return;
    }

    let hdr = slot_rect_px(0, w, h);
    gfork_ui::draw_text_bgra(fb, w, h, hdr.x + 4, hdr.y + 2, sc_hdr, "SECTOR-09 // ARENA", 0xFFE2D8C4);
    let sub = if m.screen == SCREEN_START { "FUTAMURA ZERO-TRAP UI + REPLAY PLAYER + LIVE AD HOOD" }
              else if m.replay_active { "REPLAY PAUSED - EDIT ADS OR HOOD LIVE, ESC TO RESUME" }
              else { "PAUSED - EDIT ADS OR SETTINGS LIVE, ESC TO RESUME" };
    gfork_ui::draw_text_bgra(fb, w, h, hdr.x + 4, hdr.y + 10 * sc_hdr + 3, 1, sub, 0xFF98A4AE);

    for r in 0..MENU_ROWS {
        let rr = slot_rect_px(r + 1, w, h);
        let focused = m.focus_row == r;
        let editing = (r == 8 && m.editing_field == 1) || (r == 9 && m.editing_field == 2);
        if !(r == 10 && m.screen == SCREEN_PAUSE) {
            if editing {
                gfork_ui::fill_rect_alpha(fb, w, h, rr, 52, 64, 58, 224);
                gfork_ui::stroke_rect(fb, w, h, rr, 0xFF98C8A8);
            } else if focused {
                gfork_ui::fill_rect_alpha(fb, w, h, rr, 56, 48, 34, 214);
                gfork_ui::stroke_rect(fb, w, h, rr, 0xFFC4A060);
            } else {
                gfork_ui::fill_rect_alpha(fb, w, h, rr, 28, 33, 39, 185);
                gfork_ui::stroke_rect(fb, w, h, rr, 0xFF424A54);
            }
        }
        let ty = rr.y + max(3, (rr.h - 7 * sc) / 2);
        let lx = rr.x + 10;
        let vx = rr.x + (rr.w * 46) / 100;
        let lcol: u32 = if focused { 0xFFEBE4D4 } else { 0xFFB8C0C8 };
        let vcol: u32 = if editing { 0xFFBCE6C8 } else if focused { 0xFFE4BC74 } else { 0xFFCFD6DC };

        if r == 0 {
            let lbl = if m.screen == SCREEN_START { "> START MATCH" }
                      else if m.replay_active { "> RESUME REPLAY" }
                      else { "> RESUME MATCH" };
            gfork_ui::draw_text_bgra(fb, w, h, lx, ty, sc, lbl, 0xFFE8C882);
        } else if r == 1 {
            if m.replay_active {
                gfork_ui::draw_text_bgra(fb, w, h, lx, ty, sc, "> EXIT REPLAY TO MENU", 0xFFD8B878);
            } else if m.has_replay {
                var tb: u8[5] = [0; 5];
                fmt_mmss(m.replay_sec, tb);
                let s = str("> PLAY RECORDING (", tb[..], ")");
                gfork_ui::draw_text_bgra(fb, w, h, lx, ty, sc, s[..], 0xFF9EC8B8);
            } else {
                gfork_ui::draw_text_bgra(fb, w, h, lx, ty, sc, "PLAY RECORDING (NONE YET)", 0xFF6B747E);
            }
        } else if r == 2 {
            gfork_ui::draw_text_bgra(fb, w, h, lx, ty, sc, "RECORD MATCH [F5]", lcol);
            let s = if m.record_enabled { "< ON: AUTO-SAVE >" } else { "< OFF >" };
            gfork_ui::draw_text_bgra(fb, w, h, vx, ty, sc, s, if m.record_enabled { 0xFFE29278 } else { vcol });
        } else if r == 3 {
            gfork_ui::draw_text_bgra(fb, w, h, lx, ty, sc, "DIFFICULTY", lcol);
            let s = str("< ", diff_name(m.difficulty), " >");
            gfork_ui::draw_text_bgra(fb, w, h, vx, ty, sc, s[..], vcol);
        } else if r == 4 {
            gfork_ui::draw_text_bgra(fb, w, h, lx, ty, sc, "AI OPPONENTS", lcol);
            let s = str("< ", m.bot_count, " BOTS >");
            gfork_ui::draw_text_bgra(fb, w, h, vx, ty, sc, s[..], vcol);
        } else if r == 5 {
            gfork_ui::draw_text_bgra(fb, w, h, lx, ty, sc, "AD EMBED HOOD", lcol);
            let s = str("< ", embed_name(m.embed_mode), " >");
            gfork_ui::draw_text_bgra(fb, w, h, vx, ty, sc, s[..], vcol);
        } else if r == 6 {
            gfork_ui::draw_text_bgra(fb, w, h, lx, ty, sc, "AD BLEND MOOD", lcol);
            let s = str("< ", mood_name(m.blend_mood), " >");
            gfork_ui::draw_text_bgra(fb, w, h, vx, ty, sc, s[..], vcol);
        } else if r == 7 {
            gfork_ui::draw_text_bgra(fb, w, h, lx, ty, sc, "AD CREATIVE", lcol);
            let s = str("< ", preset_name(m.ad_preset), " >");
            gfork_ui::draw_text_bgra(fb, w, h, vx, ty, sc, s[..], vcol);
        } else if r == 8 {
            gfork_ui::draw_text_bgra(fb, w, h, lx, ty, sc, "CUSTOM HEADLINE", lcol);
            var txt: u8[24] = [0; 24];
            var n_t = clamp(m.custom_h1_len, 0, 22);
            for i in 0..n_t { txt[i] = m.custom_h1[i]; }
            if editing && ((m.cursor_blink / 18) & 1) == 0 { txt[n_t] = '|'; n_t += 1; }
            gfork_ui::draw_text_bgra(fb, w, h, vx, ty, sc, txt[0..n_t], vcol);
        } else if r == 9 {
            gfork_ui::draw_text_bgra(fb, w, h, lx, ty, sc, "CUSTOM SUBLINE", lcol);
            var txt: u8[28] = [0; 28];
            var n_t = clamp(m.custom_h2_len, 0, 26);
            for i in 0..n_t { txt[i] = m.custom_h2[i]; }
            if editing && ((m.cursor_blink / 18) & 1) == 0 { txt[n_t] = '|'; n_t += 1; }
            gfork_ui::draw_text_bgra(fb, w, h, vx, ty, sc, txt[0..n_t], vcol);
        } else if m.screen == SCREEN_START {
            gfork_ui::draw_text_bgra(fb, w, h, lx, ty, sc, "QUIT TO DESKTOP", 0xFFC88A78);
        } else {
            // Futamura `split_h` proved 2-button Pause Row (`UI_PAUSE_ROW_M[0..1]`)!
            let b0 = pause_btn_px(0, w, h);
            let b1 = pause_btn_px(1, w, h);
            let sel0 = focused && !m.pause_quit_sel;
            let sel1 = focused && m.pause_quit_sel;
            gfork_ui::fill_rect_alpha(fb, w, h, b0, if sel0 { 56 } else { 28 }, if sel0 { 48 } else { 33 }, if sel0 { 34 } else { 39 }, 204);
            gfork_ui::stroke_rect(fb, w, h, b0, if sel0 { 0xFFC4A060 } else { 0xFF424A54 });
            gfork_ui::fill_rect_alpha(fb, w, h, b1, if sel1 { 58 } else { 28 }, if sel1 { 36 } else { 33 }, if sel1 { 34 } else { 39 }, 204);
            gfork_ui::stroke_rect(fb, w, h, b1, if sel1 { 0xFFD88878 } else { 0xFF424A54 });
            gfork_ui::draw_text_bgra(fb, w, h, b0.x + 10, ty, sc, if m.replay_active { "RESTART REPLAY" } else { "RESTART MATCH" },
                                  if sel0 { 0xFFE4BC74 } else { 0xFFCFD6DC });
            gfork_ui::draw_text_bgra(fb, w, h, b1.x + 10, ty, sc, "QUIT TO DESKTOP",
                                  if sel1 { 0xFFD88878 } else { 0xFFC88A78 });
        }
    }

    let ftr = slot_rect_px(12, w, h);
    gfork_ui::draw_text_bgra(fb, w, h, ftr.x + 4, ftr.y + 4, 1,
                          "PLAY: T=AD HOOD, TAB=SPLIT, F5=REC, ESC=MENU | REPLAY: SPC=PLAY, LEFT/RIGHT=SEEK",
                          0xFF94A0AA);
}

fn render_play_hud_bar(fb: u32[:], w: i64, h: i64, m: const MenuState&,
                       frags: i32, deaths: i32, target_frags: i32,
                       hp: i32, armor: i32, ammo: i32, clip: i32,
                       player_alive: bool, respawn_t: f32,
                       is_rec: bool, rec_sec: i64) {
    let bw = min(w - 24, 680);
    let bx = (w - bw) / 2;
    let bar = gfork_ui::UiRect { x: bx, y: 10, w: bw, h: 24 };
    gfork_ui::fill_rect_alpha(fb, w, h, bar, 16, 20, 25, 178);
    gfork_ui::stroke_rect(fb, w, h, bar, if is_rec { 0xFFB85848 } else { 0xFF6B5D45 });
    var rb: u8[5] = [0; 5];
    fmt_mmss(rec_sec, rb);
    let top = if is_rec {
        str("REC ", rb[..], " | FRAGS ", frags, "/", target_frags, " | ", diff_name(m.difficulty),
            " | [T] AD HOOD: ", embed_short(m.embed_mode), " | [ESC] MENU")
    } else {
        str("FRAGS ", frags, "/", target_frags, " | D ", deaths, " | ", diff_name(m.difficulty),
            " | BOTS ", m.bot_count, " | [T] AD HOOD: ", embed_short(m.embed_mode), " | [ESC] MENU")
    };
    gfork_ui::draw_text_bgra(fb, w, h, bx + 10, 18, 1, top[..], if is_rec { 0xFFF0D4C8 } else { 0xFFDCD6C8 });

    let st_s = str("HP ", hp, "  AR ", armor, "  RL ", clip, "/4 (", ammo, ")");
    gfork_ui::draw_text_bgra(fb, w, h, (w * 26) / 1000, (h * 775) / 1000, 1, st_s[..], 0xFFD2C8B2);

    if !player_alive {
        let rt10 = if respawn_t >= 0.0 && respawn_t <= 999.0 { (respawn_t * 10.0) as! i64 } else { 0 };
        let dead_r = gfork_ui::UiRect { x: w / 2 - 140, y: h / 2 - 24, w: 280, h: 48 };
        gfork_ui::fill_rect_alpha(fb, w, h, dead_r, 34, 16, 16, 210);
        gfork_ui::stroke_rect(fb, w, h, dead_r, 0xFFB86252);
        let ds = str("ELIMINATED - RESPAWN ", rt10 / 10, ".", rt10 % 10, "S");
        gfork_ui::draw_text_bgra(fb, w, h, w / 2 - 110, h / 2 - 4, 1, ds[..], 0xFFEED0C8);
    }
}

// Futamura-laid-out Interactive Replay Player Transport & Live Ad-Embed Hood Overlay Bar!
fn render_replay_hud_bar(fb: u32[:], w: i64, h: i64, m: const MenuState&,
                         cur_tick: i64, total_ticks: i64) {
    // Top compact status pill
    let tw = min(w - 24, 660);
    let tx = (w - tw) / 2;
    let top_r = gfork_ui::UiRect { x: tx, y: 10, w: tw, h: 24 };
    gfork_ui::fill_rect_alpha(fb, w, h, top_r, 16, 22, 27, 190);
    gfork_ui::stroke_rect(fb, w, h, top_r, 0xFF7CA49C);
    let top_s = str("REPLAY PLAYER | AD HOOD: ", embed_short(m.embed_mode),
                    " | CREATIVE: ", preset_name(m.ad_preset),
                    " | [T] ON/OFF [TAB] SPLIT [C] AD [ESC] MENU");
    gfork_ui::draw_text_bgra(fb, w, h, tx + 10, 18, 1, top_s[..], 0xFFDCE8E2);

    // Bottom Futamura-solved 4-widget transport bar (`UI_REPLAY_BAR_M` + `UI_REPLAY_SLOTS_M[0..3]`)
    let bar = replay_bar_px(w, h);
    gfork_ui::fill_rect_alpha(fb, w, h, bar, 16, 20, 26, 218);
    gfork_ui::stroke_rect(fb, w, h, bar, 0xFF8C734B);

    let b_play = replay_slot_px(0, w, h);
    let b_time = replay_slot_px(1, w, h);
    let b_spd  = replay_slot_px(2, w, h);
    let b_hood = replay_slot_px(3, w, h);

    // 0: PLAY / PAUSE button
    gfork_ui::fill_rect_alpha(fb, w, h, b_play, if m.replay_paused { 58 } else { 32 }, 42, 36, 210);
    gfork_ui::stroke_rect(fb, w, h, b_play, if m.replay_paused { 0xFFE4BC74 } else { 0xFF687480 });
    gfork_ui::draw_text_bgra(fb, w, h, b_play.x + 8, b_play.y + max(3, (b_play.h - 7) / 2), 1,
                          if m.replay_paused { "> PLAY [SPC]" } else { "|| PAUSE [SPC]" }, 0xFFEAE2D0);

    // 1: Clickable Timeline Scrubber + MM:SS / MM:SS
    gfork_ui::fill_rect_alpha(fb, w, h, b_time, 24, 28, 34, 210);
    gfork_ui::stroke_rect(fb, w, h, b_time, 0xFF4A545E);
    let prog = if total_ticks > 0 { clamp((cur_tick * (b_time.w - 4)) / total_ticks, 0, max(0, b_time.w - 4)) } else { 0 };
    if prog > 0 {
        let fill_r = gfork_ui::UiRect { x: b_time.x + 2, y: b_time.y + 2, w: prog, h: max(2, b_time.h - 4) };
        gfork_ui::fill_rect_alpha(fb, w, h, fill_r, 118, 96, 58, 195);
    }
    var t_cur: u8[5] = [0; 5]; var t_tot: u8[5] = [0; 5];
    fmt_mmss(cur_tick / 120, t_cur);
    fmt_mmss(total_ticks / 120, t_tot);
    let ts = str(t_cur[..], " / ", t_tot[..], "  (CLICK TO SEEK)");
    gfork_ui::draw_text_bgra(fb, w, h, b_time.x + 10, b_time.y + max(3, (b_time.h - 7) / 2), 1, ts[..], 0xFFE6E2D8);

    // 2: Speed selector
    gfork_ui::fill_rect_alpha(fb, w, h, b_spd, 30, 36, 42, 210);
    gfork_ui::stroke_rect(fb, w, h, b_spd, 0xFF5A6874);
    let ss = str("SPD ", speed_name(m.replay_speed));
    gfork_ui::draw_text_bgra(fb, w, h, b_spd.x + 8, b_spd.y + max(3, (b_spd.h - 7) / 2), 1, ss[..], 0xFFCFD8E0);

    // 3: Live Ad-Embed Hood ON/OFF toggle button!
    let hood_on = m.embed_mode != EMBED_OFF;
    gfork_ui::fill_rect_alpha(fb, w, h, b_hood, if hood_on { 36 } else { 44 }, if hood_on { 62 } else { 34 }, if hood_on { 54 } else { 36 }, 220);
    gfork_ui::stroke_rect(fb, w, h, b_hood, if hood_on { 0xFF8CD0B0 } else { 0xFFA46458 });
    let hs = str("AD HOOD: ", embed_short(m.embed_mode), " [T]");
    gfork_ui::draw_text_bgra(fb, w, h, b_hood.x + 8, b_hood.y + max(3, (b_hood.h - 7) / 2), 1, hs[..],
                          if hood_on { 0xFFC8F0DC } else { 0xFFE8B8B0 });
}

// ============================================================================
// 3. Deterministic 120 Hz Match Recorder & Seekable Replay (inlined from `replay.goose`)
// ============================================================================
const REC_MAGIC0: u8 = 'S';
const REC_MAGIC1: u8 = '0';
const REC_MAGIC2: u8 = '9';
const REC_MAGIC3: u8 = 'R';
const REC_MAX_TICKS: i64 = gfork_ui::TAPE_MAX_TICKS;

pure fn unpack_tick(t: const gfork_ui::TapeTick&) -> gsim::PlayerInput = gsim::PlayerInput {
    fwd:     gfork_ui::tape_dequant_f32(t.fwd_q),
    strafe:  gfork_ui::tape_dequant_f32(t.strafe_q),
    yaw_d:   gfork_ui::tape_dequant_f32(t.yaw_q),
    pitch_d: gfork_ui::tape_dequant_f32(t.pitch_q),
    jump:    (t.flags & 1) != 0,
    fire:    (t.flags & 2) != 0,
    reload:  (t.flags & 4) != 0,
};

fn log_begin(tape: gfork_ui::ReplayTape&, seed: u64, difficulty: i32, bot_count: i32, match_mode: bool, scene_id: i32) {
    let d_u = clamp(difficulty as i64, 0, 2) as! u32;
    let b_u = clamp(bot_count as i64, 0, gsim::MAX_BOTS) as! u32;
    let s_u = clamp(scene_id as i64, 0, 3) as! u32;
    gfork_ui::tape_begin(tape, REC_MAGIC0, REC_MAGIC1, REC_MAGIC2, REC_MAGIC3, seed,
                         d_u, b_u, if match_mode { 1 } else { 0 }, s_u);
}

// Records one quantized tick directly into `tape` and returns the exact quantized `PlayerInput` for `gsim::sim_step`.
fn log_record_input(tape: gfork_ui::ReplayTape&, inp: const gsim::PlayerInput&) -> gsim::PlayerInput {
    var fl: u32 = 0;
    if inp.jump   { fl |= 1; }
    if inp.fire   { fl |= 2; }
    if inp.reload { fl |= 4; }
    let tk = gfork_ui::tape_push(tape, inp.fwd, inp.strafe, inp.yaw_d, inp.pitch_d, fl);
    return unpack_tick(tk);
}

fn save_replay(path: const u8[:], tape: const gfork_ui::ReplayTape&) -> bool =
    gfork_ui::tape_save(path, tape);

fn load_replay(path: const u8[:], tape: gfork_ui::ReplayTape&) -> bool {
    if !gfork_ui::tape_load(path, REC_MAGIC0, REC_MAGIC1, REC_MAGIC2, REC_MAGIC3, tape) { return false; }
    tape.meta0 = clamp((tape.meta0 as! i32) as i64, 0, 2) as! u32;
    tape.meta1 = clamp((tape.meta1 as! i32) as i64, 0, gsim::MAX_BOTS) as! u32;
    tape.meta3 = clamp((tape.meta3 as! i32) as i64, 0, 3) as! u32;
    return true;
}

// Re-initializes the arena and fast-forwards deterministically to `target_tick` (instant seeking!).
fn seek_to(tape: const gfork_ui::ReplayTape&, target_tick: i64, aw: world::ArenaWorld&, st: gsim::ArenaSim&) -> i64 {
    world::build_sector09(aw);
    if tape.meta2 != 0 {
        gsim::sim_init_match(st, tape.seed, tape.meta0 as! i32, tape.meta1 as! i32);
    } else {
        gsim::sim_init_scene(st, tape.seed, tape.meta3 as! i32);
    }
    let goal = clamp(target_tick, 0, min(tape.ticks.len, REC_MAX_TICKS));
    for i in 0..goal {
        let inp = unpack_tick(tape.ticks[i]);
        gsim::sim_step(st, aw, inp);
    }
    return goal;
}
