// Minimal opt-in Win32 display & raw-mouse input package (`packages/gfork_win/`).
// Canonical pixel format: packed `u32` XRGB8888 / memory BGRA (`0xFF000000 | (r << 16) | (g << 8) | b`).
namespace gfork_win;

const KEY_W:     i32 = 1 << 0;
const KEY_S:     i32 = 1 << 1;
const KEY_A:     i32 = 1 << 2;
const KEY_D:     i32 = 1 << 3;
const KEY_JUMP:  i32 = 1 << 4;
const KEY_SHIFT: i32 = 1 << 5;
const KEY_CTRL:  i32 = 1 << 6;
const KEY_Q:     i32 = 1 << 7;
const KEY_E:     i32 = 1 << 8;
const KEY_ESC:   i32 = 1 << 9;

const HK_TOGGLE_P3:    i32 = 1 << 0; // T
const HK_SPLIT_VIEW:   i32 = 1 << 1; // Tab
const HK_NEXT_AD:      i32 = 1 << 2; // C
const HK_CCTV_CAM:     i32 = 1 << 3; // V
const HK_RESET_ARENA:  i32 = 1 << 4; // R
const HK_MATTE_INSET:  i32 = 1 << 5; // M
const HK_SLOWMO:       i32 = 1 << 6; // F1
const HK_RES_TIER:     i32 = 1 << 7; // F2
const HK_RECORD:       i32 = 1 << 8; // F5 (Toggle Match Recording)

const MBTN_LEFT:  i32 = 1;
const MBTN_RIGHT: i32 = 2;

const NAV_UP:        i32 = 1 << 0;
const NAV_DOWN:      i32 = 1 << 1;
const NAV_LEFT:      i32 = 1 << 2;
const NAV_RIGHT:     i32 = 1 << 3;
const NAV_ENTER:     i32 = 1 << 4;
const NAV_BACKSPACE: i32 = 1 << 5;
const NAV_ESC:       i32 = 1 << 6;
const NAV_SPACE:     i32 = 1 << 7;

extern fn open(title: const u8[:], w: i32, h: i32) -> u64 = "gwin_open";
extern fn poll(h: u64, out_state: i32[:]) -> i32 = "gwin_poll";
extern fn set_capture(h: u64, on: i32) = "gwin_set_capture_api";
extern fn poll_chars(h: u64, out_chars: i32[:]) -> i32 = "gwin_poll_chars";
extern fn present_bgra(h: u64, pixels: const u32[:], w: i32, h_px: i32) -> i32 = "gwin_present_bgra";
extern fn set_title(h: u64, title: const u8[:]) = "gwin_set_title";
extern fn close(h: u64) = "gwin_close";

pure inline fn pack_bgra(r: u32, g: u32, b: u32) -> u32 =
    0xFF000000 | ((r & 255) << 16) | ((g & 255) << 8) | (b & 255);
