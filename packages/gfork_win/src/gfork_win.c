/* Minimal zero-DLL Win32 interactive framebuffer & raw-mouse window (`packages/gfork_win/`).
   - Windows: CreateWindowExA + WM_INPUT raw mouse (clean capture/release on click/ESC/blur)
              + keyboard bitmask + top-down 32bpp XRGB8888/BGRA StretchDIBits (0 CPU swizzle!)
   - Non-Windows: clean no-op stubs so headless/CI builds compile with 0 warnings everywhere. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#pragma pack(push, 1)
typedef struct { const uint8_t *data; int64_t len; } gwin_cu8;
typedef struct { const uint32_t *data; int64_t len; } gwin_cu32;
typedef struct { int32_t *data; int64_t len; } gwin_mi32;
#pragma pack(pop)

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

typedef struct {
    HWND hwnd;
    HDC hdc;
    int32_t closed;
    int32_t captured;
    int32_t mdx;
    int32_t mdy;
    int32_t mx;
    int32_t my;
    int32_t mbtns;
    int32_t mbtns_edge;
    int32_t wheel;
    int32_t keys;
    int32_t hotkeys_edge;
    int32_t nav_edge;
    int32_t win_w;
    int32_t win_h;
    uint8_t char_buf[64];
    int32_t char_len;
} gwin_ctx;

static int32_t gwin_vk_to_nav(WPARAM vk) {
    switch (vk) {
        case VK_UP:     return 1 << 0;
        case VK_DOWN:   return 1 << 1;
        case VK_LEFT:   return 1 << 2;
        case VK_RIGHT:  return 1 << 3;
        case VK_RETURN: return 1 << 4;
        case VK_BACK:   return 1 << 5;
        case VK_ESCAPE: return 1 << 6;
        case VK_SPACE:  return 1 << 7;
        default:        return 0;
    }
}

static int32_t gwin_vk_to_keybit(WPARAM vk) {
    switch (vk) {
        case 'W': case VK_UP:     return 1 << 0;
        case 'S': case VK_DOWN:   return 1 << 1;
        case 'A': case VK_LEFT:   return 1 << 2;
        case 'D': case VK_RIGHT:  return 1 << 3;
        case VK_SPACE:            return 1 << 4;
        case VK_SHIFT:            return 1 << 5;
        case VK_CONTROL:          return 1 << 6;
        case 'Q':                 return 1 << 7;
        case 'E':                 return 1 << 8;
        case VK_ESCAPE:           return 1 << 9;
        default:                  return 0;
    }
}

static int32_t gwin_vk_to_hotkey(WPARAM vk) {
    switch (vk) {
        case 'T':     return 1 << 0; /* toggle P3 ML ad translation */
        case VK_TAB:  return 1 << 1; /* toggle split-screen Raw | P3 + Occlusion Matte */
        case 'C':     return 1 << 2; /* cycle ad campaign / video mode */
        case 'V':     return 1 << 3; /* toggle CCTV spectator / player POV */
        case 'R':     return 1 << 4; /* reset arena / rebuild destructible voxels */
        case 'M':     return 1 << 5; /* toggle occlusion matte inset */
        case VK_F1:   return 1 << 6; /* slow-mo / playback speed toggle */
        case VK_F2:   return 1 << 7; /* resolution / GPU tier toggle */
        case VK_F5:   return 1 << 8; /* toggle match recording */
        default:      return 0;
    }
}

static void gwin_set_capture(gwin_ctx *c, int32_t on) {
    if (c->captured == on) return;
    c->captured = on;
    if (on) {
        RECT rc;
        GetClientRect(c->hwnd, &rc);
        POINT p0 = { rc.left, rc.top };
        POINT p1 = { rc.right, rc.bottom };
        ClientToScreen(c->hwnd, &p0);
        ClientToScreen(c->hwnd, &p1);
        rc.left = p0.x; rc.top = p0.y; rc.right = p1.x; rc.bottom = p1.y;
        ClipCursor(&rc);
        ShowCursor(FALSE);
    } else {
        ClipCursor(NULL);
        ShowCursor(TRUE);
    }
}

static LRESULT CALLBACK gwin_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    gwin_ctx *c = (gwin_ctx *)(uintptr_t)GetWindowLongPtrA(hwnd, GWLP_USERDATA);
    if (!c) return DefWindowProcA(hwnd, msg, wp, lp);
    switch (msg) {
        case WM_CLOSE:
            gwin_set_capture(c, 0);
            c->closed = 1;
            return 0;
        case WM_DESTROY:
            gwin_set_capture(c, 0);
            c->closed = 1;
            c->hwnd = NULL;
            c->hdc = NULL;
            return 0;
        case WM_KILLFOCUS:
            gwin_set_capture(c, 0);
            c->keys = 0;
            c->mbtns = 0;
            c->char_len = 0;
            return 0;
        case WM_SIZE:
            c->win_w = LOWORD(lp);
            c->win_h = HIWORD(lp);
            return 0;
        case WM_KEYDOWN:
        case WM_SYSKEYDOWN: {
            if (msg == WM_SYSKEYDOWN && wp == VK_F4) return DefWindowProcA(hwnd, msg, wp, lp);
            int32_t nb = gwin_vk_to_nav(wp);
            if (nb) {
                /* Allow repeat for Backspace and arrow keys while editing text/menus */
                if (!(lp & (1LL << 30)) || wp == VK_BACK || wp == VK_UP || wp == VK_DOWN || wp == VK_LEFT || wp == VK_RIGHT) {
                    c->nav_edge |= nb;
                }
            }
            if (wp == VK_ESCAPE && c->captured) {
                gwin_set_capture(c, 0);
                return 0;
            }
            c->keys |= gwin_vk_to_keybit(wp);
            if (!(lp & (1LL << 30))) c->hotkeys_edge |= gwin_vk_to_hotkey(wp);
            return 0;
        }
        case WM_CHAR: {
            uint32_t ch = (uint32_t)wp;
            if (ch >= 32 && ch <= 126 && c->char_len < 64) {
                c->char_buf[c->char_len++] = (uint8_t)ch;
            }
            return 0;
        }
        case WM_KEYUP:
        case WM_SYSKEYUP:
            c->keys &= ~gwin_vk_to_keybit(wp);
            return 0;
        case WM_MOUSEMOVE:
            c->mx = (int16_t)LOWORD(lp);
            c->my = (int16_t)HIWORD(lp);
            return 0;
        case WM_LBUTTONDOWN:
            c->mx = (int16_t)LOWORD(lp);
            c->my = (int16_t)HIWORD(lp);
            c->mbtns |= 1;
            c->mbtns_edge |= 1;
            return 0;
        case WM_LBUTTONUP:
            c->mbtns &= ~1;
            return 0;
        case WM_RBUTTONDOWN:
            c->mx = (int16_t)LOWORD(lp);
            c->my = (int16_t)HIWORD(lp);
            c->mbtns |= 2;
            c->mbtns_edge |= 2;
            return 0;
        case WM_RBUTTONUP:
            c->mbtns &= ~2;
            return 0;
        case WM_MOUSEWHEEL:
            c->wheel += (int32_t)GET_WHEEL_DELTA_WPARAM(wp);
            return 0;
        case WM_INPUT: {
            UINT sz = 0;
            GetRawInputData((HRAWINPUT)lp, RID_INPUT, NULL, &sz, sizeof(RAWINPUTHEADER));
            if (sz > 0 && sz <= 256) {
                union { RAWINPUT ri; uint8_t buf[256]; } raw;
                if (GetRawInputData((HRAWINPUT)lp, RID_INPUT, raw.buf, &sz, sizeof(RAWINPUTHEADER)) == sz) {
                    if (raw.ri.header.dwType == RIM_TYPEMOUSE && c->captured) {
                        c->mdx += raw.ri.data.mouse.lLastX;
                        c->mdy += raw.ri.data.mouse.lLastY;
                    }
                }
            }
            return DefWindowProcA(hwnd, msg, wp, lp);
        }
        default:
            return DefWindowProcA(hwnd, msg, wp, lp);
    }
}

uint64_t gwin_open(gwin_cu8 title, int32_t w, int32_t h) {
    if (w <= 0 || h <= 0) return 0;
    HINSTANCE hi = GetModuleHandleA(NULL);
    WNDCLASSEXA wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.style = CS_OWNDC;
    wc.lpfnWndProc = gwin_wndproc;
    wc.hInstance = hi;
    wc.hCursor = LoadCursorA(NULL, IDC_CROSS);
    wc.lpszClassName = "GforkWinClass";
    RegisterClassExA(&wc);

    char tbuf[256];
    int64_t n = (!title.data || title.len <= 0) ? 0 : (title.len < 255 ? title.len : 255);
    if (n > 0) memcpy(tbuf, title.data, (size_t)n);
    tbuf[n] = '\0';

    RECT rc = { 0, 0, w, h };
    AdjustWindowRect(&rc, WS_OVERLAPPEDWINDOW, FALSE);
    HWND hwnd = CreateWindowExA(0, "GforkWinClass", tbuf,
                                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                CW_USEDEFAULT, CW_USEDEFAULT,
                                rc.right - rc.left, rc.bottom - rc.top,
                                NULL, NULL, hi, NULL);
    if (!hwnd) return 0;

    gwin_ctx *c = (gwin_ctx *)calloc(1, sizeof(gwin_ctx));
    if (!c) { DestroyWindow(hwnd); return 0; }
    c->hwnd = hwnd;
    c->hdc = GetDC(hwnd);
    c->win_w = w;
    c->win_h = h;
    SetWindowLongPtrA(hwnd, GWLP_USERDATA, (LONG_PTR)(uintptr_t)c);

    RAWINPUTDEVICE rid;
    rid.usUsagePage = 0x01;
    rid.usUsage = 0x02;
    rid.dwFlags = 0;
    rid.hwndTarget = hwnd;
    RegisterRawInputDevices(&rid, 1, sizeof(rid));
    return (uint64_t)(uintptr_t)c;
}

int32_t gwin_poll(uint64_t handle, gwin_mi32 out_state) {
    gwin_ctx *c = (gwin_ctx *)(uintptr_t)handle;
    if (!c || c->closed) return 0;
    MSG msg;
    while (PeekMessageA(&msg, c->hwnd, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    if (out_state.data && out_state.len >= 8) {
        out_state.data[0] = c->keys;
        out_state.data[1] = c->mdx;
        out_state.data[2] = c->mdy;
        out_state.data[3] = c->mbtns;
        out_state.data[4] = c->hotkeys_edge;
        out_state.data[5] = c->wheel;
        out_state.data[6] = c->win_w;
        out_state.data[7] = c->win_h;
    }
    if (out_state.data && out_state.len >= 13) {
        out_state.data[8]  = c->mx;
        out_state.data[9]  = c->my;
        out_state.data[10] = c->mbtns_edge;
        out_state.data[11] = c->captured;
        out_state.data[12] = c->nav_edge;
    }
    c->mdx = 0;
    c->mdy = 0;
    c->wheel = 0;
    c->hotkeys_edge = 0;
    c->mbtns_edge = 0;
    c->nav_edge = 0;
    return c->closed ? 0 : 1;
}

void gwin_set_capture_api(uint64_t handle, int32_t on) {
    gwin_ctx *c = (gwin_ctx *)(uintptr_t)handle;
    if (!c || c->closed) return;
    gwin_set_capture(c, on ? 1 : 0);
    c->keys = 0;
    c->mbtns = 0;
    c->mbtns_edge = 0;
    c->mdx = 0;
    c->mdy = 0;
    c->hotkeys_edge = 0;
    c->nav_edge = 0;
    c->char_len = 0;
}

int32_t gwin_poll_chars(uint64_t handle, gwin_mi32 out_chars) {
    gwin_ctx *c = (gwin_ctx *)(uintptr_t)handle;
    if (!c || c->closed || !out_chars.data || out_chars.len <= 0) return 0;
    int32_t n = c->char_len;
    if (n > (int32_t)out_chars.len) n = (int32_t)out_chars.len;
    for (int32_t i = 0; i < n; i++) out_chars.data[i] = (int32_t)c->char_buf[i];
    c->char_len = 0;
    return n;
}

int32_t gwin_present_bgra(uint64_t handle, gwin_cu32 pixels, int32_t w, int32_t h) {
    gwin_ctx *c = (gwin_ctx *)(uintptr_t)handle;
    if (!c || c->closed || !pixels.data || w <= 0 || h <= 0) return 0;
    if (pixels.len < (int64_t)w * (int64_t)h) return 0;
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = w;
    bmi.bmiHeader.biHeight = -h; /* top-down XRGB8888/BGRA: 0 vertical flip! */
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    int32_t cw = c->win_w > 0 ? c->win_w : w;
    int32_t ch = c->win_h > 0 ? c->win_h : h;
    StretchDIBits(c->hdc, 0, 0, cw, ch, 0, 0, w, h,
                  pixels.data, &bmi, DIB_RGB_COLORS, SRCCOPY);
    return 1;
}

void gwin_set_title(uint64_t handle, gwin_cu8 title) {
    gwin_ctx *c = (gwin_ctx *)(uintptr_t)handle;
    if (!c || c->closed) return;
    char tbuf[256];
    int64_t n = (!title.data || title.len <= 0) ? 0 : (title.len < 255 ? title.len : 255);
    if (n > 0) memcpy(tbuf, title.data, (size_t)n);
    tbuf[n] = '\0';
    SetWindowTextA(c->hwnd, tbuf);
}

void gwin_close(uint64_t handle) {
    gwin_ctx *c = (gwin_ctx *)(uintptr_t)handle;
    if (!c) return;
    gwin_set_capture(c, 0);
    if (c->hwnd) {
        if (c->hdc) ReleaseDC(c->hwnd, c->hdc);
        SetWindowLongPtrA(c->hwnd, GWLP_USERDATA, 0);
        DestroyWindow(c->hwnd);
    }
    free(c);
}

#else
uint64_t gwin_open(gwin_cu8 title, int32_t w, int32_t h) { (void)title; (void)w; (void)h; return 0; }
int32_t gwin_poll(uint64_t h, gwin_mi32 s) { (void)h; (void)s; return 0; }
void gwin_set_capture_api(uint64_t h, int32_t on) { (void)h; (void)on; }
int32_t gwin_poll_chars(uint64_t h, gwin_mi32 c) { (void)h; (void)c; return 0; }
int32_t gwin_present_bgra(uint64_t h, gwin_cu32 p, int32_t w, int32_t hr) { (void)h; (void)p; (void)w; (void)hr; return 0; }
void gwin_set_title(uint64_t h, gwin_cu8 t) { (void)h; (void)t; }
void gwin_close(uint64_t h) { (void)h; }
#endif
