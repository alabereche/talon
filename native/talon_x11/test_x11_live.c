#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "talon_x11.h"

#include <X11/Xatom.h>
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/keysym.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...)                                                   \
    do {                                                                        \
        if (!(cond)) {                                                          \
            fprintf(stderr, "  [FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__,    \
                    ##__VA_ARGS__);                                             \
            g_failures++;                                                       \
        } else {                                                                \
            printf("  [PASS] " fmt "\n", ##__VA_ARGS__);                        \
        }                                                                       \
    } while (0)

static void sleep_ms(int ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static unsigned long alloc_rgb(Display *dpy, int screen, uint8_t r, uint8_t g, uint8_t b) {
    Colormap cmap = DefaultColormap(dpy, screen);
    XColor xc;
    memset(&xc, 0, sizeof(xc));
    xc.red   = (unsigned short)((unsigned int)r * 257u);
    xc.green = (unsigned short)((unsigned int)g * 257u);
    xc.blue  = (unsigned short)((unsigned int)b * 257u);
    xc.flags = DoRed | DoGreen | DoBlue;
    if (XAllocColor(dpy, cmap, &xc)) {
        return xc.pixel;
    }
    return ((unsigned long)r << 16) | ((unsigned long)g << 8) | (unsigned long)b;
}

static int abs_diff(uint8_t a, uint8_t b) {
    return a > b ? (int)(a - b) : (int)(b - a);
}

static void draw_gui(Display *dpy, int screen, Window win, GC gc) {
    /* Background: #1E293B (30, 41, 59) */
    XSetForeground(dpy, gc, alloc_rgb(dpy, screen, 30, 41, 59));
    XFillRectangle(dpy, win, gc, 0, 0, 500, 340);

    /* Emerald Button at (40, 50) size 160x56: #10B981 (16, 185, 129) */
    XSetForeground(dpy, gc, alloc_rgb(dpy, screen, 16, 185, 129));
    XFillRectangle(dpy, win, gc, 40, 50, 160, 56);

    /* Text Area at (40, 130) size 420x120: #F59E0B (245, 158, 11) */
    XSetForeground(dpy, gc, alloc_rgb(dpy, screen, 245, 158, 11));
    XFillRectangle(dpy, win, gc, 40, 130, 420, 120);

    /* Border around text area: #38BDF8 (56, 189, 248) */
    XSetForeground(dpy, gc, alloc_rgb(dpy, screen, 56, 189, 248));
    XDrawRectangle(dpy, win, gc, 40, 130, 419, 119);

    /* Labels inside regions */
    XSetForeground(dpy, gc, alloc_rgb(dpy, screen, 15, 23, 42));
    XDrawString(dpy, win, gc, 52, 152, "TALON Live X11 Text Area", 24);
    XDrawString(dpy, win, gc, 52, 82, "CLICK", 5);

    XSync(dpy, False);
}

static void set_window_metadata(Display *dpy,
                                Window win,
                                const char *utf8_title,
                                const char *res_name,
                                const char *res_class,
                                uint32_t pid) {
    Atom net_wm_name = XInternAtom(dpy, "_NET_WM_NAME", False);
    Atom utf8_string = XInternAtom(dpy, "UTF8_STRING", False);
    Atom net_wm_pid  = XInternAtom(dpy, "_NET_WM_PID", False);

    XChangeProperty(dpy, win, net_wm_name, utf8_string, 8, PropModeReplace,
                    (const unsigned char *)utf8_title, (int)strlen(utf8_title));
    XStoreName(dpy, win, utf8_title);

    XClassHint *ch = XAllocClassHint();
    if (ch != NULL) {
        ch->res_name  = (char *)res_name;
        ch->res_class = (char *)res_class;
        XSetClassHint(dpy, win, ch);
        XFree(ch);
    }

    unsigned long pid_prop = (unsigned long)pid;
    XChangeProperty(dpy, win, net_wm_pid, XA_CARDINAL, 32, PropModeReplace,
                    (const unsigned char *)&pid_prop, 1);
}

static int wait_for_expose(Display *dpy, Window win, int timeout_ms) {
    int elapsed = 0;
    while (elapsed < timeout_ms) {
        while (XPending(dpy) > 0) {
            XEvent ev;
            XNextEvent(dpy, &ev);
            if (ev.type == Expose && ev.xexpose.window == win) {
                return 1;
            }
        }
        sleep_ms(10);
        elapsed += 10;
    }
    return 0;
}

int main(void) {
    const char *disp_env = getenv("DISPLAY");
    printf("=== TALON Native X11 Live Test Suite (DISPLAY=%s) ===\n",
           disp_env ? disp_env : "(null)");

    /* 0. Defensive argument / invalid display checks */
    printf("\n[0] Defensive Null & Invalid Argument Guards\n");
    CHECK(talon_x11_open(":199") == NULL, "talon_x11_open(':199') cleanly returns NULL");
    talon_x11_close(NULL);
    CHECK(talon_x11_screen_size(NULL, NULL, NULL) == -1, "talon_x11_screen_size(NULL) returns -1");
    CHECK(talon_x11_capture_rgba(NULL, 0, 0, 10, 10, NULL) == -1, "talon_x11_capture_rgba(NULL) returns -1");
    CHECK(talon_x11_get_cursor(NULL, NULL, NULL, NULL) == -1, "talon_x11_get_cursor(NULL) returns -1");
    CHECK(talon_x11_mouse_move(NULL, 0, 0) == -1, "talon_x11_mouse_move(NULL) returns -1");
    CHECK(talon_x11_mouse_button(NULL, 1, 1) == -1, "talon_x11_mouse_button(NULL) returns -1");
    CHECK(talon_x11_key_sym(NULL, XK_a, 1) == -1, "talon_x11_key_sym(NULL) returns -1");
    CHECK(talon_x11_list_windows(NULL, NULL, 0) == 0, "talon_x11_list_windows(NULL) returns 0");
    CHECK(talon_x11_active_window(NULL, NULL) == -1, "talon_x11_active_window(NULL) returns -1");
    CHECK(talon_x11_focus_window(NULL, 1) == -1, "talon_x11_focus_window(NULL) returns -1");

    /* 1. Open a separate X11 client connection simulating a live GUI application */
    Display *app_dpy = XOpenDisplay(disp_env);
    if (app_dpy == NULL) {
        fprintf(stderr, "FATAL: cannot open X11 display '%s'\n", disp_env ? disp_env : "(null)");
        return 1;
    }

    int screen = DefaultScreen(app_dpy);
    int depth  = DefaultDepth(app_dpy, screen);
    Window root = RootWindow(app_dpy, screen);
    int root_w = DisplayWidth(app_dpy, screen);
    int root_h = DisplayHeight(app_dpy, screen);
    uint32_t my_pid = (uint32_t)getpid();
    int tol = (depth >= 24) ? 0 : 10; /* Exact match for 24/32-bit, quantization tol for 16-bit */

    printf("\n    Display depth=%d-bit, geometry=%dx%d\n", depth, root_w, root_h);

    const int win1_x = 80, win1_y = 60, win1_w = 500, win1_h = 340;
    const char *win1_title = "TALON Live GUI - \xd8\xa7\xd8\xae\xd8\xaa\xd8\xa8\xd8\xa7\xd8\xb1"; /* "TALON Live GUI - اختبار" */

    Window win1 = XCreateSimpleWindow(app_dpy, root,
                                      win1_x, win1_y, (unsigned int)win1_w, (unsigned int)win1_h,
                                      0, 0, alloc_rgb(app_dpy, screen, 30, 41, 59));
    set_window_metadata(app_dpy, win1, win1_title, "talon_gui", "TalonDemo", my_pid);
    XSelectInput(app_dpy, win1,
                 ExposureMask | ButtonPressMask | ButtonReleaseMask |
                 KeyPressMask | KeyReleaseMask | StructureNotifyMask);

    Window win2 = XCreateSimpleWindow(app_dpy, root, 400, 100, 200, 140, 0, 0,
                                      alloc_rgb(app_dpy, screen, 51, 65, 85));
    set_window_metadata(app_dpy, win2, "Secondary Panel", "talon_aux", "TalonAux", my_pid);
    XSelectInput(app_dpy, win2, ExposureMask | StructureNotifyMask);

    XMapWindow(app_dpy, win1);
    XMapWindow(app_dpy, win2);
    XSync(app_dpy, False);

    int exposed = wait_for_expose(app_dpy, win1, 2000);
    CHECK(exposed == 1, "GUI window mapped and received Expose event (win1=0x%lx)", (unsigned long)win1);

    /* Ensure win1 is stacked on top before painting */
    XRaiseWindow(app_dpy, win1);
    GC gc = XCreateGC(app_dpy, win1, 0, NULL);
    draw_gui(app_dpy, screen, win1, gc);
    sleep_ms(30);

    /* 2. Open TALON X11 automation context */
    talon_x11_ctx_t *ctx = talon_x11_open(disp_env);
    CHECK(ctx != NULL, "talon_x11_open succeeded");
    if (ctx == NULL) {
        return 1;
    }

    /* 3. Screen size */
    printf("\n[1] Screen Size\n");
    uint32_t sw = 0, sh = 0;
    int rc = talon_x11_screen_size(ctx, &sw, &sh);
    CHECK(rc == 0 && sw == (uint32_t)root_w && sh == (uint32_t)root_h,
          "talon_x11_screen_size returned %ux%u (expected %dx%d)", sw, sh, root_w, root_h);

    /* 4. Window listing, focus switching, active window (Bare Xvfb fallback + EWMH path) */
    printf("\n[2] Window Enumeration, Focus & Active Window (Bare Xvfb + EWMH)\n");
    talon_x11_window_t wins[16];
    size_t nwins = talon_x11_list_windows(ctx, wins, 16);
    CHECK(nwins >= 2, "talon_x11_list_windows (XQueryTree fallback) found %zu windows", nwins);

    int found_win1 = 0, found_win2 = 0;
    for (size_t i = 0; i < nwins; i++) {
        printf("    win[%zu]: id=0x%llx pid=%u rect=(%d,%d,%dx%d) vis=%d act=%d class='%s' title='%s'\n",
               i, (unsigned long long)wins[i].id, wins[i].pid,
               wins[i].x, wins[i].y, wins[i].w, wins[i].h,
               wins[i].is_visible, wins[i].is_active,
               wins[i].wm_class, wins[i].title);
        if (wins[i].id == (uint64_t)win1) {
            found_win1 = 1;
            CHECK(wins[i].pid == my_pid, "win1 PID matches (%u)", wins[i].pid);
            CHECK(wins[i].x == win1_x && wins[i].y == win1_y &&
                  wins[i].w == win1_w && wins[i].h == win1_h,
                  "win1 geometry exact (%d,%d %dx%d)",
                  wins[i].x, wins[i].y, wins[i].w, wins[i].h);
            CHECK(strcmp(wins[i].title, win1_title) == 0,
                  "win1 UTF-8 Arabic+English title exact ('%s')", wins[i].title);
            CHECK(strcmp(wins[i].wm_class, "TalonDemo") == 0,
                  "win1 WM_CLASS exact ('%s')", wins[i].wm_class);
            CHECK(wins[i].is_visible == 1, "win1 is_visible == 1");
        } else if (wins[i].id == (uint64_t)win2) {
            found_win2 = 1;
        }
    }
    CHECK(found_win1 && found_win2, "Both live test windows discovered");

    rc = talon_x11_focus_window(ctx, (uint64_t)win2);
    CHECK(rc == 0, "talon_x11_focus_window(win2) returned 0");
    talon_x11_window_t active;
    rc = talon_x11_active_window(ctx, &active);
    CHECK(rc == 0 && active.id == (uint64_t)win2 && active.is_active == 1,
          "talon_x11_active_window switched to win2 (id=0x%llx, title='%s')",
          (unsigned long long)active.id, active.title);

    /* Simulate EWMH WM properties including a stale closed window ID in _NET_CLIENT_LIST */
    Atom a_cl  = XInternAtom(app_dpy, "_NET_CLIENT_LIST", False);
    Atom a_act = XInternAtom(app_dpy, "_NET_ACTIVE_WINDOW", False);
    Window ewmh_list[3] = { win1, (Window)0x0EEEEEEFUL, win2 };
    XChangeProperty(app_dpy, root, a_cl, XA_WINDOW, 32, PropModeReplace,
                    (const unsigned char *)ewmh_list, 3);
    XChangeProperty(app_dpy, root, a_act, XA_WINDOW, 32, PropModeReplace,
                    (const unsigned char *)&win1, 1);
    XSync(app_dpy, False);

    size_t ewmh_n = talon_x11_list_windows(ctx, wins, 16);
    CHECK(ewmh_n == 2 && wins[0].id == (uint64_t)win1 && wins[0].is_active == 1 &&
          wins[1].id == (uint64_t)win2 && wins[1].is_active == 0,
          "EWMH _NET_CLIENT_LIST parsed 2 live windows and skipped stale ID without crash");
    rc = talon_x11_active_window(ctx, &active);
    CHECK(rc == 0 && active.id == (uint64_t)win1 && active.is_active == 1,
          "EWMH _NET_ACTIVE_WINDOW returned win1");

    /* Remove simulated EWMH properties and focus win1 cleanly */
    XDeleteProperty(app_dpy, root, a_cl);
    XDeleteProperty(app_dpy, root, a_act);
    XSync(app_dpy, False);

    rc = talon_x11_focus_window(ctx, (uint64_t)win1);
    CHECK(rc == 0, "talon_x11_focus_window(win1) returned 0");
    /* Repaint win1 after raising it above win2 */
    draw_gui(app_dpy, screen, win1, gc);
    sleep_ms(20);
    rc = talon_x11_active_window(ctx, &active);
    CHECK(rc == 0 && active.id == (uint64_t)win1 && active.is_active == 1 &&
          strcmp(active.wm_class, "TalonDemo") == 0,
          "talon_x11_active_window confirmed win1 active (id=0x%llx, class='%s')",
          (unsigned long long)active.id, active.wm_class);

    /* 5. Non-fatal X11 error handler test */
    printf("\n[3] Non-Fatal X11 Error Handler Resilience\n");
    Window doomed = XCreateSimpleWindow(app_dpy, root, 0, 0, 50, 50, 0, 0, 0);
    XSync(app_dpy, False);
    XDestroyWindow(app_dpy, doomed);
    XSync(app_dpy, False);

    rc = talon_x11_focus_window(ctx, (uint64_t)doomed);
    CHECK(rc == -1, "Destroyed window focus cleanly returned -1 (no BadWindow crash)");
    rc = talon_x11_focus_window(ctx, 0x0FFFFFFFULL);
    CHECK(rc == -1, "Bogus window ID focus cleanly returned -1 (no BadWindow crash)");

    /* 6. RGBA Pixel Capture Verification */
    printf("\n[4] Live Framebuffer Capture (talon_x11_capture_rgba)\n");
    size_t win_buf_sz = (size_t)win1_w * (size_t)win1_h * 4u;
    uint8_t *rgba = (uint8_t *)malloc(win_buf_sz);
    CHECK(rgba != NULL, "Allocated capture buffer (%zu bytes)", win_buf_sz);

    rc = talon_x11_capture_rgba(ctx, win1_x, win1_y, (uint32_t)win1_w, (uint32_t)win1_h, rgba);
    CHECK(rc == 0, "talon_x11_capture_rgba(win1) returned 0");

    const uint8_t *p_bg = rgba + ((size_t)10 * (size_t)win1_w + 10u) * 4u;
    CHECK(abs_diff(p_bg[0], 30) <= tol && abs_diff(p_bg[1], 41) <= tol &&
          abs_diff(p_bg[2], 59) <= tol && p_bg[3] == 255,
          "Background pixel (10,10) RGBA=(%u,%u,%u,%u) matches (30,41,59,255) tol=%d",
          p_bg[0], p_bg[1], p_bg[2], p_bg[3], tol);

    const uint8_t *p_btn = rgba + ((size_t)78 * (size_t)win1_w + 140u) * 4u;
    CHECK(abs_diff(p_btn[0], 16) <= tol && abs_diff(p_btn[1], 185) <= tol &&
          abs_diff(p_btn[2], 129) <= tol && p_btn[3] == 255,
          "Emerald button pixel (140,78) RGBA=(%u,%u,%u,%u) matches (16,185,129,255) tol=%d",
          p_btn[0], p_btn[1], p_btn[2], p_btn[3], tol);

    const uint8_t *p_txt = rgba + ((size_t)200 * (size_t)win1_w + 350u) * 4u;
    CHECK(abs_diff(p_txt[0], 245) <= tol && abs_diff(p_txt[1], 158) <= tol &&
          abs_diff(p_txt[2], 11) <= tol && p_txt[3] == 255,
          "Amber text-area pixel (350,200) RGBA=(%u,%u,%u,%u) matches (245,158,11,255) tol=%d",
          p_txt[0], p_txt[1], p_txt[2], p_txt[3], tol);

    const uint8_t *p_bdr = rgba + ((size_t)130 * (size_t)win1_w + 40u) * 4u;
    CHECK(abs_diff(p_bdr[0], 56) <= tol && abs_diff(p_bdr[1], 189) <= tol &&
          abs_diff(p_bdr[2], 248) <= tol && p_bdr[3] == 255,
          "Cyan border pixel (40,130) RGBA=(%u,%u,%u,%u) matches (56,189,248,255) tol=%d",
          p_bdr[0], p_bdr[1], p_bdr[2], p_bdr[3], tol);

    uint8_t edge_rgba[40 * 40 * 4];
    rc = talon_x11_capture_rgba(ctx, -10, -10, 40, 40, edge_rgba);
    CHECK(rc == 0 && edge_rgba[3] == 255, "Partial out-of-bounds capture clamped safely");

    rc = talon_x11_capture_rgba(ctx, 5000, 5000, 10, 10, edge_rgba);
    CHECK(rc == -1, "Completely out-of-bounds capture safely returned -1");
    free(rgba);

    /* Fullscreen capture + latency measurement */
    uint8_t *full = (uint8_t *)malloc((size_t)sw * (size_t)sh * 4u);
    double t0 = now_ms();
    rc = talon_x11_capture_rgba(ctx, 0, 0, sw, sh, full);
    double t1 = now_ms();
    const uint8_t *p_full_btn = full + ((size_t)(win1_y + 78) * (size_t)sw + (size_t)(win1_x + 140)) * 4u;
    CHECK(rc == 0 && abs_diff(p_full_btn[0], 16) <= tol &&
          abs_diff(p_full_btn[1], 185) <= tol && abs_diff(p_full_btn[2], 129) <= tol &&
          p_full_btn[3] == 255,
          "Fullscreen %ux%u capture verified button pixel RGBA=(%u,%u,%u,%u) in %.2f ms",
          sw, sh, p_full_btn[0], p_full_btn[1], p_full_btn[2], p_full_btn[3], t1 - t0);
    free(full);

    /* 7. Mouse Move + Get Cursor + Live ButtonPress/ButtonRelease */
    printf("\n[5] Mouse Movement & Live Click Delivery\n");
    const int btn_rel_x = 120;
    const int btn_rel_y = 78;
    const int btn_abs_x = win1_x + btn_rel_x;
    const int btn_abs_y = win1_y + btn_rel_y;

    while (XPending(app_dpy) > 0) {
        XEvent tmp;
        XNextEvent(app_dpy, &tmp);
    }

    rc = talon_x11_mouse_move(ctx, btn_abs_x, btn_abs_y);
    CHECK(rc == 0, "talon_x11_mouse_move(%d, %d) returned 0", btn_abs_x, btn_abs_y);

    int32_t cur_x = -1, cur_y = -1;
    uint32_t cur_mask = 0;
    rc = talon_x11_get_cursor(ctx, &cur_x, &cur_y, &cur_mask);
    CHECK(rc == 0 && cur_x == btn_abs_x && cur_y == btn_abs_y,
          "talon_x11_get_cursor confirmed exact coordinates (%d, %d)", cur_x, cur_y);

    rc = talon_x11_mouse_button(ctx, 1, 1);
    CHECK(rc == 0, "talon_x11_mouse_button(Left, press) returned 0");
    rc = talon_x11_mouse_button(ctx, 1, 0);
    CHECK(rc == 0, "talon_x11_mouse_button(Left, release) returned 0");
    rc = talon_x11_mouse_button(ctx, 3, 1);
    rc |= talon_x11_mouse_button(ctx, 3, 0);
    CHECK(rc == 0, "talon_x11_mouse_button(Right, click) returned 0");

    sleep_ms(30);
    int got_lpress = 0, got_lrel = 0, got_rpress = 0, got_rrel = 0;
    int press_x = -1, press_y = -1, press_rx = -1, press_ry = -1;
    while (XPending(app_dpy) > 0) {
        XEvent ev;
        XNextEvent(app_dpy, &ev);
        if (ev.type == ButtonPress && ev.xbutton.window == win1) {
            if (ev.xbutton.button == 1) {
                got_lpress = 1;
                press_x = ev.xbutton.x;
                press_y = ev.xbutton.y;
                press_rx = ev.xbutton.x_root;
                press_ry = ev.xbutton.y_root;
            } else if (ev.xbutton.button == 3) {
                got_rpress = 1;
            }
        } else if (ev.type == ButtonRelease && ev.xbutton.window == win1) {
            if (ev.xbutton.button == 1) {
                got_lrel = 1;
            } else if (ev.xbutton.button == 3) {
                got_rrel = 1;
            }
        }
    }
    CHECK(got_lpress && got_lrel &&
          press_x == btn_rel_x && press_y == btn_rel_y &&
          press_rx == btn_abs_x && press_ry == btn_abs_y,
          "win1 received Left ButtonPress+ButtonRelease at exact rel=(%d,%d) root=(%d,%d)",
          press_x, press_y, press_rx, press_ry);
    CHECK(got_rpress && got_rrel, "win1 received Right ButtonPress+ButtonRelease");

    /* 8. Live Keyboard Synthesis: English (lower + auto-Shift) + Hotkey + Arabic Unicode */
    printf("\n[6] Live Keyboard Synthesis (English + Auto-Shift + Hotkey + Arabic Unicode)\n");
    rc = talon_x11_focus_window(ctx, (uint64_t)win1);
    CHECK(rc == 0, "Focused win1 before typing");

    while (XPending(app_dpy) > 0) {
        XEvent tmp;
        XNextEvent(app_dpy, &tmp);
    }

    const uint32_t expected_syms[] = {
        XK_T,
        XK_a,
        XK_l,
        XK_o,
        XK_n,
        XK_exclam,
        XK_at,
        XK_Return,
        0x01000645u, /* م (Arabic Meem) */
        0x01000631u, /* ر (Arabic Reh)  */
        0x0100062Du, /* ح (Arabic Hah)  */
        0x01000628u, /* ب (Arabic Beh)  */
        0x01000627u  /* ا (Arabic Alef) */
    };
    const size_t num_syms = sizeof(expected_syms) / sizeof(expected_syms[0]);

    for (size_t i = 0; i < num_syms; i++) {
        int r1 = talon_x11_key_sym(ctx, expected_syms[i], 1);
        int r2 = talon_x11_key_sym(ctx, expected_syms[i], 0);
        if (r1 != 0 || r2 != 0) {
            fprintf(stderr, "  [FAIL] talon_x11_key_sym failed for sym 0x%x (r1=%d r2=%d)\n",
                    expected_syms[i], r1, r2);
            g_failures++;
        }
    }

    sleep_ms(40);

    KeySym received_press[64];
    size_t n_press = 0;
    size_t n_release = 0;

    while (XPending(app_dpy) > 0) {
        XEvent ev;
        XNextEvent(app_dpy, &ev);
        if (ev.type == MappingNotify) {
            XRefreshKeyboardMapping(&ev.xmapping);
        } else if (ev.type == KeyPress && ev.xkey.window == win1) {
            int col = (ev.xkey.state & ShiftMask) ? 1 : 0;
            KeySym ks = XLookupKeysym(&ev.xkey, col);
            if (ks == NoSymbol) {
                ks = XLookupKeysym(&ev.xkey, 0);
            }
            if (ks == XK_Shift_L || ks == XK_Shift_R) {
                continue;
            }
            if (n_press < 64) {
                received_press[n_press++] = ks;
            }
        } else if (ev.type == KeyRelease && ev.xkey.window == win1) {
            int col = (ev.xkey.state & ShiftMask) ? 1 : 0;
            KeySym ks = XLookupKeysym(&ev.xkey, col);
            if (ks == NoSymbol) {
                ks = XLookupKeysym(&ev.xkey, 0);
            }
            if (ks == XK_Shift_L || ks == XK_Shift_R) {
                continue;
            }
            n_release++;
        }
    }

    CHECK(n_press == num_syms && n_release == num_syms,
          "win1 received exact key event count: %zu KeyPress, %zu KeyRelease (expected %zu)",
          n_press, n_release, num_syms);

    int all_syms_match = (n_press == num_syms);
    for (size_t i = 0; i < num_syms && i < n_press; i++) {
        if ((uint32_t)received_press[i] != expected_syms[i]) {
            fprintf(stderr, "  [FAIL] Key[%zu]: got keysym 0x%lx, expected 0x%x\n",
                    i, (unsigned long)received_press[i], expected_syms[i]);
            all_syms_match = 0;
            g_failures++;
        }
    }
    CHECK(all_syms_match,
          "All %zu typed keysyms matched EXACTLY (English 'Talon!@' + Return + Arabic U+0645..U+0627)",
          num_syms);

    /* Hotkey chord: Ctrl+C */
    int got_ctrl_c = 0;
    rc  = talon_x11_key_sym(ctx, XK_Control_L, 1);
    rc |= talon_x11_key_sym(ctx, XK_c, 1);
    rc |= talon_x11_key_sym(ctx, XK_c, 0);
    rc |= talon_x11_key_sym(ctx, XK_Control_L, 0);
    sleep_ms(30);
    while (XPending(app_dpy) > 0) {
        XEvent ev;
        XNextEvent(app_dpy, &ev);
        if (ev.type == KeyPress && ev.xkey.window == win1) {
            KeySym ks = XLookupKeysym(&ev.xkey, 0);
            if (ks == XK_c && (ev.xkey.state & ControlMask) != 0u) {
                got_ctrl_c = 1;
            }
        }
    }
    CHECK(rc == 0 && got_ctrl_c == 1, "Hotkey chord Ctrl+c delivered with ControlMask active");

    rc = talon_x11_get_cursor(ctx, &cur_x, &cur_y, &cur_mask);
    CHECK(rc == 0 && (cur_mask & (ShiftMask | ControlMask)) == 0u,
          "All modifiers cleanly released (mask=0x%x)", cur_mask);

    /* Dynamic Unicode LRU stress test: 36 distinct Arabic/Unicode codepoints (>32 pool size) */
    int lru_ok = 1;
    for (uint32_t cp = 0x0621u; cp < 0x0621u + 36u; cp++) {
        uint32_t sym = 0x01000000u | cp;
        if (talon_x11_key_sym(ctx, sym, 1) != 0 || talon_x11_key_sym(ctx, sym, 0) != 0) {
            lru_ok = 0;
            break;
        }
    }
    CHECK(lru_ok == 1, "Dynamic Unicode LRU pool handled 36 distinct Arabic codepoints cleanly");

    /* 9. Close context and verify dynamic keymap entries restored */
    printf("\n[7] Cleanup & Keymap Restoration\n");
    talon_x11_close(ctx);
    sleep_ms(20);
    while (XPending(app_dpy) > 0) {
        XEvent ev;
        XNextEvent(app_dpy, &ev);
        if (ev.type == MappingNotify) {
            XRefreshKeyboardMapping(&ev.xmapping);
        }
    }
    KeyCode residual = XKeysymToKeycode(app_dpy, (KeySym)0x01000645u);
    CHECK(residual == 0,
          "Dynamic Arabic keysym cleanly restored to unmapped on talon_x11_close (kc=%u)",
          (unsigned int)residual);

    XFreeGC(app_dpy, gc);
    XDestroyWindow(app_dpy, win1);
    XDestroyWindow(app_dpy, win2);
    XCloseDisplay(app_dpy);

    printf("\n=== SUMMARY: %s (%d failures) ===\n",
           g_failures == 0 ? "ALL LIVE X11 TESTS PASSED" : "FAILED", g_failures);
    return g_failures == 0 ? 0 : 1;
}
