#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "talon_x11.h"

#include <X11/Xatom.h>
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/keysym.h>

#include <dlfcn.h>
#include <limits.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

/* ============================================================================
 * XTest dynamic loading types (no libxtst-dev header required)
 * ============================================================================ */

typedef Bool (*pfn_XTestQueryExtension)(Display *dpy,
                                        int *event_base_return,
                                        int *error_base_return,
                                        int *major_version_return,
                                        int *minor_version_return);
typedef int (*pfn_XTestFakeMotionEvent)(Display *dpy,
                                        int screen_number,
                                        int x,
                                        int y,
                                        unsigned long delay);
typedef int (*pfn_XTestFakeButtonEvent)(Display *dpy,
                                        unsigned int button,
                                        Bool is_press,
                                        unsigned long delay);
typedef int (*pfn_XTestFakeKeyEvent)(Display *dpy,
                                     unsigned int keycode,
                                     Bool is_press,
                                     unsigned long delay);

#define TALON_MAX_DYN_KEYS     32
#define TALON_MAX_SHIFT_TRACK  32

typedef struct {
    int      in_use;
    int      pressed;
    uint32_t keysym;
    KeyCode  keycode;
    uint64_t last_used_seq;
} talon_dyn_key_t;

typedef struct {
    int      in_use;
    uint32_t keysym;
} talon_shift_track_t;

struct talon_x11_ctx {
    Display *dpy;
    int      screen;
    Window   root;
    int      last_error;

    /* Cached EWMH / ICCCM atoms */
    Atom atom_net_client_list;
    Atom atom_net_active_window;
    Atom atom_net_wm_name;
    Atom atom_utf8_string;
    Atom atom_net_wm_pid;
    Atom atom_wm_state;

    /* Dynamically loaded libXtst.so.6 */
    void                    *xtst_handle;
    int                      has_xtest;
    pfn_XTestQueryExtension  xtest_query;
    pfn_XTestFakeMotionEvent xtest_motion;
    pfn_XTestFakeButtonEvent xtest_button;
    pfn_XTestFakeKeyEvent    xtest_key;

    /* Keyboard mapping & dynamic Unicode synthesis state */
    int                 min_kc;
    int                 max_kc;
    talon_dyn_key_t     dyn_keys[TALON_MAX_DYN_KEYS];
    uint64_t            dyn_seq;

    /* Auto-Shift tracking across press/release pairs */
    talon_shift_track_t shifted_keys[TALON_MAX_SHIFT_TRACK];
    int                 auto_shift_depth;
    KeyCode             auto_shift_kc;
};

/* ============================================================================
 * Non-fatal X11 Error Handler
 * ============================================================================ */

static pthread_mutex_t        g_err_mutex    = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t         g_xthreads_once = PTHREAD_ONCE_INIT;
static int                    g_open_count   = 0;
static XErrorHandler          g_prev_handler = NULL;
static _Thread_local talon_x11_ctx_t *g_tl_ctx = NULL;

static void talon_init_xthreads(void) {
    (void)XInitThreads();
}

static int talon_x11_error_handler(Display *dpy, XErrorEvent *ev) {
    if (g_tl_ctx != NULL && g_tl_ctx->dpy == dpy && ev != NULL) {
        g_tl_ctx->last_error = (int)ev->error_code;
    }
    /* Return 0 to suppress fatal Xlib exit on BadWindow / BadMatch / BadDrawable */
    return 0;
}

static void talon_err_enter(talon_x11_ctx_t *ctx) {
    ctx->last_error = 0;
    g_tl_ctx = ctx;
}

static void talon_err_leave(void) {
    g_tl_ctx = NULL;
}

/* ============================================================================
 * Internal Utilities
 * ============================================================================ */

static int load_symbol(void *handle, const char *name, void *dst, size_t dst_size) {
    if (dst_size != sizeof(void *)) {
        return 0;
    }
    void *sym = dlsym(handle, name);
    if (sym == NULL) {
        return 0;
    }
    memcpy(dst, &sym, dst_size);
    return 1;
}

static void init_xtest(talon_x11_ctx_t *ctx) {
    void *h = dlopen("libXtst.so.6", RTLD_LAZY | RTLD_LOCAL);
    if (h == NULL) {
        return;
    }

    pfn_XTestQueryExtension  q = NULL;
    pfn_XTestFakeMotionEvent m = NULL;
    pfn_XTestFakeButtonEvent b = NULL;
    pfn_XTestFakeKeyEvent    k = NULL;

    int ok = load_symbol(h, "XTestQueryExtension", &q, sizeof(q)) &&
             load_symbol(h, "XTestFakeMotionEvent", &m, sizeof(m)) &&
             load_symbol(h, "XTestFakeButtonEvent", &b, sizeof(b)) &&
             load_symbol(h, "XTestFakeKeyEvent", &k, sizeof(k));

    if (!ok) {
        dlclose(h);
        return;
    }

    int ev_base = 0, err_base = 0, major = 0, minor = 0;
    if (!q(ctx->dpy, &ev_base, &err_base, &major, &minor)) {
        dlclose(h);
        return;
    }

    ctx->xtst_handle  = h;
    ctx->xtest_query  = q;
    ctx->xtest_motion = m;
    ctx->xtest_button = b;
    ctx->xtest_key    = k;
    ctx->has_xtest    = 1;
}

static void copy_utf8_safe(char *dst, size_t dst_cap, const unsigned char *src, size_t src_len) {
    if (dst_cap == 0) {
        return;
    }
    if (src == NULL || src_len == 0) {
        dst[0] = '\0';
        return;
    }

    /* Stop at embedded NUL if present */
    size_t actual_len = 0;
    while (actual_len < src_len && src[actual_len] != '\0') {
        actual_len++;
    }

    size_t n = actual_len;
    if (n >= dst_cap) {
        n = dst_cap - 1;
        /* Avoid splitting a multi-byte UTF-8 codepoint at the truncation boundary */
        while (n > 0 && (src[n] & 0xC0u) == 0x80u) {
            n--;
        }
    }

    if (n > 0) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

static void mask_info(unsigned long mask, unsigned int *out_shift, unsigned int *out_bits) {
    unsigned int shift = 0;
    unsigned int bits = 0;
    if (mask == 0) {
        *out_shift = 0;
        *out_bits = 0;
        return;
    }
    while ((mask & 1UL) == 0UL) {
        mask >>= 1;
        shift++;
    }
    while ((mask & 1UL) != 0UL) {
        mask >>= 1;
        bits++;
    }
    *out_shift = shift;
    *out_bits = bits;
}

static inline uint8_t extract_channel(unsigned long pixel,
                                      unsigned long mask,
                                      unsigned int shift,
                                      unsigned int bits) {
    if (bits == 0) {
        return 0;
    }
    unsigned long v = (pixel & mask) >> shift;
    if (bits == 8) {
        return (uint8_t)v;
    }
    if (bits > 8) {
        return (uint8_t)(v >> (bits - 8));
    }
    unsigned long max_val = (1UL << bits) - 1UL;
    return (uint8_t)((v * 255UL + max_val / 2UL) / max_val);
}

static int query_root_size_locked(talon_x11_ctx_t *ctx, uint32_t *out_w, uint32_t *out_h) {
    XWindowAttributes wa;
    memset(&wa, 0, sizeof(wa));
    ctx->last_error = 0;
    if (XGetWindowAttributes(ctx->dpy, ctx->root, &wa) && ctx->last_error == 0 &&
        wa.width > 0 && wa.height > 0) {
        if (out_w) *out_w = (uint32_t)wa.width;
        if (out_h) *out_h = (uint32_t)wa.height;
        return 0;
    }

    int dw = DisplayWidth(ctx->dpy, ctx->screen);
    int dh = DisplayHeight(ctx->dpy, ctx->screen);
    if (dw <= 0 || dh <= 0) {
        return -1;
    }
    if (out_w) *out_w = (uint32_t)dw;
    if (out_h) *out_h = (uint32_t)dh;
    return 0;
}

static int is_modifier_keysym(KeySym sym) {
    switch (sym) {
        case XK_Shift_L:
        case XK_Shift_R:
        case XK_Control_L:
        case XK_Control_R:
        case XK_Alt_L:
        case XK_Alt_R:
        case XK_Meta_L:
        case XK_Meta_R:
        case XK_Super_L:
        case XK_Super_R:
        case XK_Hyper_L:
        case XK_Hyper_R:
        case XK_Caps_Lock:
        case XK_Shift_Lock:
        case XK_Num_Lock:
        case XK_Scroll_Lock:
        case XK_Mode_switch:
#ifdef XK_ISO_Level3_Shift
        case XK_ISO_Level3_Shift:
#endif
#ifdef XK_ISO_Level5_Shift
        case XK_ISO_Level5_Shift:
#endif
            return 1;
        default:
            return 0;
    }
}

static void emit_keycode(talon_x11_ctx_t *ctx, KeyCode kc, int is_press) {
    if (ctx->has_xtest) {
        ctx->xtest_key(ctx->dpy, (unsigned int)kc, is_press ? True : False, CurrentTime);
        return;
    }

    /* Fallback without libXtst: synthesize XKeyEvent to current input focus */
    Window focus_win = None;
    int revert_to = RevertToNone;
    XGetInputFocus(ctx->dpy, &focus_win, &revert_to);
    if (focus_win == None || focus_win == PointerRoot) {
        focus_win = ctx->root;
    }

    Window root_ret = None, child_ret = None;
    int rx = 0, ry = 0, wx = 0, wy = 0;
    unsigned int mask = 0;
    XQueryPointer(ctx->dpy, focus_win, &root_ret, &child_ret, &rx, &ry, &wx, &wy, &mask);

    XEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.xkey.type = is_press ? KeyPress : KeyRelease;
    ev.xkey.display = ctx->dpy;
    ev.xkey.window = focus_win;
    ev.xkey.root = ctx->root;
    ev.xkey.subwindow = None;
    ev.xkey.time = CurrentTime;
    ev.xkey.x = wx;
    ev.xkey.y = wy;
    ev.xkey.x_root = rx;
    ev.xkey.y_root = ry;
    ev.xkey.state = mask | (ctx->auto_shift_depth > 0 ? ShiftMask : 0u);
    ev.xkey.keycode = (unsigned int)kc;
    ev.xkey.same_screen = True;
    XSendEvent(ctx->dpy, focus_win, True,
               is_press ? KeyPressMask : KeyReleaseMask, &ev);
}

static void restore_dyn_keys_locked(talon_x11_ctx_t *ctx) {
    int restored_any = 0;
    KeySym empty_syms[2] = { NoSymbol, NoSymbol };
    for (int i = 0; i < TALON_MAX_DYN_KEYS; i++) {
        if (ctx->dyn_keys[i].in_use && ctx->dyn_keys[i].keycode != 0) {
            ctx->last_error = 0;
            XChangeKeyboardMapping(ctx->dpy, (int)ctx->dyn_keys[i].keycode, 2, empty_syms, 1);
            ctx->dyn_keys[i].in_use = 0;
            ctx->dyn_keys[i].pressed = 0;
            ctx->dyn_keys[i].keysym = 0;
            ctx->dyn_keys[i].keycode = 0;
            restored_any = 1;
        }
    }
    if (restored_any) {
        XSync(ctx->dpy, False);
    }
}

/* ============================================================================
 * Lifecycle API
 * ============================================================================ */

talon_x11_ctx_t *talon_x11_open(const char *display_name) {
    (void)pthread_once(&g_xthreads_once, talon_init_xthreads);
    const char *dname = (display_name != NULL && display_name[0] != '\0') ? display_name : NULL;
    Display *dpy = XOpenDisplay(dname);
    if (dpy == NULL) {
        return NULL;
    }

    talon_x11_ctx_t *ctx = (talon_x11_ctx_t *)calloc(1, sizeof(*ctx));
    if (ctx == NULL) {
        XCloseDisplay(dpy);
        return NULL;
    }

    ctx->dpy    = dpy;
    ctx->screen = DefaultScreen(dpy);
    ctx->root   = RootWindow(dpy, ctx->screen);

    pthread_mutex_lock(&g_err_mutex);
    if (g_open_count == 0) {
        g_prev_handler = XSetErrorHandler(talon_x11_error_handler);
    }
    g_open_count++;
    pthread_mutex_unlock(&g_err_mutex);

    talon_err_enter(ctx);

    ctx->atom_net_client_list   = XInternAtom(dpy, "_NET_CLIENT_LIST", False);
    ctx->atom_net_active_window = XInternAtom(dpy, "_NET_ACTIVE_WINDOW", False);
    ctx->atom_net_wm_name       = XInternAtom(dpy, "_NET_WM_NAME", False);
    ctx->atom_utf8_string       = XInternAtom(dpy, "UTF8_STRING", False);
    ctx->atom_net_wm_pid        = XInternAtom(dpy, "_NET_WM_PID", False);
    ctx->atom_wm_state          = XInternAtom(dpy, "WM_STATE", False);

    XDisplayKeycodes(dpy, &ctx->min_kc, &ctx->max_kc);
    if (ctx->min_kc < 8) {
        ctx->min_kc = 8;
    }
    if (ctx->max_kc > 255) {
        ctx->max_kc = 255;
    }
    if (ctx->max_kc < ctx->min_kc) {
        ctx->max_kc = ctx->min_kc;
    }

    init_xtest(ctx);

    talon_err_leave();
    return ctx;
}

void talon_x11_close(talon_x11_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }

    if (ctx->dpy != NULL) {
        talon_err_enter(ctx);

        if (ctx->auto_shift_depth > 0 && ctx->auto_shift_kc != 0) {
            emit_keycode(ctx, ctx->auto_shift_kc, 0);
            ctx->auto_shift_depth = 0;
            XSync(ctx->dpy, False);
        }

        restore_dyn_keys_locked(ctx);

        talon_err_leave();
        XCloseDisplay(ctx->dpy);
        ctx->dpy = NULL;
    }

    if (ctx->xtst_handle != NULL) {
        dlclose(ctx->xtst_handle);
        ctx->xtst_handle = NULL;
    }

    pthread_mutex_lock(&g_err_mutex);
    if (g_open_count > 0) {
        g_open_count--;
        if (g_open_count == 0) {
            XSetErrorHandler(g_prev_handler);
            g_prev_handler = NULL;
        }
    }
    pthread_mutex_unlock(&g_err_mutex);

    free(ctx);
}

/* ============================================================================
 * Screen Geometry & Pixel Capture API
 * ============================================================================ */

int talon_x11_screen_size(talon_x11_ctx_t *ctx, uint32_t *out_w, uint32_t *out_h) {
    if (ctx == NULL || ctx->dpy == NULL) {
        return -1;
    }

    talon_err_enter(ctx);
    int rc = query_root_size_locked(ctx, out_w, out_h);
    talon_err_leave();
    return rc;
}

int talon_x11_capture_rgba(talon_x11_ctx_t *ctx,
                           int32_t x,
                           int32_t y,
                           uint32_t w,
                           uint32_t h,
                           uint8_t *out_rgba) {
    if (ctx == NULL || ctx->dpy == NULL || out_rgba == NULL || w == 0 || h == 0) {
        return -1;
    }
    if (w > 16384u || h > 16384u ||
        (uint64_t)w * (uint64_t)h > 67108864ULL ||
        (uint64_t)w * (uint64_t)h > (uint64_t)(SIZE_MAX / 4u)) {
        return -1;
    }

    talon_err_enter(ctx);

    uint32_t sw = 0, sh = 0;
    if (query_root_size_locked(ctx, &sw, &sh) != 0 || sw == 0 || sh == 0) {
        talon_err_leave();
        return -1;
    }

    /* Safely clamp capture rectangle to root window bounds */
    int64_t req_x0 = (int64_t)x;
    int64_t req_y0 = (int64_t)y;
    int64_t req_x1 = req_x0 + (int64_t)w;
    int64_t req_y1 = req_y0 + (int64_t)h;

    int64_t cx0 = req_x0 < 0 ? 0 : req_x0;
    int64_t cy0 = req_y0 < 0 ? 0 : req_y0;
    int64_t cx1 = req_x1 > (int64_t)sw ? (int64_t)sw : req_x1;
    int64_t cy1 = req_y1 > (int64_t)sh ? (int64_t)sh : req_y1;

    if (cx0 >= cx1 || cy0 >= cy1) {
        talon_err_leave();
        return -1;
    }

    uint32_t cw = (uint32_t)(cx1 - cx0);
    uint32_t ch = (uint32_t)(cy1 - cy0);
    uint32_t dst_off_x = (uint32_t)(cx0 - req_x0);
    uint32_t dst_off_y = (uint32_t)(cy0 - req_y0);

    if (cw != w || ch != h) {
        size_t total_pixels = (size_t)w * (size_t)h;
        memset(out_rgba, 0, total_pixels * 4u);
        for (size_t i = 0; i < total_pixels; i++) {
            out_rgba[i * 4u + 3u] = 255u;
        }
    }

    ctx->last_error = 0;
    XImage *img = XGetImage(ctx->dpy, ctx->root, (int)cx0, (int)cy0, cw, ch, AllPlanes, ZPixmap);
    if (img == NULL || ctx->last_error != 0 || img->data == NULL ||
        img->width < (int)cw || img->height < (int)ch || img->bytes_per_line <= 0) {
        if (img != NULL) {
            XDestroyImage(img);
        }
        talon_err_leave();
        return -1;
    }

    size_t min_src_stride = ((size_t)cw * (size_t)(img->bits_per_pixel > 0 ? img->bits_per_pixel : 0) + 7u) / 8u;
    if ((size_t)img->bytes_per_line < min_src_stride) {
        XDestroyImage(img);
        talon_err_leave();
        return -1;
    }

    size_t dst_stride = (size_t)w * 4u;

    if (img->bits_per_pixel == 32 && img->byte_order == LSBFirst &&
        img->red_mask == 0x00FF0000UL &&
        img->green_mask == 0x0000FF00UL &&
        img->blue_mask == 0x000000FFUL) {
        /* Fast path: 32-bit BGRX (standard Xorg/Xvfb little-endian) */
        for (uint32_t row = 0; row < ch; row++) {
            const uint8_t *src = (const uint8_t *)img->data + (size_t)row * (size_t)img->bytes_per_line;
            uint8_t *dst = out_rgba + ((size_t)(dst_off_y + row) * dst_stride) + (size_t)dst_off_x * 4u;
            for (uint32_t col = 0; col < cw; col++) {
                dst[0] = src[2];
                dst[1] = src[1];
                dst[2] = src[0];
                dst[3] = 255u;
                src += 4;
                dst += 4;
            }
        }
    } else if (img->bits_per_pixel == 32 && img->byte_order == LSBFirst &&
               img->red_mask == 0x000000FFUL &&
               img->green_mask == 0x0000FF00UL &&
               img->blue_mask == 0x00FF0000UL) {
        /* Fast path: 32-bit RGBX little-endian */
        for (uint32_t row = 0; row < ch; row++) {
            const uint8_t *src = (const uint8_t *)img->data + (size_t)row * (size_t)img->bytes_per_line;
            uint8_t *dst = out_rgba + ((size_t)(dst_off_y + row) * dst_stride) + (size_t)dst_off_x * 4u;
            for (uint32_t col = 0; col < cw; col++) {
                dst[0] = src[0];
                dst[1] = src[1];
                dst[2] = src[2];
                dst[3] = 255u;
                src += 4;
                dst += 4;
            }
        }
    } else if (img->bits_per_pixel == 24 && img->byte_order == LSBFirst &&
               img->red_mask == 0x00FF0000UL &&
               img->green_mask == 0x0000FF00UL &&
               img->blue_mask == 0x000000FFUL) {
        /* Fast path: 24-bit packed BGR */
        for (uint32_t row = 0; row < ch; row++) {
            const uint8_t *src = (const uint8_t *)img->data + (size_t)row * (size_t)img->bytes_per_line;
            uint8_t *dst = out_rgba + ((size_t)(dst_off_y + row) * dst_stride) + (size_t)dst_off_x * 4u;
            for (uint32_t col = 0; col < cw; col++) {
                dst[0] = src[2];
                dst[1] = src[1];
                dst[2] = src[0];
                dst[3] = 255u;
                src += 3;
                dst += 4;
            }
        }
    } else {
        /* Generic exact mask path for any depth / byte order / visual mask layout */
        unsigned int r_shift = 0, r_bits = 0;
        unsigned int g_shift = 0, g_bits = 0;
        unsigned int b_shift = 0, b_bits = 0;
        mask_info(img->red_mask, &r_shift, &r_bits);
        mask_info(img->green_mask, &g_shift, &g_bits);
        mask_info(img->blue_mask, &b_shift, &b_bits);

        for (uint32_t row = 0; row < ch; row++) {
            uint8_t *dst = out_rgba + ((size_t)(dst_off_y + row) * dst_stride) + (size_t)dst_off_x * 4u;
            for (uint32_t col = 0; col < cw; col++) {
                unsigned long px = XGetPixel(img, (int)col, (int)row);
                dst[0] = extract_channel(px, img->red_mask, r_shift, r_bits);
                dst[1] = extract_channel(px, img->green_mask, g_shift, g_bits);
                dst[2] = extract_channel(px, img->blue_mask, b_shift, b_bits);
                dst[3] = 255u;
                dst += 4;
            }
        }
    }

    XDestroyImage(img);
    talon_err_leave();
    return 0;
}

/* ============================================================================
 * Pointer / Mouse API
 * ============================================================================ */

int talon_x11_get_cursor(talon_x11_ctx_t *ctx,
                         int32_t *out_x,
                         int32_t *out_y,
                         uint32_t *out_mask) {
    if (ctx == NULL || ctx->dpy == NULL) {
        return -1;
    }

    talon_err_enter(ctx);

    Window root_ret = None, child_ret = None;
    int rx = 0, ry = 0, wx = 0, wy = 0;
    unsigned int mask = 0;

    Bool ok = XQueryPointer(ctx->dpy, ctx->root, &root_ret, &child_ret,
                            &rx, &ry, &wx, &wy, &mask);
    int err = ctx->last_error;
    talon_err_leave();

    if (!ok || err != 0) {
        return -1;
    }

    if (out_x) *out_x = (int32_t)rx;
    if (out_y) *out_y = (int32_t)ry;
    if (out_mask) *out_mask = (uint32_t)mask;
    return 0;
}

int talon_x11_mouse_move(talon_x11_ctx_t *ctx, int32_t x, int32_t y) {
    if (ctx == NULL || ctx->dpy == NULL) {
        return -1;
    }

    talon_err_enter(ctx);

    uint32_t sw = 0, sh = 0;
    if (query_root_size_locked(ctx, &sw, &sh) == 0 && sw > 0 && sh > 0) {
        if (x < 0) x = 0;
        if (y < 0) y = 0;
        if ((uint32_t)x >= sw) x = (int32_t)(sw - 1u);
        if ((uint32_t)y >= sh) y = (int32_t)(sh - 1u);
    }

    ctx->last_error = 0;
    if (ctx->has_xtest) {
        ctx->xtest_motion(ctx->dpy, ctx->screen, (int)x, (int)y, CurrentTime);
    } else {
        XWarpPointer(ctx->dpy, None, ctx->root, 0, 0, 0, 0, (int)x, (int)y);
    }
    XSync(ctx->dpy, False);

    int err = ctx->last_error;
    talon_err_leave();
    return err == 0 ? 0 : -1;
}

int talon_x11_mouse_button(talon_x11_ctx_t *ctx, uint32_t button, int32_t is_press) {
    if (ctx == NULL || ctx->dpy == NULL || button == 0 || button > 32u) {
        return -1;
    }

    talon_err_enter(ctx);
    ctx->last_error = 0;

    if (ctx->has_xtest) {
        ctx->xtest_button(ctx->dpy, (unsigned int)button, is_press ? True : False, CurrentTime);
        XSync(ctx->dpy, False);
    } else {
        /* Fallback without libXtst: locate deepest child under pointer and send XButtonEvent */
        Window target = ctx->root;
        Window root_ret = None, child_ret = None;
        int rx = 0, ry = 0, wx = 0, wy = 0;
        unsigned int mask = 0;

        for (int depth = 0; depth < 32; depth++) {
            if (!XQueryPointer(ctx->dpy, target, &root_ret, &child_ret,
                               &rx, &ry, &wx, &wy, &mask)) {
                break;
            }
            if (child_ret == None) {
                break;
            }
            target = child_ret;
        }

        XEvent ev;
        memset(&ev, 0, sizeof(ev));
        ev.xbutton.type = is_press ? ButtonPress : ButtonRelease;
        ev.xbutton.display = ctx->dpy;
        ev.xbutton.window = target;
        ev.xbutton.root = ctx->root;
        ev.xbutton.subwindow = None;
        ev.xbutton.time = CurrentTime;
        ev.xbutton.x = wx;
        ev.xbutton.y = wy;
        ev.xbutton.x_root = rx;
        ev.xbutton.y_root = ry;
        ev.xbutton.state = mask;
        ev.xbutton.button = (unsigned int)button;
        ev.xbutton.same_screen = True;

        XSendEvent(ctx->dpy, target, True,
                   is_press ? ButtonPressMask : ButtonReleaseMask, &ev);
        XSync(ctx->dpy, False);
    }

    int err = ctx->last_error;
    talon_err_leave();
    return err == 0 ? 0 : -1;
}

/* ============================================================================
 * Keyboard Synthesis API (Auto-Shift + Dynamic Unicode/Arabic Keymap Binding)
 * ============================================================================ */

static int resolve_existing_keysym(talon_x11_ctx_t *ctx,
                                   KeySym sym,
                                   const KeySym *map,
                                   int syms_per_kc,
                                   KeyCode *out_kc,
                                   int *out_needs_shift) {
    int is_mod = is_modifier_keysym(sym);
    KeyCode pref = XKeysymToKeycode(ctx->dpy, sym);

    if (pref >= (KeyCode)ctx->min_kc && pref <= (KeyCode)ctx->max_kc) {
        const KeySym *row = map + (size_t)(pref - ctx->min_kc) * (size_t)syms_per_kc;
        if (syms_per_kc >= 1 && row[0] == sym) {
            *out_kc = pref;
            *out_needs_shift = 0;
            return 1;
        }
        if (syms_per_kc >= 2 && row[1] == sym) {
            *out_kc = pref;
            *out_needs_shift = is_mod ? 0 : 1;
            return 1;
        }
        if (syms_per_kc >= 2 && row[0] != NoSymbol && row[1] == NoSymbol) {
            KeySym lower = NoSymbol, upper = NoSymbol;
            XConvertCase(row[0], &lower, &upper);
            if (sym == lower) {
                *out_kc = pref;
                *out_needs_shift = 0;
                return 1;
            }
            if (sym == upper && upper != lower) {
                *out_kc = pref;
                *out_needs_shift = is_mod ? 0 : 1;
                return 1;
            }
        }
    }

    /* Scan full table: prefer unshifted (col 0) match first */
    int count = ctx->max_kc - ctx->min_kc + 1;
    for (int i = 0; i < count; i++) {
        const KeySym *row = map + (size_t)i * (size_t)syms_per_kc;
        if (syms_per_kc >= 1 && row[0] == sym) {
            *out_kc = (KeyCode)(ctx->min_kc + i);
            *out_needs_shift = 0;
            return 1;
        }
    }

    /* Next scan for shifted (col 1 or implicit uppercase) match */
    for (int i = 0; i < count; i++) {
        const KeySym *row = map + (size_t)i * (size_t)syms_per_kc;
        if (syms_per_kc >= 2 && row[1] == sym) {
            *out_kc = (KeyCode)(ctx->min_kc + i);
            *out_needs_shift = is_mod ? 0 : 1;
            return 1;
        }
        if (syms_per_kc >= 2 && row[0] != NoSymbol && row[1] == NoSymbol) {
            KeySym lower = NoSymbol, upper = NoSymbol;
            XConvertCase(row[0], &lower, &upper);
            if (sym == upper && upper != lower) {
                *out_kc = (KeyCode)(ctx->min_kc + i);
                *out_needs_shift = is_mod ? 0 : 1;
                return 1;
            }
        }
    }

    return 0;
}

static int bind_dynamic_keysym(talon_x11_ctx_t *ctx,
                               uint32_t keysym,
                               const KeySym *map,
                               int syms_per_kc,
                               KeyCode *out_kc) {
    /* Reuse existing dynamic slot if this keysym is already bound */
    for (int i = 0; i < TALON_MAX_DYN_KEYS; i++) {
        if (ctx->dyn_keys[i].in_use && ctx->dyn_keys[i].keysym == keysym) {
            ctx->dyn_keys[i].last_used_seq = ++ctx->dyn_seq;
            *out_kc = ctx->dyn_keys[i].keycode;
            return 1;
        }
    }

    /* Mark modifier keycodes and already-allocated dynamic keycodes as reserved */
    uint8_t reserved[256];
    memset(reserved, 0, sizeof(reserved));

    XModifierKeymap *modmap = XGetModifierMapping(ctx->dpy);
    if (modmap != NULL) {
        int total_mod = 8 * modmap->max_keypermod;
        for (int i = 0; i < total_mod; i++) {
            KeyCode mk = modmap->modifiermap[i];
            if (mk != 0) {
                reserved[mk] = 1;
            }
        }
        XFreeModifiermap(modmap);
    }

    int free_slot = -1;
    for (int i = 0; i < TALON_MAX_DYN_KEYS; i++) {
        if (ctx->dyn_keys[i].in_use) {
            reserved[ctx->dyn_keys[i].keycode] = 1;
        } else if (free_slot < 0) {
            free_slot = i;
        }
    }

    KeyCode spare_kc = 0;
    if (free_slot >= 0) {
        /* Scan downwards from max_kc for a completely unused keycode */
        for (int k = ctx->max_kc; k >= ctx->min_kc; k--) {
            if (reserved[k]) {
                continue;
            }
            const KeySym *row = map + (size_t)(k - ctx->min_kc) * (size_t)syms_per_kc;
            int all_empty = 1;
            for (int c = 0; c < syms_per_kc; c++) {
                if (row[c] != NoSymbol) {
                    all_empty = 0;
                    break;
                }
            }
            if (all_empty) {
                spare_kc = (KeyCode)k;
                break;
            }
        }
    }

    int target_slot = free_slot;
    if (spare_kc == 0) {
        /* Pool full or no more unused keycodes: evict LRU non-pressed slot */
        uint64_t best_seq = UINT64_MAX;
        int best_idx = -1;
        for (int i = 0; i < TALON_MAX_DYN_KEYS; i++) {
            if (ctx->dyn_keys[i].in_use && !ctx->dyn_keys[i].pressed &&
                ctx->dyn_keys[i].last_used_seq < best_seq) {
                best_seq = ctx->dyn_keys[i].last_used_seq;
                best_idx = i;
            }
        }
        if (best_idx < 0) {
            return 0;
        }
        target_slot = best_idx;
        spare_kc = ctx->dyn_keys[best_idx].keycode;
    }

    /* Bind both unshifted and shifted levels to the exact target keysym */
    KeySym pair[2] = { (KeySym)keysym, (KeySym)keysym };
    ctx->last_error = 0;
    XChangeKeyboardMapping(ctx->dpy, (int)spare_kc, 2, pair, 1);
    XSync(ctx->dpy, False);
    if (ctx->last_error != 0) {
        return 0;
    }

    ctx->dyn_keys[target_slot].in_use        = 1;
    ctx->dyn_keys[target_slot].pressed       = 0;
    ctx->dyn_keys[target_slot].keysym        = keysym;
    ctx->dyn_keys[target_slot].keycode       = spare_kc;
    ctx->dyn_keys[target_slot].last_used_seq = ++ctx->dyn_seq;

    *out_kc = spare_kc;
    return 1;
}

static int track_auto_shift_add(talon_x11_ctx_t *ctx, uint32_t keysym) {
    for (int i = 0; i < TALON_MAX_SHIFT_TRACK; i++) {
        if (!ctx->shifted_keys[i].in_use) {
            ctx->shifted_keys[i].in_use = 1;
            ctx->shifted_keys[i].keysym = keysym;
            return 1;
        }
    }
    return 0;
}

static int track_auto_shift_remove(talon_x11_ctx_t *ctx, uint32_t keysym) {
    for (int i = 0; i < TALON_MAX_SHIFT_TRACK; i++) {
        if (ctx->shifted_keys[i].in_use && ctx->shifted_keys[i].keysym == keysym) {
            ctx->shifted_keys[i].in_use = 0;
            ctx->shifted_keys[i].keysym = 0;
            return 1;
        }
    }
    return 0;
}

int talon_x11_key_sym(talon_x11_ctx_t *ctx, uint32_t keysym, int32_t is_press) {
    if (ctx == NULL || ctx->dpy == NULL || keysym == 0) {
        return -1;
    }

    talon_err_enter(ctx);
    ctx->last_error = 0;

    /* Fast check: is this keysym already in our dynamic Unicode binding table? */
    for (int i = 0; i < TALON_MAX_DYN_KEYS; i++) {
        if (ctx->dyn_keys[i].in_use && ctx->dyn_keys[i].keysym == keysym) {
            KeyCode kc = ctx->dyn_keys[i].keycode;
            ctx->dyn_keys[i].last_used_seq = ++ctx->dyn_seq;
            ctx->dyn_keys[i].pressed = is_press ? 1 : 0;
            emit_keycode(ctx, kc, is_press ? 1 : 0);
            XSync(ctx->dpy, False);
            int err = ctx->last_error;
            talon_err_leave();
            return err == 0 ? 0 : -1;
        }
    }

    int kc_count = ctx->max_kc - ctx->min_kc + 1;
    int syms_per_kc = 0;
    KeySym *map = XGetKeyboardMapping(ctx->dpy, (KeyCode)ctx->min_kc, kc_count, &syms_per_kc);
    if (map == NULL || syms_per_kc <= 0 || ctx->last_error != 0) {
        if (map != NULL) {
            XFree(map);
        }
        talon_err_leave();
        return -1;
    }

    KeyCode kc = 0;
    int needs_shift = 0;
    int is_dynamic = 0;

    if (!resolve_existing_keysym(ctx, (KeySym)keysym, map, syms_per_kc, &kc, &needs_shift)) {
        if (!bind_dynamic_keysym(ctx, keysym, map, syms_per_kc, &kc)) {
            XFree(map);
            talon_err_leave();
            return -1;
        }
        needs_shift = 0;
        is_dynamic = 1;
    }

    XFree(map);

    if (is_dynamic) {
        for (int i = 0; i < TALON_MAX_DYN_KEYS; i++) {
            if (ctx->dyn_keys[i].in_use && ctx->dyn_keys[i].keysym == keysym) {
                ctx->dyn_keys[i].pressed = is_press ? 1 : 0;
                break;
            }
        }
    }

    if (is_press) {
        if (needs_shift) {
            Window root_ret = None, child_ret = None;
            int rx = 0, ry = 0, wx = 0, wy = 0;
            unsigned int mask = 0;
            XQueryPointer(ctx->dpy, ctx->root, &root_ret, &child_ret,
                          &rx, &ry, &wx, &wy, &mask);

            if ((mask & ShiftMask) == 0u) {
                KeyCode shift_kc = XKeysymToKeycode(ctx->dpy, XK_Shift_L);
                if (shift_kc == 0) {
                    shift_kc = XKeysymToKeycode(ctx->dpy, XK_Shift_R);
                }
                if (shift_kc != 0 && track_auto_shift_add(ctx, keysym)) {
                    emit_keycode(ctx, shift_kc, 1);
                    ctx->auto_shift_kc = shift_kc;
                    ctx->auto_shift_depth++;
                }
            } else if (ctx->auto_shift_depth > 0 && track_auto_shift_add(ctx, keysym)) {
                ctx->auto_shift_depth++;
            }
        }

        emit_keycode(ctx, kc, 1);
    } else {
        emit_keycode(ctx, kc, 0);

        if (track_auto_shift_remove(ctx, keysym)) {
            if (ctx->auto_shift_depth > 0) {
                ctx->auto_shift_depth--;
            }
            if (ctx->auto_shift_depth == 0 && ctx->auto_shift_kc != 0) {
                emit_keycode(ctx, ctx->auto_shift_kc, 0);
            }
        }
    }

    XSync(ctx->dpy, False);
    int err = ctx->last_error;
    talon_err_leave();
    return err == 0 ? 0 : -1;
}

/* ============================================================================
 * Window Discovery, Inspection & Focus API
 * ============================================================================ */

static int read_window_title_locked(talon_x11_ctx_t *ctx, Window win, char *out_buf, size_t cap) {
    out_buf[0] = '\0';

    /* 1. Prefer _NET_WM_NAME (UTF8_STRING) */
    Atom actual_type = None;
    int actual_format = 0;
    unsigned long nitems = 0, bytes_after = 0;
    unsigned char *prop = NULL;

    ctx->last_error = 0;
    int status = XGetWindowProperty(ctx->dpy, win, ctx->atom_net_wm_name,
                                    0, 64, False, ctx->atom_utf8_string,
                                    &actual_type, &actual_format,
                                    &nitems, &bytes_after, &prop);
    if (status == Success && ctx->last_error == 0 && prop != NULL && nitems > 0 && actual_format == 8) {
        copy_utf8_safe(out_buf, cap, prop, (size_t)nitems);
        XFree(prop);
        return 1;
    }
    if (prop != NULL) {
        XFree(prop);
        prop = NULL;
    }

    /* 2. Retry _NET_WM_NAME with AnyPropertyType */
    ctx->last_error = 0;
    status = XGetWindowProperty(ctx->dpy, win, ctx->atom_net_wm_name,
                                0, 64, False, AnyPropertyType,
                                &actual_type, &actual_format,
                                &nitems, &bytes_after, &prop);
    if (status == Success && ctx->last_error == 0 && prop != NULL && nitems > 0 && actual_format == 8) {
        copy_utf8_safe(out_buf, cap, prop, (size_t)nitems);
        XFree(prop);
        return 1;
    }
    if (prop != NULL) {
        XFree(prop);
        prop = NULL;
    }

    /* 3. Fallback to legacy ICCCM WM_NAME */
    XTextProperty tp;
    memset(&tp, 0, sizeof(tp));
    ctx->last_error = 0;
    int got_wm_name = XGetWMName(ctx->dpy, win, &tp);
    if (got_wm_name && ctx->last_error == 0 && tp.value != NULL) {
        if (tp.nitems > 0) {
            if (tp.encoding == ctx->atom_utf8_string) {
                copy_utf8_safe(out_buf, cap, tp.value, (size_t)tp.nitems);
            } else {
                char **list = NULL;
                int count = 0;
                if (Xutf8TextPropertyToTextList(ctx->dpy, &tp, &list, &count) == Success &&
                    count > 0 && list != NULL && list[0] != NULL) {
                    copy_utf8_safe(out_buf, cap, (const unsigned char *)list[0], strlen(list[0]));
                    XFreeStringList(list);
                } else {
                    copy_utf8_safe(out_buf, cap, tp.value, (size_t)tp.nitems);
                    if (list != NULL) {
                        XFreeStringList(list);
                    }
                }
            }
        }
    }
    if (tp.value != NULL) {
        XFree(tp.value);
    }
    return out_buf[0] != '\0' ? 1 : 0;
}

static uint32_t read_window_pid_locked(talon_x11_ctx_t *ctx, Window win) {
    Atom actual_type = None;
    int actual_format = 0;
    unsigned long nitems = 0, bytes_after = 0;
    unsigned char *prop = NULL;
    uint32_t pid = 0;

    ctx->last_error = 0;
    int status = XGetWindowProperty(ctx->dpy, win, ctx->atom_net_wm_pid,
                                    0, 1, False, XA_CARDINAL,
                                    &actual_type, &actual_format,
                                    &nitems, &bytes_after, &prop);
    if (status == Success && ctx->last_error == 0 && prop != NULL &&
        actual_type == XA_CARDINAL && actual_format == 32 && nitems >= 1) {
        unsigned long raw = 0;
        memcpy(&raw, prop, sizeof(raw));
        pid = (uint32_t)raw;
    }
    if (prop != NULL) {
        XFree(prop);
    }
    return pid;
}

static void read_window_class_locked(talon_x11_ctx_t *ctx, Window win, char *out_buf, size_t cap) {
    out_buf[0] = '\0';
    XClassHint ch;
    memset(&ch, 0, sizeof(ch));
    ctx->last_error = 0;
    if (XGetClassHint(ctx->dpy, win, &ch) && ctx->last_error == 0) {
        const char *chosen = NULL;
        if (ch.res_class != NULL && ch.res_class[0] != '\0') {
            chosen = ch.res_class;
        } else if (ch.res_name != NULL && ch.res_name[0] != '\0') {
            chosen = ch.res_name;
        }
        if (chosen != NULL) {
            copy_utf8_safe(out_buf, cap, (const unsigned char *)chosen, strlen(chosen));
        }
    }
    if (ch.res_name != NULL) {
        XFree(ch.res_name);
    }
    if (ch.res_class != NULL) {
        XFree(ch.res_class);
    }
}

static int window_has_identity_locked(talon_x11_ctx_t *ctx, Window win) {
    char tmp[8];
    if (read_window_title_locked(ctx, win, tmp, sizeof(tmp))) {
        return 1;
    }
    read_window_class_locked(ctx, win, tmp, sizeof(tmp));
    if (tmp[0] != '\0') {
        return 1;
    }
    if (read_window_pid_locked(ctx, win) != 0) {
        return 1;
    }
    return 0;
}

static Window get_active_window_id_locked(talon_x11_ctx_t *ctx) {
    /* 1. Try EWMH _NET_ACTIVE_WINDOW */
    Atom actual_type = None;
    int actual_format = 0;
    unsigned long nitems = 0, bytes_after = 0;
    unsigned char *prop = NULL;

    ctx->last_error = 0;
    int status = XGetWindowProperty(ctx->dpy, ctx->root, ctx->atom_net_active_window,
                                    0, 1, False, XA_WINDOW,
                                    &actual_type, &actual_format,
                                    &nitems, &bytes_after, &prop);
    if (status == Success && ctx->last_error == 0 && prop != NULL &&
        actual_type == XA_WINDOW && actual_format == 32 && nitems >= 1) {
        Window active = None;
        memcpy(&active, prop, sizeof(active));
        XFree(prop);
        if (active != None && active != ctx->root) {
            return active;
        }
    } else if (prop != NULL) {
        XFree(prop);
    }

    /* 2. Fallback for bare Xvfb / non-EWMH sessions: XGetInputFocus */
    Window focus_win = None;
    int revert_to = RevertToNone;
    ctx->last_error = 0;
    XGetInputFocus(ctx->dpy, &focus_win, &revert_to);
    if (ctx->last_error != 0 || focus_win == None || focus_win == PointerRoot ||
        focus_win == ctx->root) {
        return None;
    }

    /* If focused window is an anonymous subwindow, walk up to its top-level client window */
    Window cur = focus_win;
    for (int depth = 0; depth < 32; depth++) {
        if (window_has_identity_locked(ctx, cur)) {
            return cur;
        }
        Window root_ret = None, parent_ret = None;
        Window *children = NULL;
        unsigned int nchildren = 0;
        ctx->last_error = 0;
        if (!XQueryTree(ctx->dpy, cur, &root_ret, &parent_ret, &children, &nchildren) ||
            ctx->last_error != 0) {
            if (children != NULL) XFree(children);
            break;
        }
        if (children != NULL) {
            XFree(children);
        }
        if (parent_ret == None || parent_ret == ctx->root || parent_ret == root_ret) {
            return cur;
        }
        cur = parent_ret;
    }

    return focus_win;
}

static int fill_window_info_locked(talon_x11_ctx_t *ctx,
                                   Window win,
                                   Window active_id,
                                   talon_x11_window_t *out) {
    memset(out, 0, sizeof(*out));

    XWindowAttributes wa;
    memset(&wa, 0, sizeof(wa));
    ctx->last_error = 0;
    if (!XGetWindowAttributes(ctx->dpy, win, &wa) || ctx->last_error != 0) {
        return -1;
    }

    int abs_x = wa.x;
    int abs_y = wa.y;
    Window child_ret = None;
    ctx->last_error = 0;
    if (XTranslateCoordinates(ctx->dpy, win, ctx->root, 0, 0, &abs_x, &abs_y, &child_ret) &&
        ctx->last_error == 0) {
        out->x = (int32_t)abs_x;
        out->y = (int32_t)abs_y;
    } else {
        out->x = (int32_t)wa.x;
        out->y = (int32_t)wa.y;
    }

    out->id         = (uint64_t)win;
    out->w          = (int32_t)wa.width;
    out->h          = (int32_t)wa.height;
    out->is_active  = (active_id != None && win == active_id) ? 1 : 0;
    out->is_visible = (wa.map_state == IsViewable) ? 1 : 0;
    out->pid        = read_window_pid_locked(ctx, win);

    read_window_title_locked(ctx, win, out->title, sizeof(out->title));
    read_window_class_locked(ctx, win, out->wm_class, sizeof(out->wm_class));

    return 0;
}

size_t talon_x11_list_windows(talon_x11_ctx_t *ctx,
                              talon_x11_window_t *out_wins,
                              size_t max_wins) {
    if (ctx == NULL || ctx->dpy == NULL || out_wins == NULL || max_wins == 0) {
        return 0;
    }

    talon_err_enter(ctx);

    Window active_id = get_active_window_id_locked(ctx);
    size_t count = 0;

    /* 1. Try EWMH _NET_CLIENT_LIST on root */
    Atom actual_type = None;
    int actual_format = 0;
    unsigned long nitems = 0, bytes_after = 0;
    unsigned char *prop = NULL;

    ctx->last_error = 0;
    int status = XGetWindowProperty(ctx->dpy, ctx->root, ctx->atom_net_client_list,
                                    0, 4096, False, XA_WINDOW,
                                    &actual_type, &actual_format,
                                    &nitems, &bytes_after, &prop);
    if (status == Success && ctx->last_error == 0 && prop != NULL &&
        actual_type == XA_WINDOW && actual_format == 32 && nitems > 0) {
        for (unsigned long i = 0; i < nitems && count < max_wins; i++) {
            Window w = None;
            memcpy(&w, prop + (size_t)i * sizeof(Window), sizeof(Window));
            if (w == None || w == ctx->root) {
                continue;
            }
            if (fill_window_info_locked(ctx, w, active_id, &out_wins[count]) == 0) {
                count++;
            }
        }
        XFree(prop);
        talon_err_leave();
        return count;
    }
    if (prop != NULL) {
        XFree(prop);
    }

    /* 2. Bare Xvfb / non-EWMH fallback: walk root XQueryTree for viewable client windows */
    Window root_ret = None, parent_ret = None;
    Window *children = NULL;
    unsigned int nchildren = 0;

    ctx->last_error = 0;
    if (XQueryTree(ctx->dpy, ctx->root, &root_ret, &parent_ret, &children, &nchildren) &&
        ctx->last_error == 0 && children != NULL) {
        for (unsigned int i = 0; i < nchildren && count < max_wins; i++) {
            Window w = children[i];
            XWindowAttributes wa;
            memset(&wa, 0, sizeof(wa));
            ctx->last_error = 0;
            if (!XGetWindowAttributes(ctx->dpy, w, &wa) || ctx->last_error != 0) {
                continue;
            }
            if (wa.class == InputOnly || wa.map_state != IsViewable ||
                wa.width <= 0 || wa.height <= 0) {
                continue;
            }
            if (fill_window_info_locked(ctx, w, active_id, &out_wins[count]) == 0) {
                count++;
            }
        }
    }
    if (children != NULL) {
        XFree(children);
    }

    talon_err_leave();
    return count;
}

int talon_x11_active_window(talon_x11_ctx_t *ctx, talon_x11_window_t *out_win) {
    if (ctx == NULL || ctx->dpy == NULL || out_win == NULL) {
        return -1;
    }

    talon_err_enter(ctx);

    Window active = get_active_window_id_locked(ctx);
    if (active == None) {
        talon_err_leave();
        return -1;
    }

    int rc = fill_window_info_locked(ctx, active, active, out_win);
    talon_err_leave();
    return rc;
}

int talon_x11_focus_window(talon_x11_ctx_t *ctx, uint64_t win_id) {
    if (ctx == NULL || ctx->dpy == NULL || win_id == 0) {
        return -1;
    }

    talon_err_enter(ctx);

    Window target = (Window)win_id;
    XWindowAttributes wa;
    memset(&wa, 0, sizeof(wa));
    ctx->last_error = 0;
    if (!XGetWindowAttributes(ctx->dpy, target, &wa) || ctx->last_error != 0) {
        talon_err_leave();
        return -1;
    }

    /* 1. Send EWMH _NET_ACTIVE_WINDOW ClientMessage (for WM sessions) */
    XEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.xclient.type         = ClientMessage;
    ev.xclient.window       = target;
    ev.xclient.message_type = ctx->atom_net_active_window;
    ev.xclient.format       = 32;
    ev.xclient.data.l[0]    = 2; /* Source indication: pager / automation tool */
    ev.xclient.data.l[1]    = CurrentTime;
    ev.xclient.data.l[2]    = 0;

    ctx->last_error = 0;
    XSendEvent(ctx->dpy, ctx->root, False,
               SubstructureRedirectMask | SubstructureNotifyMask, &ev);

    /* 2. Direct raise + input focus (works even on bare Xvfb with no WM) */
    XRaiseWindow(ctx->dpy, target);
    if (wa.map_state == IsViewable) {
        XSetInputFocus(ctx->dpy, target, RevertToParent, CurrentTime);
    }

    XSync(ctx->dpy, False);
    int err = ctx->last_error;
    talon_err_leave();
    return err == 0 ? 0 : -1;
}
