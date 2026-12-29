#ifndef TALON_X11_H
#define TALON_X11_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct talon_x11_ctx talon_x11_ctx_t;

typedef struct {
    uint64_t id;
    uint32_t pid;
    int32_t  x;
    int32_t  y;
    int32_t  w;
    int32_t  h;
    int32_t  is_active;
    int32_t  is_visible;
    char     title[256];
    char     wm_class[128];
} talon_x11_window_t;

talon_x11_ctx_t *talon_x11_open(const char *display_name);
void talon_x11_close(talon_x11_ctx_t *ctx);
int talon_x11_screen_size(talon_x11_ctx_t *ctx, uint32_t *out_w, uint32_t *out_h);
int talon_x11_capture_rgba(talon_x11_ctx_t *ctx, int32_t x, int32_t y, uint32_t w, uint32_t h, uint8_t *out_rgba);
int talon_x11_get_cursor(talon_x11_ctx_t *ctx, int32_t *out_x, int32_t *out_y, uint32_t *out_mask);
int talon_x11_mouse_move(talon_x11_ctx_t *ctx, int32_t x, int32_t y);
int talon_x11_mouse_button(talon_x11_ctx_t *ctx, uint32_t button, int32_t is_press);
int talon_x11_key_sym(talon_x11_ctx_t *ctx, uint32_t keysym, int32_t is_press);
size_t talon_x11_list_windows(talon_x11_ctx_t *ctx, talon_x11_window_t *out_wins, size_t max_wins);
int talon_x11_active_window(talon_x11_ctx_t *ctx, talon_x11_window_t *out_win);
int talon_x11_focus_window(talon_x11_ctx_t *ctx, uint64_t win_id);

#ifdef __cplusplus
}
#endif
#endif
