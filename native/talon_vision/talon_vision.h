#ifndef TALON_VISION_H
#define TALON_VISION_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t id;
    int32_t  x;
    int32_t  y;
    int32_t  w;
    int32_t  h;
    float    score;
    uint32_t kind;  // 0=unknown, 1=button, 2=input, 3=panel, 4=icon, 5=text_line
} talon_box_t;

typedef struct {
    double   mad;
    double   ssim;
    double   changed_ratio;
    int32_t  diff_x;
    int32_t  diff_y;
    int32_t  diff_w;
    int32_t  diff_h;
} talon_diff_t;

typedef struct {
    int32_t found;
    int32_t x;
    int32_t y;
    double  score;
} talon_match_t;

talon_diff_t talon_frame_diff(const uint8_t *a_rgba, const uint8_t *b_rgba, uint32_t w, uint32_t h, uint8_t pixel_thresh);
size_t talon_detect_ui_boxes(const uint8_t *rgba, uint32_t w, uint32_t h, talon_box_t *out_boxes, size_t max_boxes);
void talon_render_som(uint8_t *rgba, uint32_t w, uint32_t h, const talon_box_t *boxes, size_t count);
talon_match_t talon_match_template(const uint8_t *hay_rgba, uint32_t hw, uint32_t hh,
                                   const uint8_t *ndl_rgba, uint32_t nw, uint32_t nh,
                                   double min_score);
void talon_resize_rgba(const uint8_t *src_rgba, uint32_t sw, uint32_t sh,
                       uint8_t *dst_rgba, uint32_t dw, uint32_t dh);
int talon_encode_png(const uint8_t *rgba, uint32_t w, uint32_t h, uint8_t **out_png, size_t *out_len);
int talon_decode_png(const uint8_t *png, size_t png_len, uint8_t **out_rgba, uint32_t *out_w, uint32_t *out_h);
void talon_free_buf(uint8_t *ptr);

#ifdef __cplusplus
}
#endif
#endif
