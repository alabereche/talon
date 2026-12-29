#define _POSIX_C_SOURCE 200809L

#include "talon_vision.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int g_failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        g_failures++; \
    } \
} while (0)

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6;
}

static void fill_rect(uint8_t *rgba, uint32_t w, uint32_t h,
                      int x0, int y0, int bw, int bh,
                      uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
    for (int y = y0; y < y0 + bh; ++y) {
        if (y < 0 || y >= (int)h) continue;
        for (int x = x0; x < x0 + bw; ++x) {
            if (x < 0 || x >= (int)w) continue;
            uint8_t *p = rgba + ((size_t)y * w + (size_t)x) * 4u;
            p[0] = r; p[1] = g; p[2] = b; p[3] = a;
        }
    }
}

static void stroke_rect(uint8_t *rgba, uint32_t w, uint32_t h,
                        int x0, int y0, int bw, int bh, int thick,
                        uint8_t r, uint8_t g, uint8_t b) {
    fill_rect(rgba, w, h, x0, y0, bw, thick, r, g, b, 255);
    fill_rect(rgba, w, h, x0, y0 + bh - thick, bw, thick, r, g, b, 255);
    fill_rect(rgba, w, h, x0, y0, thick, bh, r, g, b, 255);
    fill_rect(rgba, w, h, x0 + bw - thick, y0, thick, bh, r, g, b, 255);
}

/* Draw crisp synthetic text-like glyph strokes */
static void draw_fake_text(uint8_t *rgba, uint32_t w, uint32_t h,
                           int x0, int y0, int chars, int char_w, int char_h,
                           uint8_t r, uint8_t g, uint8_t b) {
    for (int i = 0; i < chars; ++i) {
        int cx = x0 + i * (char_w + 2);
        /* Vertical stem + top/mid/bottom bars depending on i */
        fill_rect(rgba, w, h, cx, y0, 2, char_h, r, g, b, 255);
        fill_rect(rgba, w, h, cx, y0, char_w, 2, r, g, b, 255);
        if (i % 2 == 0) {
            fill_rect(rgba, w, h, cx + char_w - 2, y0, 2, char_h, r, g, b, 255);
            fill_rect(rgba, w, h, cx, y0 + char_h - 2, char_w, 2, r, g, b, 255);
        } else {
            fill_rect(rgba, w, h, cx, y0 + char_h / 2, char_w, 2, r, g, b, 255);
        }
    }
}

/* Draw a distinctive high-feature 32x32 icon at (ox, oy) */
static void draw_distinct_icon(uint8_t *rgba, uint32_t w, uint32_t h, int ox, int oy, int sz) {
    for (int y = 0; y < sz; ++y) {
        for (int x = 0; x < sz; ++x) {
            uint8_t r = (uint8_t)(30 + (x * 180) / sz);
            uint8_t g = (uint8_t)(60 + (y * 160) / sz);
            uint8_t b = (uint8_t)(210 - ((x + y) * 80) / (2 * sz));
            /* Crisp asymmetric emblem inside */
            int dx = x - sz / 2;
            int dy = y - sz / 2;
            if ((dx * dx + dy * dy) < (sz * sz) / 10) {
                r = 250; g = 235; b = 60;
            } else if (x == y || (x >= 3 && x <= 7 && y >= 3 && y <= 7)) {
                r = 255; g = 255; b = 255;
            } else if (x == 0 || y == 0 || x == sz - 1 || y == sz - 1) {
                r = 20; g = 25; b = 35;
            }
            fill_rect(rgba, w, h, ox + x, oy + y, 1, 1, r, g, b, 255);
        }
    }
}

/* Build a realistic synthetic 1280x720 desktop frame */
static uint8_t *make_synthetic_desktop(uint32_t w, uint32_t h) {
    uint8_t *img = (uint8_t *)malloc((size_t)w * h * 4u);
    if (!img) return NULL;

    /* Clean light desktop background */
    fill_rect(img, w, h, 0, 0, (int)w, (int)h, 240, 242, 246, 255);

    /* 1. Application window panel: (80, 60, 580, 380) */
    fill_rect(img, w, h, 80, 60, 580, 380, 252, 253, 255, 255);
    stroke_rect(img, w, h, 80, 60, 580, 380, 2, 70, 82, 102);

    /* 2. Text input field inside panel: (110, 105, 260, 36) */
    fill_rect(img, w, h, 110, 105, 260, 36, 255, 255, 255, 255);
    stroke_rect(img, w, h, 110, 105, 260, 36, 2, 110, 120, 138);
    draw_fake_text(img, w, h, 122, 117, 8, 6, 12, 140, 148, 160);

    /* 3. Primary Submit button: (395, 105, 120, 36) */
    fill_rect(img, w, h, 395, 105, 120, 36, 30, 110, 235, 255);
    draw_fake_text(img, w, h, 420, 117, 6, 7, 12, 255, 255, 255);

    /* 4. Square Icon inside panel: (555, 105, 36, 36) */
    draw_distinct_icon(img, w, h, 555, 105, 36);

    /* 5. Secondary Cancel button: (110, 180, 110, 36) */
    fill_rect(img, w, h, 110, 180, 110, 36, 52, 60, 76, 255);
    draw_fake_text(img, w, h, 132, 192, 6, 7, 12, 255, 255, 255);

    /* 6. Unbordered standalone text line: (110, 260, ~180, 14) */
    draw_fake_text(img, w, h, 110, 260, 20, 7, 14, 30, 36, 48);

    /* 7. Top-right icon outside panel: (1180, 32, 40, 40) */
    fill_rect(img, w, h, 1180, 32, 40, 40, 34, 180, 96, 255);
    stroke_rect(img, w, h, 1180, 32, 40, 40, 2, 18, 95, 50);
    fill_rect(img, w, h, 1192, 44, 16, 16, 255, 255, 255, 255);

    /* 8. Bottom-right action button: (980, 620, 140, 42) */
    fill_rect(img, w, h, 980, 620, 140, 42, 220, 56, 48, 255);
    draw_fake_text(img, w, h, 1008, 634, 8, 7, 14, 255, 255, 255);

    /* Tiny noise specks (< 12x10) that must be filtered out */
    fill_rect(img, w, h, 800, 120, 4, 4, 20, 20, 20, 255);
    fill_rect(img, w, h, 840, 150, 6, 3, 10, 10, 10, 255);
    fill_rect(img, w, h, 880, 200, 3, 5, 0, 0, 0, 255);

    return img;
}

static int find_matching_box(const talon_box_t *boxes, size_t n,
                             int ex, int ey, int ew, int eh, int tol) {
    for (size_t i = 0; i < n; ++i) {
        int dx = boxes[i].x - ex; if (dx < 0) dx = -dx;
        int dy = boxes[i].y - ey; if (dy < 0) dy = -dy;
        int dw = boxes[i].w - ew; if (dw < 0) dw = -dw;
        int dh = boxes[i].h - eh; if (dh < 0) dh = -dh;
        if (dx <= tol && dy <= tol && dw <= tol * 2 && dh <= tol * 2) {
            return (int)i;
        }
    }
    return -1;
}

static void test_frame_diff(void) {
    const uint32_t w = 1280, h = 720;
    uint8_t *a = make_synthetic_desktop(w, h);
    uint8_t *b = (uint8_t *)malloc((size_t)w * h * 4u);
    CHECK(a && b, "alloc frame_diff buffers");
    memcpy(b, a, (size_t)w * h * 4u);

    /* 1. Identical frames */
    talon_diff_t d0 = talon_frame_diff(a, b, w, h, 0);
    CHECK(d0.mad == 0.0, "identical mad == 0");
    CHECK(d0.ssim == 1.0, "identical ssim == 1.0");
    CHECK(d0.changed_ratio == 0.0, "identical changed_ratio == 0");
    CHECK(d0.diff_x == 0 && d0.diff_y == 0 && d0.diff_w == 0 && d0.diff_h == 0,
          "identical diff rect == 0");

    /* 2. Exact mutated rectangle */
    fill_rect(b, w, h, 310, 145, 95, 42, 12, 240, 180, 255);
    talon_diff_t d1 = talon_frame_diff(a, b, w, h, 5);
    CHECK(d1.diff_x == 310 && d1.diff_y == 145 && d1.diff_w == 95 && d1.diff_h == 42,
          "exact diff rect (310,145,95,42)");
    double expected_ratio = (double)(95 * 42) / (double)(w * h);
    double rdiff = d1.changed_ratio - expected_ratio;
    if (rdiff < 0) rdiff = -rdiff;
    CHECK(rdiff < 1e-6, "exact changed_ratio for mutated rect");
    CHECK(d1.mad > 0.0, "mutated mad > 0");
    CHECK(d1.ssim < 0.999 && d1.ssim > 0.90, "mutated ssim drops accurately");

    /* 3. Threshold filtering */
    memcpy(b, a, (size_t)w * h * 4u);
    for (size_t i = 0; i < (size_t)w * h; ++i) {
        b[i * 4 + 0] = (a[i * 4 + 0] >= 3) ? (uint8_t)(a[i * 4 + 0] - 3) : (uint8_t)(a[i * 4 + 0] + 3);
    }
    talon_diff_t d2 = talon_frame_diff(a, b, w, h, 5);
    CHECK(d2.changed_ratio == 0.0 && d2.diff_w == 0, "sub-threshold changes ignored");
    CHECK(d2.mad > 0.99 && d2.mad < 1.01, "sub-threshold MAD exact (~1.0 across RGB)");

    /* 4. Full inversion */
    for (size_t i = 0; i < (size_t)w * h * 4u; i += 4) {
        b[i + 0] = (uint8_t)(255 - a[i + 0]);
        b[i + 1] = (uint8_t)(255 - a[i + 1]);
        b[i + 2] = (uint8_t)(255 - a[i + 2]);
    }
    talon_diff_t d3 = talon_frame_diff(a, b, w, h, 1);
    CHECK(d3.ssim < 0.2, "inverted frame SSIM drops sharply");
    CHECK(d3.diff_x == 0 && d3.diff_y == 0 && d3.diff_w == (int32_t)w && d3.diff_h == (int32_t)h,
          "inverted diff rect covers entire frame");

    /* 5. Non-multiple-of-8 dimensions & null guards */
    uint8_t tiny_a[37 * 29 * 4];
    uint8_t tiny_b[37 * 29 * 4];
    memset(tiny_a, 120, sizeof(tiny_a));
    memcpy(tiny_b, tiny_a, sizeof(tiny_b));
    talon_diff_t dt = talon_frame_diff(tiny_a, tiny_b, 37, 29, 0);
    CHECK(dt.ssim == 1.0 && dt.mad == 0.0, "odd-dimension identical SSIM == 1.0");
    tiny_b[(28 * 37 + 36) * 4] = 250; /* bottom-right edge tile pixel */
    talon_diff_t dt2 = talon_frame_diff(tiny_a, tiny_b, 37, 29, 0);
    CHECK(dt2.diff_x == 36 && dt2.diff_y == 28 && dt2.diff_w == 1 && dt2.diff_h == 1,
          "odd-dimension edge tile diff rect exact");
    CHECK(dt2.ssim < 1.0, "odd-dimension edge tile SSIM drops");

    talon_diff_t dnull = talon_frame_diff(NULL, b, w, h, 0);
    CHECK(dnull.mad == 0.0 && dnull.ssim == 0.0, "null frame_diff safe");

    free(a);
    free(b);
    printf("[PASS] test_frame_diff\n");
}

static void test_detect_ui_boxes(void) {
    const uint32_t w = 1280, h = 720;
    uint8_t *img = make_synthetic_desktop(w, h);
    CHECK(img != NULL, "alloc synthetic desktop");

    talon_box_t boxes[64];
    size_t n = talon_detect_ui_boxes(img, w, h, boxes, 64);
    printf("  Detected %zu UI boxes:\n", n);
    for (size_t i = 0; i < n; ++i) {
        printf("    #%u: (%d,%d %dx%d) kind=%u score=%.2f\n",
               boxes[i].id, boxes[i].x, boxes[i].y, boxes[i].w, boxes[i].h,
               boxes[i].kind, (double)boxes[i].score);
    }

    CHECK(n == 8, "detected exact 8 synthetic UI widgets (no noise, no duplicates)");

    /* Verify sequential 1-based IDs and reading order */
    for (size_t i = 0; i < n; ++i) {
        CHECK(boxes[i].id == (uint32_t)(i + 1), "sequential 1-based ID");
        CHECK(boxes[i].score > 0.0f && boxes[i].score <= 1.0f, "valid confidence score");
        if (i > 0) {
            int32_t ba = boxes[i - 1].y / 12;
            int32_t bb = boxes[i].y / 12;
            CHECK(ba < bb || (ba == bb && boxes[i - 1].x <= boxes[i].x),
                  "reading order top-to-bottom, left-to-right");
        }
    }

    /* Verify every single widget was found accurately and classified cleanly */
    int idx_panel  = find_matching_box(boxes, n, 80, 60, 580, 380, 4);
    int idx_input  = find_matching_box(boxes, n, 110, 105, 260, 36, 4);
    int idx_btn1   = find_matching_box(boxes, n, 395, 105, 120, 36, 4);
    int idx_icon1  = find_matching_box(boxes, n, 555, 105, 36, 36, 4);
    int idx_btn2   = find_matching_box(boxes, n, 110, 180, 110, 36, 4);
    int idx_text   = find_matching_box(boxes, n, 110, 260, 178, 14, 6);
    int idx_icon2  = find_matching_box(boxes, n, 1180, 32, 40, 40, 4);
    int idx_btn3   = find_matching_box(boxes, n, 980, 620, 140, 42, 4);

    CHECK(idx_panel >= 0 && boxes[idx_panel].kind == 3, "panel detected & kind=3");
    CHECK(idx_input >= 0 && boxes[idx_input].kind == 2, "input detected & kind=2");
    CHECK(idx_btn1  >= 0 && boxes[idx_btn1].kind  == 1, "submit button detected & kind=1");
    CHECK(idx_icon1 >= 0 && boxes[idx_icon1].kind == 4, "panel icon detected & kind=4");
    CHECK(idx_btn2  >= 0 && boxes[idx_btn2].kind  == 1, "cancel button detected & kind=1");
    CHECK(idx_text  >= 0 && boxes[idx_text].kind  == 5, "text_line detected & kind=5");
    CHECK(idx_icon2 >= 0 && boxes[idx_icon2].kind == 4, "top-right icon detected & kind=4");
    CHECK(idx_btn3  >= 0 && boxes[idx_btn3].kind  == 1, "bottom button detected & kind=1");

    /* Max boxes cap */
    talon_box_t capped[3];
    size_t nc = talon_detect_ui_boxes(img, w, h, capped, 3);
    CHECK(nc == 3, "max_boxes cap respected");

    /* Blank screen -> 0 boxes */
    uint8_t *blank = (uint8_t *)malloc(200u * 150u * 4u);
    memset(blank, 128, 200u * 150u * 4u);
    CHECK(talon_detect_ui_boxes(blank, 200, 150, boxes, 64) == 0, "blank frame -> 0 boxes");
    free(blank);

    free(img);
    printf("[PASS] test_detect_ui_boxes\n");
}

static void test_render_som(void) {
    const uint32_t w = 1280, h = 720;
    uint8_t *orig = make_synthetic_desktop(w, h);
    uint8_t *som = (uint8_t *)malloc((size_t)w * h * 4u);
    memcpy(som, orig, (size_t)w * h * 4u);

    talon_box_t boxes[32];
    size_t n = talon_detect_ui_boxes(orig, w, h, boxes, 32);
    talon_render_som(som, w, h, boxes, n);

    talon_diff_t diff = talon_frame_diff(orig, som, w, h, 0);
    CHECK(diff.changed_ratio > 0.001 && diff.changed_ratio < 0.25,
          "SoM overlay modifies frame cleanly around boxes");

    /* Adversarial OOB / extreme coordinate stress test (ASan/UBSan safety) */
    talon_box_t evil[6] = {
        { 0, 0, 0, 20, 20, 1.0f, 0 },
        { 99, (int32_t)w - 4, (int32_t)h - 4, 50, 50, 1.0f, 1 },
        { 14, -30, -25, 60, 40, 1.0f, 2 },
        { 123456789u, -500, -500, 10, 10, 1.0f, 3 },
        { 7, INT32_MAX - 10, INT32_MAX - 10, 1000, 1000, 1.0f, 4 },
        { 42, 100, 100, -10, 20, 1.0f, 5 }
    };
    talon_render_som(som, w, h, evil, 6);

    /* Tiny 5x5 image where pill exceeds image size */
    uint8_t tiny[5 * 5 * 4];
    memset(tiny, 50, sizeof(tiny));
    talon_render_som(tiny, 5, 5, evil, 6);

    free(orig);
    free(som);
    printf("[PASS] test_render_som\n");
}

static void test_match_template(void) {
    const uint32_t hw = 1280, hh = 720;
    uint8_t *hay = make_synthetic_desktop(hw, hh);

    /* 1. 32x32 distinct icon placed at odd coords (731, 419) -> triggers 4x pyramid */
    const uint32_t nw = 32, nh = 32;
    uint8_t *ndl = (uint8_t *)malloc(nw * nh * 4u);
    draw_distinct_icon(ndl, nw, nh, 0, 0, 32);
    for (uint32_t y = 0; y < nh; ++y) {
        memcpy(hay + ((size_t)(419u + y) * hw + 731u) * 4u,
               ndl + (size_t)y * nw * 4u, nw * 4u);
    }

    talon_match_t m1 = talon_match_template(hay, hw, hh, ndl, nw, nh, 0.95);
    CHECK(m1.found == 1 && m1.x == 731 && m1.y == 419 && m1.score > 0.999,
          "32x32 icon exact match at (731,419) score > 0.999");

    /* 2. Brightness/contrast shifted needle (linear shift immunity) */
    uint8_t *ndl_bright = (uint8_t *)malloc(nw * nh * 4u);
    for (size_t i = 0; i < nw * nh * 4u; i += 4) {
        ndl_bright[i + 0] = (uint8_t)(40 + (ndl[i + 0] * 7) / 10);
        ndl_bright[i + 1] = (uint8_t)(40 + (ndl[i + 1] * 7) / 10);
        ndl_bright[i + 2] = (uint8_t)(40 + (ndl[i + 2] * 7) / 10);
        ndl_bright[i + 3] = 255;
    }
    talon_match_t m2 = talon_match_template(hay, hw, hh, ndl_bright, nw, nh, 0.95);
    CHECK(m2.found == 1 && m2.x == 731 && m2.y == 419 && m2.score > 0.99,
          "brightness-shifted 32x32 icon exact match at (731,419)");

    /* 3. 16x16 icon at (913, 527) -> triggers 2x pyramid */
    uint8_t ndl16[16 * 16 * 4];
    draw_distinct_icon(ndl16, 16, 16, 0, 0, 16);
    for (uint32_t y = 0; y < 16; ++y) {
        memcpy(hay + ((size_t)(527u + y) * hw + 913u) * 4u,
               ndl16 + (size_t)y * 16u * 4u, 16u * 4u);
    }
    talon_match_t m3 = talon_match_template(hay, hw, hh, ndl16, 16, 16, 0.95);
    CHECK(m3.found == 1 && m3.x == 913 && m3.y == 527 && m3.score > 0.999,
          "16x16 icon exact match at (913,527)");

    /* 4. Non-existent template -> found == 0 */
    uint8_t fake[24 * 24 * 4];
    uint32_t rng = 0x12345678u;
    for (size_t i = 0; i < sizeof(fake); i += 4) {
        rng = rng * 1664525u + 1013904223u;
        fake[i + 0] = (uint8_t)(rng >> 24);
        fake[i + 1] = (uint8_t)(rng >> 16);
        fake[i + 2] = (uint8_t)(rng >> 8);
        fake[i + 3] = 255;
    }
    talon_match_t m4 = talon_match_template(hay, hw, hh, fake, 24, 24, 0.85);
    CHECK(m4.found == 0, "absent random template not falsely matched");

    free(ndl_bright);
    free(ndl);
    free(hay);
    printf("[PASS] test_match_template\n");
}

static void test_resize_rgba(void) {
    /* 1. Solid color preservation */
    uint8_t src[64 * 48 * 4];
    fill_rect(src, 64, 48, 0, 0, 64, 48, 42, 137, 211, 200);
    uint8_t down[17 * 13 * 4];
    uint8_t up[131 * 97 * 4];
    talon_resize_rgba(src, 64, 48, down, 17, 13);
    talon_resize_rgba(src, 64, 48, up, 131, 97);
    for (size_t i = 0; i < 17u * 13u; ++i) {
        CHECK(down[i * 4 + 0] == 42 && down[i * 4 + 1] == 137 &&
              down[i * 4 + 2] == 211 && down[i * 4 + 3] == 200,
              "downscale solid color exact");
        if (g_failures > 10) break;
    }
    for (size_t i = 0; i < 131u * 97u; ++i) {
        CHECK(up[i * 4 + 0] == 42 && up[i * 4 + 1] == 137 &&
              up[i * 4 + 2] == 211 && up[i * 4 + 3] == 200,
              "upscale solid color exact");
        if (g_failures > 10) break;
    }

    /* 2. Horizontal gradient monotonicity */
    uint8_t grad[256 * 16 * 4];
    for (uint32_t y = 0; y < 16; ++y) {
        for (uint32_t x = 0; x < 256; ++x) {
            uint8_t *p = grad + ((size_t)y * 256u + x) * 4u;
            p[0] = (uint8_t)x; p[1] = (uint8_t)(255 - x); p[2] = 128; p[3] = 255;
        }
    }
    uint8_t gdown[64 * 8 * 4];
    talon_resize_rgba(grad, 256, 16, gdown, 64, 8);
    for (uint32_t x = 1; x < 64; ++x) {
        CHECK(gdown[x * 4] >= gdown[(x - 1) * 4], "downscaled gradient monotonic");
    }

    /* 3. 1x1 edge cases */
    uint8_t one[4] = { 10, 20, 30, 40 };
    uint8_t out_big[9 * 7 * 4];
    talon_resize_rgba(one, 1, 1, out_big, 9, 7);
    CHECK(out_big[0] == 10 && out_big[(9 * 7 - 1) * 4 + 3] == 40, "1x1 upscale exact");

    printf("[PASS] test_resize_rgba\n");
}

static void check_png_roundtrip(const uint8_t *img, uint32_t w, uint32_t h, const char *label,
                                double min_ratio) {
    uint8_t *png = NULL;
    size_t png_len = 0;
    int rc = talon_encode_png(img, w, h, &png, &png_len);
    CHECK(rc == 0 && png != NULL && png_len > 33u, label);
    if (rc != 0 || !png) return;

    size_t raw_len = (size_t)w * (size_t)h * 4u;
    double ratio = (double)raw_len / (double)png_len;
    if (min_ratio > 0.0) {
        CHECK(ratio >= min_ratio, "PNG compression ratio exceeds target");
    }

    uint8_t *dec = NULL;
    uint32_t dw = 0, dh = 0;
    int drc = talon_decode_png(png, png_len, &dec, &dw, &dh);
    CHECK(drc == 0 && dec != NULL && dw == w && dh == h, "PNG decode succeeds with exact dims");
    if (drc == 0 && dec) {
        CHECK(memcmp(img, dec, raw_len) == 0, "PNG round-trip is bit-for-bit lossless");
    }

    talon_free_buf(dec);
    talon_free_buf(png);
}

static void test_png_codec(const char *export_png_path) {
    /* 1. 1280x720 desktop UI frame */
    const uint32_t w = 1280, h = 720;
    uint8_t *desk = make_synthetic_desktop(w, h);
    check_png_roundtrip(desk, w, h, "1280x720 desktop PNG", 10.0);

    /* Optionally write SoM desktop PNG for external Python/PIL validation */
    if (export_png_path) {
        talon_box_t boxes[32];
        size_t n = talon_detect_ui_boxes(desk, w, h, boxes, 32);
        talon_render_som(desk, w, h, boxes, n);
        uint8_t *png = NULL;
        size_t png_len = 0;
        if (talon_encode_png(desk, w, h, &png, &png_len) == 0) {
            FILE *f = fopen(export_png_path, "wb");
            if (f) {
                fwrite(png, 1, png_len, f);
                fclose(f);
            }
            talon_free_buf(png);
        }
    }
    free(desk);

    /* 2. 1x1 pixel */
    uint8_t px1[4] = { 12, 34, 56, 78 };
    check_png_roundtrip(px1, 1, 1, "1x1 PNG", 0.0);

    /* 3. Odd 73x59 alpha gradient */
    uint8_t *grad = (uint8_t *)malloc(73u * 59u * 4u);
    for (uint32_t y = 0; y < 59; ++y) {
        for (uint32_t x = 0; x < 73; ++x) {
            uint8_t *p = grad + ((size_t)y * 73u + x) * 4u;
            p[0] = (uint8_t)(x * 3);
            p[1] = (uint8_t)(y * 4);
            p[2] = (uint8_t)((x + y) * 2);
            p[3] = (uint8_t)(255 - x * 3);
        }
    }
    check_png_roundtrip(grad, 73, 59, "73x59 alpha gradient PNG", 1.5);
    free(grad);

    /* 4. Solid 256x256 (max RLE lengths) */
    uint8_t *solid = (uint8_t *)malloc(256u * 256u * 4u);
    fill_rect(solid, 256, 256, 0, 0, 256, 256, 99, 144, 211, 255);
    check_png_roundtrip(solid, 256, 256, "256x256 solid PNG", 50.0);
    free(solid);

    /* 5. High-entropy pseudorandom 128x128 */
    uint8_t *noise = (uint8_t *)malloc(128u * 128u * 4u);
    uint32_t rng = 0xDEADBEEFu;
    for (size_t i = 0; i < 128u * 128u * 4u; ++i) {
        rng = rng * 1664525u + 1013904223u;
        noise[i] = (uint8_t)(rng >> 24);
    }
    check_png_roundtrip(noise, 128, 128, "128x128 random noise PNG", 0.0);
    free(noise);

    /* 6. Malformed PNG rejection */
    uint8_t *valid_png = NULL;
    size_t valid_len = 0;
    CHECK(talon_encode_png(px1, 1, 1, &valid_png, &valid_len) == 0, "encode tiny valid PNG");
    if (valid_png) {
        uint8_t *out = NULL;
        uint32_t dw = 0, dh = 0;
        /* Truncated */
        CHECK(talon_decode_png(valid_png, valid_len - 5u, &out, &dw, &dh) != 0 && out == NULL,
              "reject truncated PNG");
        /* Bad signature */
        uint8_t *bad = (uint8_t *)malloc(valid_len);
        memcpy(bad, valid_png, valid_len);
        bad[0] ^= 0xFFu;
        CHECK(talon_decode_png(bad, valid_len, &out, &dw, &dh) != 0, "reject bad signature");
        /* Bad CRC in IHDR */
        memcpy(bad, valid_png, valid_len);
        bad[16] ^= 0x01u;
        CHECK(talon_decode_png(bad, valid_len, &out, &dw, &dh) != 0, "reject bad CRC");
        free(bad);
        talon_free_buf(valid_png);
    }

    printf("[PASS] test_png_codec\n");
}

static int verify_external_png_file(const char *png_path, const char *raw_rgba_path,
                                    uint32_t exp_w, uint32_t exp_h) {
    FILE *fp = fopen(png_path, "rb");
    if (!fp) return -1;
    fseek(fp, 0, SEEK_END);
    long flen = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (flen <= 0) { fclose(fp); return -1; }
    uint8_t *pbuf = (uint8_t *)malloc((size_t)flen);
    if (fread(pbuf, 1, (size_t)flen, fp) != (size_t)flen) {
        free(pbuf); fclose(fp); return -1;
    }
    fclose(fp);

    uint8_t *dec = NULL;
    uint32_t dw = 0, dh = 0;
    int rc = talon_decode_png(pbuf, (size_t)flen, &dec, &dw, &dh);
    free(pbuf);
    if (rc != 0 || !dec || dw != exp_w || dh != exp_h) {
        fprintf(stderr, "FAIL: external decode %s failed (rc=%d, got %ux%u, exp %ux%u)\n",
                png_path, rc, dw, dh, exp_w, exp_h);
        talon_free_buf(dec);
        return -1;
    }

    FILE *fr = fopen(raw_rgba_path, "rb");
    if (!fr) { talon_free_buf(dec); return -1; }
    size_t raw_len = (size_t)exp_w * (size_t)exp_h * 4u;
    uint8_t *ref = (uint8_t *)malloc(raw_len);
    size_t nread = fread(ref, 1, raw_len, fr);
    fclose(fr);
    int eq = (nread == raw_len && memcmp(dec, ref, raw_len) == 0);
    if (!eq) {
        fprintf(stderr, "FAIL: external pixel mismatch for %s\n", png_path);
    }
    free(ref);
    talon_free_buf(dec);
    return eq ? 0 : -1;
}

static void run_benchmarks(void) {
    const uint32_t w = 1280, h = 720;
    uint8_t *frame_a = make_synthetic_desktop(w, h);
    uint8_t *frame_b = (uint8_t *)malloc((size_t)w * h * 4u);
    uint8_t *som_buf = (uint8_t *)malloc((size_t)w * h * 4u);
    uint8_t *resized = (uint8_t *)malloc(640u * 360u * 4u);
    memcpy(frame_b, frame_a, (size_t)w * h * 4u);
    fill_rect(frame_b, w, h, 400, 300, 120, 48, 255, 80, 40, 255);

    /* Place 32x32 icon for template benchmark */
    uint8_t icon[32 * 32 * 4];
    draw_distinct_icon(icon, 32, 32, 0, 0, 32);
    for (uint32_t y = 0; y < 32; ++y) {
        memcpy(frame_a + ((size_t)(419u + y) * w + 731u) * 4u,
               icon + (size_t)y * 32u * 4u, 32u * 4u);
    }

    talon_box_t boxes[64];
    const int iters = 20;

    /* Warmup */
    volatile double sink = 0.0;
    sink += talon_frame_diff(frame_a, frame_b, w, h, 5).ssim;
    size_t nboxes = talon_detect_ui_boxes(frame_a, w, h, boxes, 64);

    double t0 = now_ms();
    for (int i = 0; i < iters; ++i) {
        talon_diff_t d = talon_frame_diff(frame_a, frame_b, w, h, 5);
        sink += d.ssim;
    }
    double diff_ms = (now_ms() - t0) / iters;

    t0 = now_ms();
    for (int i = 0; i < iters; ++i) {
        nboxes = talon_detect_ui_boxes(frame_a, w, h, boxes, 64);
    }
    double detect_ms = (now_ms() - t0) / iters;

    t0 = now_ms();
    for (int i = 0; i < iters; ++i) {
        memcpy(som_buf, frame_a, (size_t)w * h * 4u);
        talon_render_som(som_buf, w, h, boxes, nboxes);
    }
    double som_ms = (now_ms() - t0) / iters;

    /* Pure render_som time without memcpy */
    t0 = now_ms();
    for (int i = 0; i < iters; ++i) {
        talon_render_som(som_buf, w, h, boxes, nboxes);
    }
    double som_pure_ms = (now_ms() - t0) / iters;

    t0 = now_ms();
    for (int i = 0; i < iters; ++i) {
        talon_match_t m = talon_match_template(frame_a, w, h, icon, 32, 32, 0.95);
        sink += m.score;
    }
    double match_ms = (now_ms() - t0) / iters;

    t0 = now_ms();
    for (int i = 0; i < iters; ++i) {
        talon_resize_rgba(frame_a, w, h, resized, 640, 360);
    }
    double resize_ms = (now_ms() - t0) / iters;

    uint8_t *png = NULL;
    size_t png_len = 0;
    t0 = now_ms();
    for (int i = 0; i < iters; ++i) {
        talon_free_buf(png);
        talon_encode_png(som_buf, w, h, &png, &png_len);
    }
    double enc_ms = (now_ms() - t0) / iters;

    t0 = now_ms();
    for (int i = 0; i < iters; ++i) {
        uint8_t *dec = NULL;
        uint32_t dw = 0, dh = 0;
        talon_decode_png(png, png_len, &dec, &dw, &dh);
        talon_free_buf(dec);
    }
    double dec_ms = (now_ms() - t0) / iters;

    size_t raw_bytes = (size_t)w * (size_t)h * 4u;
    printf("\n=== TALON Vision 1280x720 Benchmarks (avg of %d runs) ===\n", iters);
    printf("  talon_frame_diff     : %6.2f ms\n", diff_ms);
    printf("  talon_detect_ui_boxes: %6.2f ms (%zu boxes)\n", detect_ms, nboxes);
    printf("  talon_render_som     : %6.2f ms (pure) / %6.2f ms (with frame copy)\n", som_pure_ms, som_ms);
    printf("  talon_match_template : %6.2f ms (32x32 icon)\n", match_ms);
    printf("  talon_resize_rgba    : %6.2f ms (1280x720 -> 640x360)\n", resize_ms);
    printf("  talon_encode_png     : %6.2f ms (%zu bytes vs %zu raw, %.1fx compression)\n",
           enc_ms, png_len, raw_bytes, (double)raw_bytes / (double)png_len);
    printf("  talon_decode_png     : %6.2f ms\n", dec_ms);
    (void)sink;

    talon_free_buf(png);
    free(resized);
    free(som_buf);
    free(frame_b);
    free(frame_a);
}

int main(int argc, char **argv) {
    if (argc == 6 && strcmp(argv[1], "--verify-png") == 0) {
        uint32_t ew = (uint32_t)strtoul(argv[4], NULL, 10);
        uint32_t eh = (uint32_t)strtoul(argv[5], NULL, 10);
        return verify_external_png_file(argv[2], argv[3], ew, eh) == 0 ? 0 : 1;
    }

    const char *export_path = NULL;
    if (argc == 3 && strcmp(argv[1], "--export-som") == 0) {
        export_path = argv[2];
    }

    test_frame_diff();
    test_detect_ui_boxes();
    test_render_som();
    test_match_template();
    test_resize_rgba();
    test_png_codec(export_path);

    if (g_failures > 0) {
        fprintf(stderr, "\nFAILED: %d check(s) failed!\n", g_failures);
        return 1;
    }

    run_benchmarks();
    printf("\nALL TESTS PASSED (0 failures)\n");
    return 0;
}
