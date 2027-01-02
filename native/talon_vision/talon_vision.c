#include "talon_vision.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Section 0: Pure-C11 Zero-libm Math, Integer, and Safety Helpers
 * ========================================================================= */

static double fast_sqrt(double x) {
    if (!(x > 0.0)) {
        return 0.0;
    }
    uint64_t bits = 0;
    memcpy(&bits, &x, sizeof(bits));
    if ((bits & UINT64_C(0x7FF0000000000000)) == UINT64_C(0x7FF0000000000000)) {
        return x;
    }
    double scale = 1.0;
    if ((bits & UINT64_C(0x7FF0000000000000)) == 0) {
        x *= 18014398509481984.0; /* 2^54 */
        scale = 7.450580596923828125e-9; /* 2^-27 */
        memcpy(&bits, &x, sizeof(bits));
    }
    uint64_t guess_bits = (bits >> 1) + UINT64_C(0x1FF8000000000000);
    double g = 0.0;
    memcpy(&g, &guess_bits, sizeof(g));
    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);
    return g * scale;
}

static inline int32_t abs_i32(int32_t v) {
    if (v == INT32_MIN) {
        return INT32_MAX;
    }
    return (v < 0) ? -v : v;
}

static inline int32_t min_i32(int32_t a, int32_t b) {
    return (a < b) ? a : b;
}

static inline int32_t max_i32(int32_t a, int32_t b) {
    return (a > b) ? a : b;
}

static inline uint8_t clamp_u8_i32(int32_t v) {
    if (v < 0) return 0u;
    if (v > 255) return 255u;
    return (uint8_t)v;
}

static inline uint8_t rgba_luma(uint8_t r, uint8_t g, uint8_t b) {
    return (uint8_t)((77u * (uint32_t)r + 150u * (uint32_t)g + 29u * (uint32_t)b + 128u) >> 8);
}

#define TALON_MAX_IMAGE_DIM    16384u
#define TALON_MAX_IMAGE_PIXELS 67108864ULL /* 64M pixels (~256 MiB RGBA max) */

static inline int checked_mul_size(size_t a, size_t b, size_t *out) {
    if (a != 0u && b > SIZE_MAX / a) {
        return 0;
    }
    *out = a * b;
    return 1;
}

static inline int dims_valid(uint32_t w, uint32_t h) {
    if (w == 0 || h == 0 || w > TALON_MAX_IMAGE_DIM || h > TALON_MAX_IMAGE_DIM) {
        return 0;
    }
    uint64_t pixels = (uint64_t)w * (uint64_t)h;
    if (pixels > TALON_MAX_IMAGE_PIXELS || pixels > (uint64_t)(SIZE_MAX / 8u)) {
        return 0;
    }
    return 1;
}

/* =========================================================================
 * Section 1: Frame Diff & 8x8 Tile SSIM Engine (talon_frame_diff)
 * ========================================================================= */

typedef struct {
    uint32_t sa;
    uint32_t sb;
    uint32_t saa;
    uint32_t sbb;
    uint32_t sab;
} ssim_tile_acc_t;

talon_diff_t talon_frame_diff(const uint8_t *a_rgba, const uint8_t *b_rgba,
                              uint32_t w, uint32_t h, uint8_t pixel_thresh) {
    talon_diff_t res;
    memset(&res, 0, sizeof(res));

    if (!a_rgba || !b_rgba || !dims_valid(w, h)) {
        return res;
    }

    const uint32_t num_tx = (w + 7u) >> 3;
    ssim_tile_acc_t stack_tiles[1024];
    ssim_tile_acc_t *tiles = stack_tiles;
    if (num_tx > 1024u) {
        tiles = (ssim_tile_acc_t *)malloc((size_t)num_tx * sizeof(ssim_tile_acc_t));
        if (!tiles) {
            return res;
        }
    }

    const double c1 = 6.5025;   /* (0.01 * 255)^2 */
    const double c2 = 58.5225;  /* (0.03 * 255)^2 */

    uint64_t sum_abs_diff = 0;
    uint64_t changed_count = 0;
    int32_t min_x = (int32_t)w;
    int32_t min_y = (int32_t)h;
    int32_t max_x = -1;
    int32_t max_y = -1;
    double ssim_weighted_sum = 0.0;

    const int thresh = (int)pixel_thresh;
    const size_t row_bytes = (size_t)w * 4u;

    for (uint32_t y0 = 0; y0 < h; y0 += 8u) {
        const uint32_t y_end = (y0 + 8u < h) ? (y0 + 8u) : h;
        const uint32_t th = y_end - y0;
        memset(tiles, 0, (size_t)num_tx * sizeof(ssim_tile_acc_t));

        for (uint32_t y = y0; y < y_end; ++y) {
            const uint8_t *pa = a_rgba + (size_t)y * row_bytes;
            const uint8_t *pb = b_rgba + (size_t)y * row_bytes;
            const int32_t iy = (int32_t)y;

            for (uint32_t tx = 0; tx < num_tx; ++tx) {
                const uint32_t x0 = tx << 3;
                const uint32_t x_end = (x0 + 8u <= w) ? (x0 + 8u) : w;
                uint32_t sa = 0, sb = 0, saa = 0, sbb = 0, sab = 0;

                for (uint32_t x = x0; x < x_end; ++x) {
                    const uint8_t ar = pa[0], ag = pa[1], ab = pa[2];
                    const uint8_t br = pb[0], bg = pb[1], bb = pb[2];
                    pa += 4;
                    pb += 4;

                    if (ar == br && ag == bg && ab == bb) {
                        const uint32_t la = (77u * (uint32_t)ar + 150u * (uint32_t)ag + 29u * (uint32_t)ab + 128u) >> 8;
                        const uint32_t la2 = la * la;
                        sa  += la;
                        sb  += la;
                        saa += la2;
                        sbb += la2;
                        sab += la2;
                    } else {
                        int dr = (int)ar - (int)br; if (dr < 0) dr = -dr;
                        int dg = (int)ag - (int)bg; if (dg < 0) dg = -dg;
                        int db = (int)ab - (int)bb; if (db < 0) db = -db;

                        sum_abs_diff += (uint64_t)(dr + dg + db);

                        if (dr > thresh || dg > thresh || db > thresh) {
                            changed_count++;
                            int32_t ix = (int32_t)x;
                            if (ix < min_x) min_x = ix;
                            if (ix > max_x) max_x = ix;
                            if (iy < min_y) min_y = iy;
                            if (iy > max_y) max_y = iy;
                        }

                        const uint32_t la = (77u * (uint32_t)ar + 150u * (uint32_t)ag + 29u * (uint32_t)ab + 128u) >> 8;
                        const uint32_t lb = (77u * (uint32_t)br + 150u * (uint32_t)bg + 29u * (uint32_t)bb + 128u) >> 8;
                        sa  += la;
                        sb  += lb;
                        saa += la * la;
                        sbb += lb * lb;
                        sab += la * lb;
                    }
                }

                ssim_tile_acc_t *t = &tiles[tx];
                t->sa  += sa;
                t->sb  += sb;
                t->saa += saa;
                t->sbb += sbb;
                t->sab += sab;
            }
        }

        for (uint32_t tx = 0; tx < num_tx; ++tx) {
            const uint32_t x0 = tx << 3;
            const uint32_t tw = (x0 + 8u <= w) ? 8u : (w - x0);
            const uint32_t n = tw * th;
            const double inv_n = 1.0 / (double)n;
            const ssim_tile_acc_t *t = &tiles[tx];

            const double mu_a = (double)t->sa * inv_n;
            const double mu_b = (double)t->sb * inv_n;
            double var_a = (double)t->saa * inv_n - mu_a * mu_a;
            double var_b = (double)t->sbb * inv_n - mu_b * mu_b;
            if (var_a < 0.0) var_a = 0.0;
            if (var_b < 0.0) var_b = 0.0;
            const double cov_ab = (double)t->sab * inv_n - mu_a * mu_b;

            const double num = (2.0 * mu_a * mu_b + c1) * (2.0 * cov_ab + c2);
            const double den = (mu_a * mu_a + mu_b * mu_b + c1) * (var_a + var_b + c2);
            const double tile_ssim = (den > 0.0) ? (num / den) : 1.0;
            ssim_weighted_sum += tile_ssim * (double)n;
        }
    }

    if (tiles != stack_tiles) {
        free(tiles);
    }

    const double total_pixels = (double)((uint64_t)w * (uint64_t)h);
    res.mad = (double)sum_abs_diff / (3.0 * total_pixels);
    res.changed_ratio = (double)changed_count / total_pixels;
    if (sum_abs_diff == 0) {
        res.ssim = 1.0;
    } else {
        double s = ssim_weighted_sum / total_pixels;
        if (s > 1.0) s = 1.0;
        if (s < -1.0) s = -1.0;
        res.ssim = s;
    }

    if (changed_count > 0) {
        res.diff_x = min_x;
        res.diff_y = min_y;
        res.diff_w = max_x - min_x + 1;
        res.diff_h = max_y - min_y + 1;
    }

    return res;
}

/* =========================================================================
 * Section 2: UI Element Grounding (talon_detect_ui_boxes)
 * ========================================================================= */

typedef struct {
    uint32_t parent;
    int32_t  min_x;
    int32_t  min_y;
    int32_t  max_x;
    int32_t  max_y;
    uint32_t edge_count;
    uint32_t dilated_count;
    uint64_t grad_sum;
} cc_node_t;

typedef struct {
    int32_t  x;
    int32_t  y;
    int32_t  w;
    int32_t  h;
    uint32_t edge_count;
    uint64_t grad_sum;
    float    score;
    uint32_t kind;
    int      alive;
} ui_cand_t;

static inline uint32_t cc_find(cc_node_t *nodes, uint32_t i) {
    while (nodes[i].parent != i) {
        nodes[i].parent = nodes[nodes[i].parent].parent;
        i = nodes[i].parent;
    }
    return i;
}

static inline uint32_t cc_union(cc_node_t *nodes, uint32_t a, uint32_t b) {
    uint32_t ra = cc_find(nodes, a);
    uint32_t rb = cc_find(nodes, b);
    if (ra == rb) {
        return ra;
    }
    if (ra > rb) {
        uint32_t t = ra;
        ra = rb;
        rb = t;
    }
    nodes[rb].parent = ra;
    if (nodes[rb].min_x < nodes[ra].min_x) nodes[ra].min_x = nodes[rb].min_x;
    if (nodes[rb].min_y < nodes[ra].min_y) nodes[ra].min_y = nodes[rb].min_y;
    if (nodes[rb].max_x > nodes[ra].max_x) nodes[ra].max_x = nodes[rb].max_x;
    if (nodes[rb].max_y > nodes[ra].max_y) nodes[ra].max_y = nodes[rb].max_y;
    nodes[ra].edge_count += nodes[rb].edge_count;
    nodes[ra].dilated_count += nodes[rb].dilated_count;
    nodes[ra].grad_sum += nodes[rb].grad_sum;
    return ra;
}

static int cmp_cand_area_desc(const void *pa, const void *pb) {
    const ui_cand_t *a = (const ui_cand_t *)pa;
    const ui_cand_t *b = (const ui_cand_t *)pb;
    int64_t aa = (int64_t)a->w * (int64_t)a->h;
    int64_t ab = (int64_t)b->w * (int64_t)b->h;
    if (aa != ab) return (aa > ab) ? -1 : 1;
    if (a->edge_count != b->edge_count) return (a->edge_count > b->edge_count) ? -1 : 1;
    if (a->y != b->y) return (a->y < b->y) ? -1 : 1;
    if (a->x != b->x) return (a->x < b->x) ? -1 : 1;
    return 0;
}

static int cmp_cand_score_desc(const void *pa, const void *pb) {
    const ui_cand_t *a = (const ui_cand_t *)pa;
    const ui_cand_t *b = (const ui_cand_t *)pb;
    if (a->score != b->score) return (a->score > b->score) ? -1 : 1;
    if (a->y != b->y) return (a->y < b->y) ? -1 : 1;
    if (a->x != b->x) return (a->x < b->x) ? -1 : 1;
    return 0;
}

static int cmp_box_reading_order(const void *pa, const void *pb) {
    const talon_box_t *a = (const talon_box_t *)pa;
    const talon_box_t *b = (const talon_box_t *)pb;
    int32_t band_a = a->y / 12;
    int32_t band_b = b->y / 12;
    if (band_a != band_b) return (band_a < band_b) ? -1 : 1;
    if (a->x != b->x) return (a->x < b->x) ? -1 : 1;
    if (a->y != b->y) return (a->y < b->y) ? -1 : 1;
    if (a->w != b->w) return (a->w < b->w) ? -1 : 1;
    if (a->h != b->h) return (a->h < b->h) ? -1 : 1;
    return 0;
}

static int64_t box_inter_area(const ui_cand_t *a, const ui_cand_t *b) {
    int32_t x0 = max_i32(a->x, b->x);
    int32_t y0 = max_i32(a->y, b->y);
    int32_t x1 = min_i32(a->x + a->w, b->x + b->w);
    int32_t y1 = min_i32(a->y + a->h, b->y + b->h);
    if (x1 <= x0 || y1 <= y0) return 0;
    return (int64_t)(x1 - x0) * (int64_t)(y1 - y0);
}

static void classify_ui_cand(ui_cand_t *c, const uint8_t *luma, const uint8_t *edge,
                             uint32_t w, uint32_t h) {
    const int32_t bx = c->x;
    const int32_t by = c->y;
    const int32_t bw = c->w;
    const int32_t bh = c->h;
    const int32_t x1 = bx + bw - 1;
    const int32_t y1 = by + bh - 1;

    uint32_t top_hits = 0, bot_hits = 0, left_hits = 0, right_hits = 0;

    for (int32_t x = bx; x <= x1; ++x) {
        int hit_t = 0;
        for (int32_t dy = -1; dy <= 1; ++dy) {
            int32_t yy = by + dy;
            if (yy >= 0 && yy < (int32_t)h && edge[(size_t)yy * w + (size_t)x] != 0) {
                hit_t = 1;
                break;
            }
        }
        top_hits += (uint32_t)hit_t;

        int hit_b = 0;
        for (int32_t dy = -1; dy <= 1; ++dy) {
            int32_t yy = y1 + dy;
            if (yy >= 0 && yy < (int32_t)h && edge[(size_t)yy * w + (size_t)x] != 0) {
                hit_b = 1;
                break;
            }
        }
        bot_hits += (uint32_t)hit_b;
    }

    for (int32_t y = by; y <= y1; ++y) {
        int hit_l = 0;
        for (int32_t dx = -1; dx <= 1; ++dx) {
            int32_t xx = bx + dx;
            if (xx >= 0 && xx < (int32_t)w && edge[(size_t)y * w + (size_t)xx] != 0) {
                hit_l = 1;
                break;
            }
        }
        left_hits += (uint32_t)hit_l;

        int hit_r = 0;
        for (int32_t dx = -1; dx <= 1; ++dx) {
            int32_t xx = x1 + dx;
            if (xx >= 0 && xx < (int32_t)w && edge[(size_t)y * w + (size_t)xx] != 0) {
                hit_r = 1;
                break;
            }
        }
        right_hits += (uint32_t)hit_r;
    }

    float top_r = (float)top_hits / (float)bw;
    float bot_r = (float)bot_hits / (float)bw;
    float left_r = (float)left_hits / (float)bh;
    float right_r = (float)right_hits / (float)bh;
    float border_ratio = (float)(top_hits + bot_hits + left_hits + right_hits) /
                         (float)(2 * (bw + bh));

    int sides_present = (top_r >= 0.55f) + (bot_r >= 0.55f) +
                        (left_r >= 0.55f) + (right_r >= 0.55f);

    /* Sample interior edge density and rim-vs-interior luma difference */
    uint32_t inner_edges = 0;
    uint32_t inner_samples = 0;
    uint64_t inner_luma_sum = 0;
    int32_t ix0 = bx + 4;
    int32_t iy0 = by + 4;
    int32_t ix1 = x1 - 4;
    int32_t iy1 = y1 - 4;
    if (ix1 >= ix0 && iy1 >= iy0) {
        int32_t step_x = (ix1 - ix0 > 48) ? ((ix1 - ix0) / 24) : 1;
        int32_t step_y = (iy1 - iy0 > 48) ? ((iy1 - iy0) / 24) : 1;
        for (int32_t y = iy0; y <= iy1; y += step_y) {
            const uint8_t *erow = edge + (size_t)y * w;
            const uint8_t *lrow = luma + (size_t)y * w;
            for (int32_t x = ix0; x <= ix1; x += step_x) {
                if (erow[x] != 0) inner_edges++;
                inner_luma_sum += lrow[x];
                inner_samples++;
            }
        }
    }

    float inner_edge_ratio = (inner_samples > 0)
        ? ((float)inner_edges / (float)inner_samples) : 0.0f;
    float inner_mean_luma = (inner_samples > 0)
        ? ((float)inner_luma_sum / (float)inner_samples) : 128.0f;

    /* Measure rim pixel luma along top & bottom edges */
    uint64_t rim_luma_sum = 0;
    uint32_t rim_samples = 0;
    int32_t rim_step = (bw > 32) ? (bw / 16) : 1;
    for (int32_t x = bx; x <= x1; x += rim_step) {
        rim_luma_sum += luma[(size_t)by * w + (size_t)x];
        rim_luma_sum += luma[(size_t)y1 * w + (size_t)x];
        rim_samples += 2u;
    }
    float rim_mean_luma = (rim_samples > 0)
        ? ((float)rim_luma_sum / (float)rim_samples) : inner_mean_luma;
    float rim_diff = rim_mean_luma - inner_mean_luma;
    if (rim_diff < 0.0f) rim_diff = -rim_diff;
    int has_frame_border = (rim_diff >= 18.0f);

    const float aspect = (float)bw / (float)bh;
    const int64_t area = (int64_t)bw * (int64_t)bh;

    uint32_t kind = 0u;
    if (bw >= 120 && bh >= 80 && area >= 14000) {
        kind = 3u; /* panel */
    } else if (bw <= 72 && bh <= 72 && aspect >= 0.65f && aspect <= 1.55f) {
        kind = 4u; /* icon */
    } else if ((sides_present < 3 && border_ratio < 0.52f && bh <= 40 && aspect >= 1.6f) ||
               (bh <= 18 && aspect >= 2.2f && sides_present < 4)) {
        kind = 5u; /* text_line */
    } else if (sides_present >= 3 && bh >= 18 && bh <= 58 && bw >= 120 &&
               (aspect >= 4.2f || (aspect >= 3.2f && has_frame_border && inner_edge_ratio < 0.20f))) {
        kind = 2u; /* input */
    } else if (sides_present >= 3 && bh >= 16 && bh <= 78 && bw >= 32 &&
               aspect >= 1.1f && aspect <= 5.8f) {
        kind = 1u; /* button */
    } else if (bh <= 38 && aspect >= 1.8f) {
        kind = 5u; /* text_line */
    } else if (bw >= 90 && bh >= 75) {
        kind = 3u; /* panel */
    } else {
        kind = 0u; /* unknown */
    }

    float avg_grad = (c->edge_count > 0)
        ? ((float)c->grad_sum / (float)c->edge_count) : 0.0f;
    float norm_grad = avg_grad / 100.0f;
    if (norm_grad > 1.0f) norm_grad = 1.0f;
    float struct_score = (kind == 5u) ? (0.5f + 0.5f * norm_grad) : border_ratio;
    if (struct_score > 1.0f) struct_score = 1.0f;
    float score = 0.30f + 0.35f * norm_grad + 0.35f * struct_score;
    if (score < 0.10f) score = 0.10f;
    if (score > 1.0f) score = 1.0f;

    c->kind = kind;
    c->score = score;
}

size_t talon_detect_ui_boxes(const uint8_t *rgba, uint32_t w, uint32_t h,
                             talon_box_t *out_boxes, size_t max_boxes) {
    if (!rgba || !out_boxes || max_boxes == 0 || !dims_valid(w, h) || w < 12u || h < 10u) {
        return 0;
    }

    const size_t npix = (size_t)w * (size_t)h;
    uint8_t *buf = (uint8_t *)malloc(npix * 4u);
    if (!buf) {
        return 0;
    }
    uint8_t *luma    = buf;
    uint8_t *edge    = buf + npix;
    uint8_t *tmp     = buf + npix * 2u;
    uint8_t *dilated = buf + npix * 3u;

    /* Step 1: RGBA -> Luma */
    const uint8_t *src = rgba;
    for (size_t i = 0; i < npix; ++i) {
        luma[i] = rgba_luma(src[0], src[1], src[2]);
        src += 4;
    }

    /* Step 2: Sobel |Gx| + |Gy| (scaled >> 2 to fit uint8 without early clipping) */
    memset(tmp, 0, (size_t)w);
    memset(tmp + (size_t)(h - 1u) * w, 0, (size_t)w);
    uint64_t grad_total = 0;

    for (uint32_t y = 1u; y < h - 1u; ++y) {
        const uint8_t *r0 = luma + (size_t)(y - 1u) * w;
        const uint8_t *r1 = luma + (size_t)y * w;
        const uint8_t *r2 = luma + (size_t)(y + 1u) * w;
        uint8_t *out_g = tmp + (size_t)y * w;
        out_g[0] = 0;
        out_g[w - 1u] = 0;

        for (uint32_t x = 1u; x < w - 1u; ++x) {
            int gx = -(int)r0[x - 1u] + (int)r0[x + 1u]
                     - 2 * (int)r1[x - 1u] + 2 * (int)r1[x + 1u]
                     - (int)r2[x - 1u] + (int)r2[x + 1u];
            int gy = -(int)r0[x - 1u] - 2 * (int)r0[x] - (int)r0[x + 1u]
                     + (int)r2[x - 1u] + 2 * (int)r2[x] + (int)r2[x + 1u];
            if (gx < 0) gx = -gx;
            if (gy < 0) gy = -gy;
            uint32_t mag_s = (uint32_t)(gx + gy) >> 2;
            if (mag_s > 255u) mag_s = 255u;
            out_g[x] = (uint8_t)mag_s;
            grad_total += mag_s;
        }
    }

    const uint64_t interior_px = (uint64_t)(w - 2u) * (uint64_t)(h - 2u);
    uint32_t avg_grad = (interior_px > 0) ? (uint32_t)(grad_total / interior_px) : 0u;
    uint32_t thresh = (avg_grad * 9u) / 5u; /* 1.8x mean gradient */
    if (thresh < 16u) thresh = 16u;         /* Sobel |Gx|+|Gy| >= 64 */
    if (thresh > 36u) thresh = 36u;         /* Sobel |Gx|+|Gy| <= 144 */

    for (size_t i = 0; i < npix; ++i) {
        edge[i] = (tmp[i] >= (uint8_t)thresh) ? tmp[i] : 0u;
    }

    /* Step 3: Fast Separable Morphological Dilation (rx = 3, ry = 2) */
    for (uint32_t y = 0; y < h; ++y) {
        const uint8_t *er = edge + (size_t)y * w;
        uint8_t *tr = tmp + (size_t)y * w;
        for (uint32_t x = 0; x < 3u; ++x) {
            uint8_t v = 0;
            uint32_t xe = (x + 3u < w) ? (x + 3u) : (w - 1u);
            for (uint32_t k = 0; k <= xe; ++k) v |= er[k];
            tr[x] = v;
        }
        for (uint32_t x = 3u; x < w - 3u; ++x) {
            tr[x] = (uint8_t)(er[x - 3u] | er[x - 2u] | er[x - 1u] | er[x] |
                              er[x + 1u] | er[x + 2u] | er[x + 3u]);
        }
        for (uint32_t x = w - 3u; x < w; ++x) {
            uint8_t v = 0;
            uint32_t xs = (x >= 3u) ? (x - 3u) : 0u;
            for (uint32_t k = xs; k < w; ++k) v |= er[k];
            tr[x] = v;
        }
    }

    for (uint32_t y = 0; y < h; ++y) {
        const uint32_t ym2 = (y >= 2u) ? (y - 2u) : 0u;
        const uint32_t ym1 = (y >= 1u) ? (y - 1u) : 0u;
        const uint32_t yp1 = (y + 1u < h) ? (y + 1u) : (h - 1u);
        const uint32_t yp2 = (y + 2u < h) ? (y + 2u) : (h - 1u);
        const uint8_t *r0 = tmp + (size_t)ym2 * w;
        const uint8_t *r1 = tmp + (size_t)ym1 * w;
        const uint8_t *r2 = tmp + (size_t)y * w;
        const uint8_t *r3 = tmp + (size_t)yp1 * w;
        const uint8_t *r4 = tmp + (size_t)yp2 * w;
        uint8_t *dr = dilated + (size_t)y * w;
        for (uint32_t x = 0; x < w; ++x) {
            dr[x] = (uint8_t)(r0[x] | r1[x] | r2[x] | r3[x] | r4[x]);
        }
    }

    /* Step 4: 1-Pass Streaming Union-Find Connected Components */
    uint32_t *row_buf = (uint32_t *)calloc((size_t)w * 2u, sizeof(uint32_t));
    size_t node_cap = 4096u;
    size_t node_cnt = 1u; /* index 0 is unused background */
    cc_node_t *nodes = (cc_node_t *)malloc(node_cap * sizeof(cc_node_t));
    if (!row_buf || !nodes) {
        free(row_buf);
        free(nodes);
        free(buf);
        return 0;
    }

    uint32_t *prev_row = row_buf;
    uint32_t *curr_row = row_buf + w;
    int oom = 0;

    for (uint32_t y = 0; y < h && !oom; ++y) {
        const uint8_t *drow = dilated + (size_t)y * w;
        const uint8_t *erow = edge + (size_t)y * w;

        for (uint32_t x = 0; x < w; ++x) {
            if (drow[x] == 0) {
                curr_row[x] = 0;
                continue;
            }
            uint32_t top = prev_row[x];
            uint32_t left = (x > 0) ? curr_row[x - 1u] : 0u;
            uint32_t lbl = 0u;

            if (top == 0 && left == 0) {
                if (node_cnt >= node_cap) {
                    if (node_cap >= 262144u) {
                        curr_row[x] = 0;
                        continue;
                    }
                    size_t new_cap = node_cap * 2u;
                    cc_node_t *nn = (cc_node_t *)realloc(nodes, new_cap * sizeof(cc_node_t));
                    if (!nn) {
                        oom = 1;
                        break;
                    }
                    nodes = nn;
                    node_cap = new_cap;
                }
                lbl = (uint32_t)node_cnt++;
                nodes[lbl].parent = lbl;
                nodes[lbl].min_x = INT32_MAX;
                nodes[lbl].min_y = INT32_MAX;
                nodes[lbl].max_x = -1;
                nodes[lbl].max_y = -1;
                nodes[lbl].edge_count = 0;
                nodes[lbl].dilated_count = 0;
                nodes[lbl].grad_sum = 0;
            } else if (top != 0 && left == 0) {
                lbl = cc_find(nodes, top);
            } else if (top == 0 && left != 0) {
                lbl = cc_find(nodes, left);
            } else {
                lbl = cc_union(nodes, top, left);
            }

            curr_row[x] = lbl;
            cc_node_t *nd = &nodes[lbl];
            nd->dilated_count++;
            uint8_t ev = erow[x];
            if (ev != 0) {
                int32_t ix = (int32_t)x;
                int32_t iy = (int32_t)y;
                if (ix < nd->min_x) nd->min_x = ix;
                if (ix > nd->max_x) nd->max_x = ix;
                if (iy < nd->min_y) nd->min_y = iy;
                if (iy > nd->max_y) nd->max_y = iy;
                nd->edge_count++;
                nd->grad_sum += ev;
            }
        }

        uint32_t *swap = prev_row;
        prev_row = curr_row;
        curr_row = swap;
    }

    free(row_buf);
    if (oom) {
        free(nodes);
        free(buf);
        return 0;
    }

    /* Step 5: Filter valid components & compensate 1px Sobel halo */
    const double max_area = 0.92 * (double)((uint64_t)w * (uint64_t)h);
    size_t cand_cap = 256u;
    size_t cand_cnt = 0u;
    ui_cand_t *cands = (ui_cand_t *)malloc(cand_cap * sizeof(ui_cand_t));
    if (!cands) {
        free(nodes);
        free(buf);
        return 0;
    }

    for (size_t i = 1u; i < node_cnt; ++i) {
        if (nodes[i].parent != (uint32_t)i || nodes[i].edge_count < 16u || nodes[i].max_x < nodes[i].min_x) {
            continue;
        }
        int32_t x0 = nodes[i].min_x;
        int32_t y0 = nodes[i].min_y;
        int32_t x1 = nodes[i].max_x;
        int32_t y1 = nodes[i].max_y;

        /* Compensate 1px symmetric Sobel stencil halo */
        if (x1 - x0 >= 4) { x0 += 1; x1 -= 1; }
        if (y1 - y0 >= 4) { y0 += 1; y1 -= 1; }
        int32_t bw = x1 - x0 + 1;
        int32_t bh = y1 - y0 + 1;

        if (bw < 12 || bh < 10) continue;
        if ((double)((int64_t)bw * (int64_t)bh) > max_area) continue;

        if (cand_cnt >= cand_cap) {
            size_t new_cap = cand_cap * 2u;
            ui_cand_t *nc = (ui_cand_t *)realloc(cands, new_cap * sizeof(ui_cand_t));
            if (!nc) break;
            cands = nc;
            cand_cap = new_cap;
        }
        cands[cand_cnt].x = x0;
        cands[cand_cnt].y = y0;
        cands[cand_cnt].w = bw;
        cands[cand_cnt].h = bh;
        cands[cand_cnt].edge_count = nodes[i].edge_count;
        cands[cand_cnt].grad_sum = nodes[i].grad_sum;
        cands[cand_cnt].score = 0.5f;
        cands[cand_cnt].kind = 0u;
        cands[cand_cnt].alive = 1;
        cand_cnt++;
    }

    free(nodes);

    if (cand_cnt == 0) {
        free(cands);
        free(buf);
        return 0;
    }

    /* Sort by area desc and cap at 1024 to bound pairwise merge cost */
    qsort(cands, cand_cnt, sizeof(ui_cand_t), cmp_cand_area_desc);
    if (cand_cnt > 1024u) {
        cand_cnt = 1024u;
    }

    /* Step 6: Merge heavily overlapping duplicates (IoU >= 0.45) */
    int changed = 1;
    for (int iter = 0; iter < 4 && changed; ++iter) {
        changed = 0;
        for (size_t i = 0; i < cand_cnt; ++i) {
            if (!cands[i].alive) continue;
            for (size_t j = i + 1u; j < cand_cnt; ++j) {
                if (!cands[j].alive) continue;
                int64_t inter = box_inter_area(&cands[i], &cands[j]);
                if (inter == 0) continue;
                int64_t ai = (int64_t)cands[i].w * (int64_t)cands[i].h;
                int64_t aj = (int64_t)cands[j].w * (int64_t)cands[j].h;
                int64_t uni = ai + aj - inter;
                double iou = (uni > 0) ? ((double)inter / (double)uni) : 0.0;
                if (iou >= 0.45) {
                    int32_t ux0 = min_i32(cands[i].x, cands[j].x);
                    int32_t uy0 = min_i32(cands[i].y, cands[j].y);
                    int32_t ux1 = max_i32(cands[i].x + cands[i].w, cands[j].x + cands[j].w);
                    int32_t uy1 = max_i32(cands[i].y + cands[i].h, cands[j].y + cands[j].h);
                    int32_t uw = ux1 - ux0;
                    int32_t uh = uy1 - uy0;
                    if ((double)((int64_t)uw * (int64_t)uh) <= max_area) {
                        cands[i].x = ux0;
                        cands[i].y = uy0;
                        cands[i].w = uw;
                        cands[i].h = uh;
                        cands[i].edge_count += cands[j].edge_count;
                        cands[i].grad_sum += cands[j].grad_sum;
                        cands[j].alive = 0;
                        changed = 1;
                    }
                }
            }
        }
    }

    /* Compact alive candidates and re-sort by area desc */
    size_t alive_cnt = 0;
    for (size_t i = 0; i < cand_cnt; ++i) {
        if (cands[i].alive) {
            cands[alive_cnt++] = cands[i];
        }
    }
    qsort(cands, alive_cnt, sizeof(ui_cand_t), cmp_cand_area_desc);

    /* Step 7: Deduplicate nested inner borders / inner labels inside non-panel widgets */
    for (size_t i = 0; i < alive_cnt; ++i) {
        if (!cands[i].alive) continue;
        int64_t ai = (int64_t)cands[i].w * (int64_t)cands[i].h;
        int is_compact_widget = (cands[i].h <= 72 && cands[i].w <= 420) ||
                                (cands[i].w <= 80 && cands[i].h <= 80);

        /* First count contained children */
        uint32_t nested_children = 0;
        for (size_t j = i + 1u; j < alive_cnt; ++j) {
            if (!cands[j].alive) continue;
            int64_t inter = box_inter_area(&cands[i], &cands[j]);
            int64_t aj = (int64_t)cands[j].w * (int64_t)cands[j].h;
            if (aj > 0 && (double)inter / (double)aj >= 0.88) {
                nested_children++;
            }
        }

        for (size_t j = i + 1u; j < alive_cnt; ++j) {
            if (!cands[j].alive) continue;
            int64_t inter = box_inter_area(&cands[i], &cands[j]);
            int64_t aj = (int64_t)cands[j].w * (int64_t)cands[j].h;
            if (aj == 0 || (double)inter / (double)aj < 0.88) continue;

            double area_ratio = (double)aj / (double)ai;
            if (area_ratio >= 0.62) {
                /* Inner bevel or duplicate inner border of the exact same widget */
                cands[i].edge_count += cands[j].edge_count;
                cands[i].grad_sum += cands[j].grad_sum;
                cands[j].alive = 0;
            } else if (is_compact_widget && nested_children <= 3u) {
                /* Label/glyph nested inside a button, input field, or icon */
                cands[i].edge_count += cands[j].edge_count;
                cands[i].grad_sum += cands[j].grad_sum;
                cands[j].alive = 0;
            }
        }
    }

    /* Step 8: Classify & score surviving candidates */
    size_t final_cnt = 0;
    for (size_t i = 0; i < alive_cnt; ++i) {
        if (!cands[i].alive) continue;
        classify_ui_cand(&cands[i], luma, edge, w, h);
        cands[final_cnt++] = cands[i];
    }

    /* Keep top max_boxes by score if exceeded */
    if (final_cnt > max_boxes) {
        qsort(cands, final_cnt, sizeof(ui_cand_t), cmp_cand_score_desc);
        final_cnt = max_boxes;
    }

    for (size_t i = 0; i < final_cnt; ++i) {
        out_boxes[i].id = 0u;
        out_boxes[i].x = cands[i].x;
        out_boxes[i].y = cands[i].y;
        out_boxes[i].w = cands[i].w;
        out_boxes[i].h = cands[i].h;
        out_boxes[i].score = cands[i].score;
        out_boxes[i].kind = cands[i].kind;
    }

    /* Sort top-to-bottom, left-to-right and assign 1-based IDs */
    qsort(out_boxes, final_cnt, sizeof(talon_box_t), cmp_box_reading_order);
    for (size_t i = 0; i < final_cnt; ++i) {
        out_boxes[i].id = (uint32_t)(i + 1u);
    }

    free(cands);
    free(buf);
    return final_cnt;
}

/* =========================================================================
 * Section 3: Crisp Set-of-Mark Visual Overlay Renderer (talon_render_som)
 * ========================================================================= */

/* Embedded 5x7 pixel bitmap font for ASCII digits '0'-'9' (MSB bit 4 = left) */
static const uint8_t FONT_5X7_DIGITS[10][7] = {
    { 0x0Eu, 0x11u, 0x13u, 0x15u, 0x19u, 0x11u, 0x0Eu }, /* 0 */
    { 0x04u, 0x0Cu, 0x04u, 0x04u, 0x04u, 0x04u, 0x0Eu }, /* 1 */
    { 0x0Eu, 0x11u, 0x01u, 0x02u, 0x04u, 0x08u, 0x1Fu }, /* 2 */
    { 0x1Fu, 0x02u, 0x04u, 0x02u, 0x01u, 0x11u, 0x0Eu }, /* 3 */
    { 0x02u, 0x06u, 0x0Au, 0x12u, 0x1Fu, 0x02u, 0x02u }, /* 4 */
    { 0x1Fu, 0x10u, 0x1Eu, 0x01u, 0x01u, 0x11u, 0x0Eu }, /* 5 */
    { 0x06u, 0x08u, 0x10u, 0x1Eu, 0x11u, 0x11u, 0x0Eu }, /* 6 */
    { 0x1Fu, 0x01u, 0x02u, 0x04u, 0x08u, 0x08u, 0x08u }, /* 7 */
    { 0x0Eu, 0x11u, 0x11u, 0x0Eu, 0x11u, 0x11u, 0x0Eu }, /* 8 */
    { 0x0Eu, 0x11u, 0x11u, 0x0Fu, 0x01u, 0x02u, 0x0Cu }  /* 9 */
};

/* Distinct vibrant RGB palette per UI box kind (0..5) */
static const uint8_t SOM_PALETTE[6][3] = {
    {   0u, 210u, 255u }, /* 0: unknown   - Bright Cyan */
    { 255u,  59u,  48u }, /* 1: button    - Vibrant Red-Orange */
    {   0u, 122u, 255u }, /* 2: input     - Vivid Blue */
    { 175u,  82u, 222u }, /* 3: panel     - Electric Purple */
    {  48u, 209u,  88u }, /* 4: icon      - Vivid Emerald */
    { 255u, 159u,  10u }  /* 5: text_line - Bright Amber */
};

static inline void som_fill_rect(uint8_t *rgba, uint32_t w, uint32_t h,
                                 int64_t x0, int64_t y0, int64_t x1, int64_t y1,
                                 uint8_t r, uint8_t g, uint8_t b) {
    if (x1 <= 0 || y1 <= 0 || x0 >= (int64_t)w || y0 >= (int64_t)h) {
        return;
    }
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > (int64_t)w) x1 = (int64_t)w;
    if (y1 > (int64_t)h) y1 = (int64_t)h;
    if (x0 >= x1 || y0 >= y1) return;

    const size_t stride = (size_t)w * 4u;
    for (int64_t y = y0; y < y1; ++y) {
        uint8_t *p = rgba + (size_t)y * stride + (size_t)x0 * 4u;
        for (int64_t x = x0; x < x1; ++x) {
            p[0] = r;
            p[1] = g;
            p[2] = b;
            p[3] = 255u;
            p += 4;
        }
    }
}

static inline void som_put_px(uint8_t *rgba, uint32_t w, uint32_t h,
                              int64_t x, int64_t y, uint8_t r, uint8_t g, uint8_t b) {
    if (x < 0 || y < 0 || x >= (int64_t)w || y >= (int64_t)h) {
        return;
    }
    uint8_t *p = rgba + ((size_t)y * (size_t)w + (size_t)x) * 4u;
    p[0] = r;
    p[1] = g;
    p[2] = b;
    p[3] = 255u;
}

void talon_render_som(uint8_t *rgba, uint32_t w, uint32_t h,
                      const talon_box_t *boxes, size_t count) {
    if (!rgba || !boxes || count == 0 || !dims_valid(w, h)) {
        return;
    }

    for (size_t i = 0; i < count; ++i) {
        const talon_box_t *box = &boxes[i];
        if (box->w <= 0 || box->h <= 0) {
            continue;
        }

        const uint8_t *col = SOM_PALETTE[box->kind % 6u];
        const uint8_t cr = col[0], cg = col[1], cb = col[2];

        const int64_t bx0 = (int64_t)box->x;
        const int64_t by0 = (int64_t)box->y;
        const int64_t bx1 = bx0 + (int64_t)box->w;
        const int64_t by1 = by0 + (int64_t)box->h;

        /* 2px crisp colored outline (clamped strictly inside image bounds) */
        som_fill_rect(rgba, w, h, bx0, by0, bx1, by0 + 2, cr, cg, cb);         /* top */
        som_fill_rect(rgba, w, h, bx0, by1 - 2, bx1, by1, cr, cg, cb);         /* bottom */
        som_fill_rect(rgba, w, h, bx0, by0, bx0 + 2, by1, cr, cg, cb);         /* left */
        som_fill_rect(rgba, w, h, bx1 - 2, by0, bx1, by1, cr, cg, cb);         /* right */

        /* Format decimal ID digits */
        uint8_t digits[12];
        int ndigits = 0;
        uint32_t id_val = box->id;
        if (id_val == 0) {
            digits[ndigits++] = 0;
        } else {
            uint8_t rev[12];
            int k = 0;
            while (id_val > 0 && k < 12) {
                rev[k++] = (uint8_t)(id_val % 10u);
                id_val /= 10u;
            }
            while (k > 0) {
                digits[ndigits++] = rev[--k];
            }
        }

        /* Pill dimensions: 5px glyph + 1px gap, 3px horizontal pad, 2px vertical pad */
        const int64_t text_w = (int64_t)ndigits * 6 - 1;
        const int64_t pill_w = text_w + 6;
        const int64_t pill_h = 11;

        /* Prefer placing pill immediately above top-left corner; fallback inside top-left */
        int64_t px = bx0;
        int64_t py = (by0 >= pill_h) ? (by0 - pill_h) : by0;

        /* Clamp strictly inside image bounds */
        int64_t max_px = (int64_t)w - pill_w;
        int64_t max_py = (int64_t)h - pill_h;
        if (max_px < 0) max_px = 0;
        if (max_py < 0) max_py = 0;
        if (px < 0) px = 0;
        if (px > max_px) px = max_px;
        if (py < 0) py = 0;
        if (py > max_py) py = max_py;

        /* Solid high-contrast dark pill with 1px colored accent border */
        som_fill_rect(rgba, w, h, px, py, px + pill_w, py + pill_h, 16u, 18u, 24u);
        som_fill_rect(rgba, w, h, px, py, px + pill_w, py + 1, cr, cg, cb);
        som_fill_rect(rgba, w, h, px, py + pill_h - 1, px + pill_w, py + pill_h, cr, cg, cb);
        som_fill_rect(rgba, w, h, px, py, px + 1, py + pill_h, cr, cg, cb);
        som_fill_rect(rgba, w, h, px + pill_w - 1, py, px + pill_w, py + pill_h, cr, cg, cb);

        /* Crisp white 5x7 decimal digits */
        int64_t gx = px + 3;
        int64_t gy = py + 2;
        for (int d = 0; d < ndigits; ++d) {
            const uint8_t *glyph = FONT_5X7_DIGITS[digits[d]];
            for (int row = 0; row < 7; ++row) {
                uint8_t bits = glyph[row];
                for (int col_i = 0; col_i < 5; ++col_i) {
                    if (bits & (1u << (4 - col_i))) {
                        som_put_px(rgba, w, h, gx + col_i, gy + row, 255u, 255u, 255u);
                    }
                }
            }
            gx += 6;
        }
    }
}

/* =========================================================================
 * Section 4: Coarse-to-Fine NCC Template Matcher (talon_match_template)
 * ========================================================================= */

typedef struct {
    int32_t x;
    int32_t y;
    double  score;
} ncc_cand_t;

static void downsample_2x_gray(const uint8_t *src, uint32_t sw, uint32_t sh,
                               uint8_t *dst, uint32_t dw, uint32_t dh) {
    for (uint32_t y = 0; y < dh; ++y) {
        const uint32_t sy0 = y * 2u;
        const uint32_t sy1 = (sy0 + 1u < sh) ? (sy0 + 1u) : (sh - 1u);
        const uint8_t *r0 = src + (size_t)sy0 * sw;
        const uint8_t *r1 = src + (size_t)sy1 * sw;
        uint8_t *out = dst + (size_t)y * dw;
        for (uint32_t x = 0; x < dw; ++x) {
            uint32_t sx0 = x * 2u;
            uint32_t sx1 = (sx0 + 1u < sw) ? (sx0 + 1u) : (sw - 1u);
            uint32_t sum = (uint32_t)r0[sx0] + (uint32_t)r0[sx1] +
                           (uint32_t)r1[sx0] + (uint32_t)r1[sx1] + 2u;
            out[x] = (uint8_t)(sum >> 2);
        }
    }
}

static int build_gray_integrals(const uint8_t *gray, uint32_t w, uint32_t h,
                                uint64_t **out_i1, uint64_t **out_i2) {
    const size_t iw = (size_t)w + 1u;
    const size_t ih = (size_t)h + 1u;
    size_t count = 0;
    size_t bytes = 0;
    if (!checked_mul_size(iw, ih, &count) || !checked_mul_size(count, sizeof(uint64_t), &bytes)) {
        return -1;
    }
    uint64_t *i1 = (uint64_t *)calloc(count, sizeof(uint64_t));
    uint64_t *i2 = (uint64_t *)calloc(count, sizeof(uint64_t));
    if (!i1 || !i2) {
        free(i1);
        free(i2);
        return -1;
    }

    for (uint32_t y = 0; y < h; ++y) {
        const uint8_t *row = gray + (size_t)y * w;
        const uint64_t *p1 = i1 + (size_t)y * iw;
        uint64_t *c1 = i1 + (size_t)(y + 1u) * iw;
        const uint64_t *p2 = i2 + (size_t)y * iw;
        uint64_t *c2 = i2 + (size_t)(y + 1u) * iw;
        uint64_t rs1 = 0;
        uint64_t rs2 = 0;
        for (uint32_t x = 0; x < w; ++x) {
            uint64_t v = row[x];
            rs1 += v;
            rs2 += v * v;
            c1[x + 1u] = p1[x + 1u] + rs1;
            c2[x + 1u] = p2[x + 1u] + rs2;
        }
    }

    *out_i1 = i1;
    *out_i2 = i2;
    return 0;
}

static int prepare_template(const uint8_t *ndl, uint32_t nw, uint32_t nh,
                            double **out_tz, double *out_denom, double *out_mean) {
    size_t n = 0;
    size_t bytes = 0;
    if (!checked_mul_size((size_t)nw, (size_t)nh, &n) ||
        !checked_mul_size(n, sizeof(double), &bytes)) {
        return -1;
    }
    double *tz = (double *)malloc(bytes);
    if (!tz) return -1;

    uint64_t sum = 0;
    for (size_t i = 0; i < n; ++i) sum += ndl[i];
    double mean = (double)sum / (double)n;
    double sum_sq = 0.0;
    for (size_t i = 0; i < n; ++i) {
        double d = (double)ndl[i] - mean;
        tz[i] = d;
        sum_sq += d * d;
    }

    *out_tz = tz;
    *out_denom = fast_sqrt(sum_sq);
    *out_mean = mean;
    return 0;
}

static inline double eval_ncc_direct(const uint8_t *hay, uint32_t hw,
                                     uint32_t x, uint32_t y,
                                     const double *tz, uint32_t nw, uint32_t nh,
                                     double denom_t, double mean_t) {
    uint64_t s1 = 0;
    uint64_t s2 = 0;
    double dot = 0.0;
    const double *tp = tz;
    for (uint32_t ty = 0; ty < nh; ++ty) {
        const uint8_t *hp = hay + (size_t)(y + ty) * hw + x;
        for (uint32_t tx = 0; tx < nw; ++tx) {
            uint32_t v = hp[tx];
            s1 += v;
            s2 += v * v;
            dot += (double)v * tp[tx];
        }
        tp += nw;
    }

    const double n = (double)((size_t)nw * (size_t)nh);
    const double mean_h = (double)s1 / n;
    double var_h = (double)s2 - (double)s1 * mean_h;

    if (denom_t <= 1e-9) {
        if (var_h <= 1e-9) {
            double diff = mean_h - mean_t;
            if (diff < 0.0) diff = -diff;
            return (diff < 1e-6) ? 1.0 : 0.0;
        }
        return 0.0;
    }
    if (var_h <= 1e-9) {
        return 0.0;
    }

    double score = dot / (fast_sqrt(var_h) * denom_t);
    if (score > 1.0) score = 1.0;
    if (score < -1.0) score = -1.0;
    return score;
}

static void insert_topk(ncc_cand_t *list, size_t *cnt, size_t max_k,
                        int32_t x, int32_t y, double score, int32_t nms_rad,
                        double *min_score_out) {
    /* Suppress nearby peaks so distinct spatial candidates survive */
    for (size_t i = 0; i < *cnt; ++i) {
        if (abs_i32(list[i].x - x) <= nms_rad && abs_i32(list[i].y - y) <= nms_rad) {
            if (score > list[i].score) {
                list[i].x = x;
                list[i].y = y;
                list[i].score = score;
            }
            return;
        }
    }

    if (*cnt < max_k) {
        list[*cnt].x = x;
        list[*cnt].y = y;
        list[*cnt].score = score;
        (*cnt)++;
        if (*cnt == max_k && min_score_out) {
            double mn = list[0].score;
            for (size_t i = 1; i < *cnt; ++i) {
                if (list[i].score < mn) mn = list[i].score;
            }
            *min_score_out = mn;
        }
        return;
    }

    size_t worst = 0;
    for (size_t i = 1; i < *cnt; ++i) {
        if (list[i].score < list[worst].score) {
            worst = i;
        }
    }
    if (score > list[worst].score) {
        list[worst].x = x;
        list[worst].y = y;
        list[worst].score = score;
        if (min_score_out) {
            double mn = list[0].score;
            for (size_t i = 1; i < *cnt; ++i) {
                if (list[i].score < mn) mn = list[i].score;
            }
            *min_score_out = mn;
        }
    }
}

static int coarse_search_gray(const uint8_t *hay, uint32_t hw, uint32_t hh,
                              const uint8_t *ndl, uint32_t nw, uint32_t nh,
                              ncc_cand_t *out_cands, size_t *out_cnt, size_t max_k,
                              int32_t nms_rad) {
    uint64_t *i1 = NULL, *i2 = NULL;
    double *tz = NULL;
    double denom_t = 0.0, mean_t = 0.0;
    if (build_gray_integrals(hay, hw, hh, &i1, &i2) != 0 ||
        prepare_template(ndl, nw, nh, &tz, &denom_t, &mean_t) != 0) {
        free(i1);
        free(i2);
        free(tz);
        return -1;
    }

    *out_cnt = 0;
    const uint32_t max_x = hw - nw;
    const uint32_t max_y = hh - nh;
    const size_t iw = (size_t)hw + 1u;
    const double n_inv = 1.0 / (double)((size_t)nw * (size_t)nh);
    const double sum_sq_t = denom_t * denom_t;
    double min_topk = -2.0;

    for (uint32_t y = 0; y <= max_y; ++y) {
        const size_t r0 = (size_t)y * iw;
        const size_t r1 = (size_t)(y + nh) * iw;
        for (uint32_t x = 0; x <= max_x; ++x) {
            const size_t c0 = (size_t)x;
            const size_t c1 = (size_t)(x + nw);
            const uint64_t s1 = i1[r1 + c1] - i1[r0 + c1] - i1[r1 + c0] + i1[r0 + c0];
            const uint64_t s2 = i2[r1 + c1] - i2[r0 + c1] - i2[r1 + c0] + i2[r0 + c0];
            const double mean_h = (double)s1 * n_inv;
            const double var_h = (double)s2 - (double)s1 * mean_h;

            if (denom_t <= 1e-9) {
                double sc = 0.0;
                if (var_h <= 1e-9) {
                    double diff = mean_h - mean_t;
                    if (diff < 0.0) diff = -diff;
                    sc = (diff < 1e-6) ? 1.0 : 0.0;
                }
                if (*out_cnt < max_k || sc > min_topk) {
                    insert_topk(out_cands, out_cnt, max_k, (int32_t)x, (int32_t)y, sc, nms_rad, &min_topk);
                }
                continue;
            }
            if (var_h <= 1e-9) {
                if (*out_cnt < max_k || 0.0 > min_topk) {
                    insert_topk(out_cands, out_cnt, max_k, (int32_t)x, (int32_t)y, 0.0, nms_rad, &min_topk);
                }
                continue;
            }

            double dot = 0.0;
            const double *tp = tz;
            for (uint32_t ty = 0; ty < nh; ++ty) {
                const uint8_t *hp = hay + (size_t)(y + ty) * hw + x;
                for (uint32_t tx = 0; tx < nw; ++tx) {
                    dot += (double)hp[tx] * tp[tx];
                }
                tp += nw;
            }

            /* Exact early rejection before fast_sqrt */
            if (*out_cnt == max_k && min_topk >= 0.0) {
                if (dot <= 0.0) continue;
                if (dot * dot <= (min_topk * min_topk * sum_sq_t) * var_h) continue;
            }

            double sc = dot / (fast_sqrt(var_h) * denom_t);
            if (sc > 1.0) sc = 1.0;
            if (sc < -1.0) sc = -1.0;
            if (*out_cnt < max_k || sc > min_topk) {
                insert_topk(out_cands, out_cnt, max_k, (int32_t)x, (int32_t)y, sc, nms_rad, &min_topk);
            }
        }
    }

    free(i1);
    free(i2);
    free(tz);
    return 0;
}

static int refine_search_gray(const uint8_t *hay, uint32_t hw, uint32_t hh,
                              const uint8_t *ndl, uint32_t nw, uint32_t nh,
                              const ncc_cand_t *in_cands, size_t in_cnt,
                              int32_t scale, int32_t radius,
                              ncc_cand_t *out_cands, size_t *out_cnt, size_t max_k,
                              int32_t nms_rad) {
    double *tz = NULL;
    double denom_t = 0.0, mean_t = 0.0;
    if (prepare_template(ndl, nw, nh, &tz, &denom_t, &mean_t) != 0) {
        free(tz);
        return -1;
    }

    *out_cnt = 0;
    const int32_t max_x = (int32_t)(hw - nw);
    const int32_t max_y = (int32_t)(hh - nh);

    for (size_t c = 0; c < in_cnt; ++c) {
        int32_t cx = in_cands[c].x * scale;
        int32_t cy = in_cands[c].y * scale;
        int32_t x0 = max_i32(0, cx - radius);
        int32_t y0 = max_i32(0, cy - radius);
        int32_t x1 = min_i32(max_x, cx + radius);
        int32_t y1 = min_i32(max_y, cy + radius);

        for (int32_t y = y0; y <= y1; ++y) {
            for (int32_t x = x0; x <= x1; ++x) {
                double sc = eval_ncc_direct(hay, hw, (uint32_t)x, (uint32_t)y,
                                            tz, nw, nh, denom_t, mean_t);
                insert_topk(out_cands, out_cnt, max_k, x, y, sc, nms_rad, NULL);
            }
        }
    }

    free(tz);
    return 0;
}

talon_match_t talon_match_template(const uint8_t *hay_rgba, uint32_t hw, uint32_t hh,
                                   const uint8_t *ndl_rgba, uint32_t nw, uint32_t nh,
                                   double min_score) {
    talon_match_t res = { 0, 0, 0, 0.0 };
    if (!hay_rgba || !ndl_rgba || !dims_valid(hw, hh) || !dims_valid(nw, nh) ||
        nw > hw || nh > hh) {
        return res;
    }

    const size_t h_npix = (size_t)hw * (size_t)hh;
    const size_t n_npix = (size_t)nw * (size_t)nh;
    uint8_t *hay1 = (uint8_t *)malloc(h_npix);
    uint8_t *ndl1 = (uint8_t *)malloc(n_npix);
    if (!hay1 || !ndl1) {
        free(hay1);
        free(ndl1);
        return res;
    }

    for (size_t i = 0; i < h_npix; ++i) {
        const uint8_t *p = hay_rgba + i * 4u;
        hay1[i] = rgba_luma(p[0], p[1], p[2]);
    }
    for (size_t i = 0; i < n_npix; ++i) {
        const uint8_t *p = ndl_rgba + i * 4u;
        ndl1[i] = rgba_luma(p[0], p[1], p[2]);
    }

    ncc_cand_t best_cands[32];
    size_t best_cnt = 0;
    int ok = 0;

    if (hw >= 256u && hh >= 256u && nw >= 24u && nh >= 24u) {
        /* 3-level pyramid: 4x -> 2x -> 1x */
        uint32_t hw2 = hw >> 1, hh2 = hh >> 1;
        uint32_t nw2 = nw >> 1, nh2 = nh >> 1;
        uint32_t hw4 = hw2 >> 1, hh4 = hh2 >> 1;
        uint32_t nw4 = nw2 >> 1, nh4 = nh2 >> 1;

        uint8_t *hay2 = (uint8_t *)malloc((size_t)hw2 * hh2);
        uint8_t *ndl2 = (uint8_t *)malloc((size_t)nw2 * nh2);
        uint8_t *hay4 = (uint8_t *)malloc((size_t)hw4 * hh4);
        uint8_t *ndl4 = (uint8_t *)malloc((size_t)nw4 * nh4);

        if (hay2 && ndl2 && hay4 && ndl4) {
            downsample_2x_gray(hay1, hw, hh, hay2, hw2, hh2);
            downsample_2x_gray(ndl1, nw, nh, ndl2, nw2, nh2);
            downsample_2x_gray(hay2, hw2, hh2, hay4, hw4, hh4);
            downsample_2x_gray(ndl2, nw2, nh2, ndl4, nw4, nh4);

            ncc_cand_t c4[32], c2[24];
            size_t cnt4 = 0, cnt2 = 0;
            if (coarse_search_gray(hay4, hw4, hh4, ndl4, nw4, nh4, c4, &cnt4, 32u, 3) == 0 &&
                refine_search_gray(hay2, hw2, hh2, ndl2, nw2, nh2, c4, cnt4, 2, 3, c2, &cnt2, 24u, 2) == 0 &&
                refine_search_gray(hay1, hw, hh, ndl1, nw, nh, c2, cnt2, 2, 3, best_cands, &best_cnt, 1u, 0) == 0) {
                ok = 1;
            }
        }
        free(hay2);
        free(ndl2);
        free(hay4);
        free(ndl4);
    } else if (hw >= 128u && hh >= 128u && nw >= 10u && nh >= 10u) {
        /* 2-level pyramid: 2x -> 1x */
        uint32_t hw2 = hw >> 1, hh2 = hh >> 1;
        uint32_t nw2 = nw >> 1, nh2 = nh >> 1;
        uint8_t *hay2 = (uint8_t *)malloc((size_t)hw2 * hh2);
        uint8_t *ndl2 = (uint8_t *)malloc((size_t)nw2 * nh2);
        if (hay2 && ndl2) {
            downsample_2x_gray(hay1, hw, hh, hay2, hw2, hh2);
            downsample_2x_gray(ndl1, nw, nh, ndl2, nw2, nh2);
            ncc_cand_t c2[32];
            size_t cnt2 = 0;
            if (coarse_search_gray(hay2, hw2, hh2, ndl2, nw2, nh2, c2, &cnt2, 32u, 3) == 0 &&
                refine_search_gray(hay1, hw, hh, ndl1, nw, nh, c2, cnt2, 2, 3, best_cands, &best_cnt, 1u, 0) == 0) {
                ok = 1;
            }
        }
        free(hay2);
        free(ndl2);
    }

    if (!ok) {
        /* Direct exact full-resolution search */
        if (coarse_search_gray(hay1, hw, hh, ndl1, nw, nh, best_cands, &best_cnt, 1u, 0) == 0) {
            ok = 1;
        }
    }

    free(hay1);
    free(ndl1);

    if (ok && best_cnt > 0) {
        size_t best_i = 0;
        for (size_t i = 1; i < best_cnt; ++i) {
            if (best_cands[i].score > best_cands[best_i].score) {
                best_i = i;
            }
        }
        res.score = best_cands[best_i].score;
        if (res.score >= min_score) {
            res.found = 1;
            res.x = best_cands[best_i].x;
            res.y = best_cands[best_i].y;
        }
    }

    return res;
}

/* =========================================================================
 * Section 5: Smooth Bilinear / Area RGBA Resizer (talon_resize_rgba)
 * ========================================================================= */

typedef struct {
    uint32_t ix0;
    uint32_t ix1;
    float    w0;
    float    w1;
    float    inv_wsum;
} h_box_span_t;

void talon_resize_rgba(const uint8_t *src_rgba, uint32_t sw, uint32_t sh,
                       uint8_t *dst_rgba, uint32_t dw, uint32_t dh) {
    if (!src_rgba || !dst_rgba || !dims_valid(sw, sh) || !dims_valid(dw, dh)) {
        return;
    }
    if (sw == dw && sh == dh) {
        memcpy(dst_rgba, src_rgba, (size_t)sw * (size_t)sh * 4u);
        return;
    }

    /* Fast exact 2x2 area box downscale (HiDPI / half-res screenshots) */
    if (sw == dw * 2u && sh == dh * 2u) {
        const size_t src_stride = (size_t)sw * 4u;
        const size_t dst_stride = (size_t)dw * 4u;
        for (uint32_t dy = 0; dy < dh; ++dy) {
            const uint8_t *r0 = src_rgba + (size_t)(dy * 2u) * src_stride;
            const uint8_t *r1 = r0 + src_stride;
            uint8_t *out = dst_rgba + (size_t)dy * dst_stride;
            for (uint32_t dx = 0; dx < dw; ++dx) {
                const uint8_t *p00 = r0 + (size_t)dx * 8u;
                const uint8_t *p01 = p00 + 4u;
                const uint8_t *p10 = r1 + (size_t)dx * 8u;
                const uint8_t *p11 = p10 + 4u;
                out[0] = (uint8_t)(((uint32_t)p00[0] + p01[0] + p10[0] + p11[0] + 2u) >> 2);
                out[1] = (uint8_t)(((uint32_t)p00[1] + p01[1] + p10[1] + p11[1] + 2u) >> 2);
                out[2] = (uint8_t)(((uint32_t)p00[2] + p01[2] + p10[2] + p11[2] + 2u) >> 2);
                out[3] = (uint8_t)(((uint32_t)p00[3] + p01[3] + p10[3] + p11[3] + 2u) >> 2);
                out += 4;
            }
        }
        return;
    }

    size_t tmp_stride = 0;
    size_t tmp_bytes = 0;
    size_t hspan_bytes = 0;
    size_t row_acc_bytes = 0;
    const size_t max_tmp_bytes = 64u * 1024u * 1024u;
    int can_alloc =
        checked_mul_size((size_t)dw, 4u, &tmp_stride) &&
        checked_mul_size((size_t)sh, tmp_stride, &tmp_bytes) &&
        tmp_bytes <= max_tmp_bytes &&
        checked_mul_size((size_t)dw, sizeof(h_box_span_t), &hspan_bytes) &&
        checked_mul_size(tmp_stride, sizeof(float), &row_acc_bytes);

    uint8_t *tmp = can_alloc ? (uint8_t *)malloc(tmp_bytes) : NULL;
    h_box_span_t *hspans = can_alloc ? (h_box_span_t *)malloc(hspan_bytes) : NULL;
    float *row_acc = can_alloc ? (float *)malloc(row_acc_bytes) : NULL;
    if (!tmp || !hspans || !row_acc) {
        free(tmp);
        free(hspans);
        free(row_acc);
        /* Zero-alloc fallback: direct 2D bilinear sampling */
        const double sx = (double)sw / (double)dw;
        const double sy = (double)sh / (double)dh;
        for (uint32_t dy = 0; dy < dh; ++dy) {
            double fy = ((double)dy + 0.5) * sy - 0.5;
            if (fy < 0.0) fy = 0.0;
            if (fy > (double)(sh - 1u)) fy = (double)(sh - 1u);
            uint32_t iy0 = (uint32_t)fy;
            uint32_t iy1 = (iy0 + 1u < sh) ? (iy0 + 1u) : (sh - 1u);
            double ty = fy - (double)iy0;
            double ity = 1.0 - ty;
            for (uint32_t dx = 0; dx < dw; ++dx) {
                double fx = ((double)dx + 0.5) * sx - 0.5;
                if (fx < 0.0) fx = 0.0;
                if (fx > (double)(sw - 1u)) fx = (double)(sw - 1u);
                uint32_t ix0 = (uint32_t)fx;
                uint32_t ix1 = (ix0 + 1u < sw) ? (ix0 + 1u) : (sw - 1u);
                double tx = fx - (double)ix0;
                double itx = 1.0 - tx;

                const uint8_t *p00 = src_rgba + ((size_t)iy0 * sw + ix0) * 4u;
                const uint8_t *p10 = src_rgba + ((size_t)iy0 * sw + ix1) * 4u;
                const uint8_t *p01 = src_rgba + ((size_t)iy1 * sw + ix0) * 4u;
                const uint8_t *p11 = src_rgba + ((size_t)iy1 * sw + ix1) * 4u;
                uint8_t *out = dst_rgba + ((size_t)dy * dw + dx) * 4u;
                for (int c = 0; c < 4; ++c) {
                    double top = p00[c] * itx + p10[c] * tx;
                    double bot = p01[c] * itx + p11[c] * tx;
                    out[c] = clamp_u8_i32((int32_t)(top * ity + bot * ty + 0.5));
                }
            }
        }
        return;
    }

    /* Precompute 1D horizontal resampling plan once for all sh rows */
    const size_t src_stride = (size_t)sw * 4u;
    if (sw == dw) {
        memcpy(tmp, src_rgba, (size_t)sh * tmp_stride);
    } else if (dw < sw) {
        const double scale = (double)sw / (double)dw;
        for (uint32_t dx = 0; dx < dw; ++dx) {
            double x0 = (double)dx * scale;
            double x1 = (double)(dx + 1u) * scale;
            uint32_t ix0 = (uint32_t)x0;
            uint32_t ix1 = (uint32_t)x1;
            if (ix1 >= sw) ix1 = sw - 1u;
            double w0 = (double)(ix0 + 1u) - x0;
            if (ix0 == ix1) w0 = x1 - x0;
            double w1 = (ix1 > ix0) ? (x1 - (double)ix1) : 0.0;
            if (w1 < 0.0) w1 = 0.0;
            if (w1 > 1.0) w1 = 1.0;
            double wsum = w0 + (double)((ix1 > ix0) ? (ix1 - ix0 - 1u) : 0u) + w1;
            hspans[dx].ix0 = ix0;
            hspans[dx].ix1 = ix1;
            hspans[dx].w0 = (float)w0;
            hspans[dx].w1 = (float)w1;
            hspans[dx].inv_wsum = (wsum > 0.0) ? (float)(1.0 / wsum) : 0.0f;
        }
        for (uint32_t y = 0; y < sh; ++y) {
            const uint8_t *srow = src_rgba + (size_t)y * src_stride;
            uint8_t *drow = tmp + (size_t)y * tmp_stride;
            for (uint32_t dx = 0; dx < dw; ++dx) {
                const uint32_t ix0 = hspans[dx].ix0;
                const uint32_t ix1 = hspans[dx].ix1;
                const float w0 = hspans[dx].w0;
                const float w1 = hspans[dx].w1;
                const float inv_w = hspans[dx].inv_wsum;
                const uint8_t *p = srow + (size_t)ix0 * 4u;
                float a0 = p[0] * w0, a1 = p[1] * w0, a2 = p[2] * w0, a3 = p[3] * w0;
                for (uint32_t ix = ix0 + 1u; ix < ix1; ++ix) {
                    const uint8_t *pm = srow + (size_t)ix * 4u;
                    a0 += pm[0]; a1 += pm[1]; a2 += pm[2]; a3 += pm[3];
                }
                if (ix1 > ix0 && w1 > 0.0f) {
                    const uint8_t *pe = srow + (size_t)ix1 * 4u;
                    a0 += pe[0] * w1; a1 += pe[1] * w1; a2 += pe[2] * w1; a3 += pe[3] * w1;
                }
                uint8_t *out = drow + (size_t)dx * 4u;
                out[0] = clamp_u8_i32((int32_t)(a0 * inv_w + 0.5f));
                out[1] = clamp_u8_i32((int32_t)(a1 * inv_w + 0.5f));
                out[2] = clamp_u8_i32((int32_t)(a2 * inv_w + 0.5f));
                out[3] = clamp_u8_i32((int32_t)(a3 * inv_w + 0.5f));
            }
        }
    } else {
        const double scale = (double)sw / (double)dw;
        for (uint32_t dx = 0; dx < dw; ++dx) {
            double fx = ((double)dx + 0.5) * scale - 0.5;
            if (fx < 0.0) fx = 0.0;
            if (fx > (double)(sw - 1u)) fx = (double)(sw - 1u);
            uint32_t ix0 = (uint32_t)fx;
            uint32_t ix1 = (ix0 + 1u < sw) ? (ix0 + 1u) : (sw - 1u);
            float t = (float)(fx - (double)ix0);
            hspans[dx].ix0 = ix0;
            hspans[dx].ix1 = ix1;
            hspans[dx].w0 = 1.0f - t;
            hspans[dx].w1 = t;
            hspans[dx].inv_wsum = 1.0f;
        }
        for (uint32_t y = 0; y < sh; ++y) {
            const uint8_t *srow = src_rgba + (size_t)y * src_stride;
            uint8_t *drow = tmp + (size_t)y * tmp_stride;
            for (uint32_t dx = 0; dx < dw; ++dx) {
                const uint8_t *p0 = srow + (size_t)hspans[dx].ix0 * 4u;
                const uint8_t *p1 = srow + (size_t)hspans[dx].ix1 * 4u;
                const float it = hspans[dx].w0;
                const float t  = hspans[dx].w1;
                uint8_t *out = drow + (size_t)dx * 4u;
                out[0] = clamp_u8_i32((int32_t)(p0[0] * it + p1[0] * t + 0.5f));
                out[1] = clamp_u8_i32((int32_t)(p0[1] * it + p1[1] * t + 0.5f));
                out[2] = clamp_u8_i32((int32_t)(p0[2] * it + p1[2] * t + 0.5f));
                out[3] = clamp_u8_i32((int32_t)(p0[3] * it + p1[3] * t + 0.5f));
            }
        }
    }

    /* Pass 2: Cache-friendly row-major vertical resample */
    if (sh == dh) {
        memcpy(dst_rgba, tmp, (size_t)dh * tmp_stride);
    } else if (dh < sh) {
        const double scale = (double)sh / (double)dh;
        for (uint32_t dy = 0; dy < dh; ++dy) {
            double y0 = (double)dy * scale;
            double y1 = (double)(dy + 1u) * scale;
            uint32_t iy0 = (uint32_t)y0;
            uint32_t iy1 = (uint32_t)y1;
            if (iy1 >= sh) iy1 = sh - 1u;

            memset(row_acc, 0, tmp_stride * sizeof(float));
            double wsum = 0.0;
            for (uint32_t iy = iy0; iy <= iy1; ++iy) {
                double top = (double)iy;
                double bot = top + 1.0;
                double ov0 = (y0 > top) ? y0 : top;
                double ov1 = (y1 < bot) ? y1 : bot;
                double wt = ov1 - ov0;
                if (wt <= 0.0) continue;
                wsum += wt;
                const float fwt = (float)wt;
                const uint8_t *trow = tmp + (size_t)iy * tmp_stride;
                for (size_t k = 0; k < tmp_stride; ++k) {
                    row_acc[k] += (float)trow[k] * fwt;
                }
            }
            const float inv_w = (wsum > 0.0) ? (float)(1.0 / wsum) : 0.0f;
            uint8_t *out_row = dst_rgba + (size_t)dy * tmp_stride;
            for (size_t k = 0; k < tmp_stride; ++k) {
                out_row[k] = clamp_u8_i32((int32_t)(row_acc[k] * inv_w + 0.5f));
            }
        }
    } else {
        const double scale = (double)sh / (double)dh;
        for (uint32_t dy = 0; dy < dh; ++dy) {
            double fy = ((double)dy + 0.5) * scale - 0.5;
            if (fy < 0.0) fy = 0.0;
            if (fy > (double)(sh - 1u)) fy = (double)(sh - 1u);
            uint32_t iy0 = (uint32_t)fy;
            uint32_t iy1 = (iy0 + 1u < sh) ? (iy0 + 1u) : (sh - 1u);
            float t = (float)(fy - (double)iy0);
            float it = 1.0f - t;
            const uint8_t *r0 = tmp + (size_t)iy0 * tmp_stride;
            const uint8_t *r1 = tmp + (size_t)iy1 * tmp_stride;
            uint8_t *out = dst_rgba + (size_t)dy * tmp_stride;
            for (size_t k = 0; k < tmp_stride; ++k) {
                out[k] = clamp_u8_i32((int32_t)(r0[k] * it + r1[k] * t + 0.5f));
            }
        }
    }

    free(row_acc);
    free(hspans);
    free(tmp);
}

/* =========================================================================
 * Section 6: Pure-C11 PNG Codec (RFC 1950 Zlib + RFC 1951 Deflate/Inflate)
 * ========================================================================= */

static const uint8_t PNG_SIG[8] = { 0x89u, 0x50u, 0x4Eu, 0x47u, 0x0Du, 0x0Au, 0x1Au, 0x0Au };

/* Thread-safe compile-time IEEE 802.3 CRC32 table (polynomial 0xEDB88320) */
static const uint32_t CRC32_TABLE[256] = {
    0x00000000u, 0x77073096u, 0xEE0E612Cu, 0x990951BAu, 0x076DC419u, 0x706AF48Fu, 0xE963A535u, 0x9E6495A3u,
    0x0EDB8832u, 0x79DCB8A4u, 0xE0D5E91Eu, 0x97D2D988u, 0x09B64C2Bu, 0x7EB17CBDu, 0xE7B82D07u, 0x90BF1D91u,
    0x1DB71064u, 0x6AB020F2u, 0xF3B97148u, 0x84BE41DEu, 0x1ADAD47Du, 0x6DDDE4EBu, 0xF4D4B551u, 0x83D385C7u,
    0x136C9856u, 0x646BA8C0u, 0xFD62F97Au, 0x8A65C9ECu, 0x14015C4Fu, 0x63066CD9u, 0xFA0F3D63u, 0x8D080DF5u,
    0x3B6E20C8u, 0x4C69105Eu, 0xD56041E4u, 0xA2677172u, 0x3C03E4D1u, 0x4B04D447u, 0xD20D85FDu, 0xA50AB56Bu,
    0x35B5A8FAu, 0x42B2986Cu, 0xDBBBC9D6u, 0xACBCF940u, 0x32D86CE3u, 0x45DF5C75u, 0xDCD60DCFu, 0xABD13D59u,
    0x26D930ACu, 0x51DE003Au, 0xC8D75180u, 0xBFD06116u, 0x21B4F4B5u, 0x56B3C423u, 0xCFBA9599u, 0xB8BDA50Fu,
    0x2802B89Eu, 0x5F058808u, 0xC60CD9B2u, 0xB10BE924u, 0x2F6F7C87u, 0x58684C11u, 0xC1611DABu, 0xB6662D3Du,
    0x76DC4190u, 0x01DB7106u, 0x98D220BCu, 0xEFD5102Au, 0x71B18589u, 0x06B6B51Fu, 0x9FBFE4A5u, 0xE8B8D433u,
    0x7807C9A2u, 0x0F00F934u, 0x9609A88Eu, 0xE10E9818u, 0x7F6A0DBBu, 0x086D3D2Du, 0x91646C97u, 0xE6635C01u,
    0x6B6B51F4u, 0x1C6C6162u, 0x856530D8u, 0xF262004Eu, 0x6C0695EDu, 0x1B01A57Bu, 0x8208F4C1u, 0xF50FC457u,
    0x65B0D9C6u, 0x12B7E950u, 0x8BBEB8EAu, 0xFCB9887Cu, 0x62DD1DDFu, 0x15DA2D49u, 0x8CD37CF3u, 0xFBD44C65u,
    0x4DB26158u, 0x3AB551CEu, 0xA3BC0074u, 0xD4BB30E2u, 0x4ADFA541u, 0x3DD895D7u, 0xA4D1C46Du, 0xD3D6F4FBu,
    0x4369E96Au, 0x346ED9FCu, 0xAD678846u, 0xDA60B8D0u, 0x44042D73u, 0x33031DE5u, 0xAA0A4C5Fu, 0xDD0D7CC9u,
    0x5005713Cu, 0x270241AAu, 0xBE0B1010u, 0xC90C2086u, 0x5768B525u, 0x206F85B3u, 0xB966D409u, 0xCE61E49Fu,
    0x5EDEF90Eu, 0x29D9C998u, 0xB0D09822u, 0xC7D7A8B4u, 0x59B33D17u, 0x2EB40D81u, 0xB7BD5C3Bu, 0xC0BA6CADu,
    0xEDB88320u, 0x9ABFB3B6u, 0x03B6E20Cu, 0x74B1D29Au, 0xEAD54739u, 0x9DD277AFu, 0x04DB2615u, 0x73DC1683u,
    0xE3630B12u, 0x94643B84u, 0x0D6D6A3Eu, 0x7A6A5AA8u, 0xE40ECF0Bu, 0x9309FF9Du, 0x0A00AE27u, 0x7D079EB1u,
    0xF00F9344u, 0x8708A3D2u, 0x1E01F268u, 0x6906C2FEu, 0xF762575Du, 0x806567CBu, 0x196C3671u, 0x6E6B06E7u,
    0xFED41B76u, 0x89D32BE0u, 0x10DA7A5Au, 0x67DD4ACCu, 0xF9B9DF6Fu, 0x8EBEEFF9u, 0x17B7BE43u, 0x60B08ED5u,
    0xD6D6A3E8u, 0xA1D1937Eu, 0x38D8C2C4u, 0x4FDFF252u, 0xD1BB67F1u, 0xA6BC5767u, 0x3FB506DDu, 0x48B2364Bu,
    0xD80D2BDAu, 0xAF0A1B4Cu, 0x36034AF6u, 0x41047A60u, 0xDF60EFC3u, 0xA867DF55u, 0x316E8EEFu, 0x4669BE79u,
    0xCB61B38Cu, 0xBC66831Au, 0x256FD2A0u, 0x5268E236u, 0xCC0C7795u, 0xBB0B4703u, 0x220216B9u, 0x5505262Fu,
    0xC5BA3BBEu, 0xB2BD0B28u, 0x2BB45A92u, 0x5CB36A04u, 0xC2D7FFA7u, 0xB5D0CF31u, 0x2CD99E8Bu, 0x5BDEAE1Du,
    0x9B64C2B0u, 0xEC63F226u, 0x756AA39Cu, 0x026D930Au, 0x9C0906A9u, 0xEB0E363Fu, 0x72076785u, 0x05005713u,
    0x95BF4A82u, 0xE2B87A14u, 0x7BB12BAEu, 0x0CB61B38u, 0x92D28E9Bu, 0xE5D5BE0Du, 0x7CDCEFB7u, 0x0BDBDF21u,
    0x86D3D2D4u, 0xF1D4E242u, 0x68DDB3F8u, 0x1FDA836Eu, 0x81BE16CDu, 0xF6B9265Bu, 0x6FB077E1u, 0x18B74777u,
    0x88085AE6u, 0xFF0F6A70u, 0x66063BCAu, 0x11010B5Cu, 0x8F659EFFu, 0xF862AE69u, 0x616BFFD3u, 0x166CCF45u,
    0xA00AE278u, 0xD70DD2EEu, 0x4E048354u, 0x3903B3C2u, 0xA7672661u, 0xD06016F7u, 0x4969474Du, 0x3E6E77DBu,
    0xAED16A4Au, 0xD9D65ADCu, 0x40DF0B66u, 0x37D83BF0u, 0xA9BCAE53u, 0xDEBB9EC5u, 0x47B2CF7Fu, 0x30B5FFE9u,
    0xBDBDF21Cu, 0xCABAC28Au, 0x53B39330u, 0x24B4A3A6u, 0xBAD03605u, 0xCDD70693u, 0x54DE5729u, 0x23D967BFu,
    0xB3667A2Eu, 0xC4614AB8u, 0x5D681B02u, 0x2A6F2B94u, 0xB40BBE37u, 0xC30C8EA1u, 0x5A05DF1Bu, 0x2D02EF8Du
};

static uint32_t crc32_update(uint32_t crc, const uint8_t *data, size_t len) {
    uint32_t c = crc ^ 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        c = CRC32_TABLE[(c ^ data[i]) & 0xFFu] ^ (c >> 8);
    }
    return c ^ 0xFFFFFFFFu;
}

static uint32_t adler32_calc(const uint8_t *data, size_t len) {
    uint32_t s1 = 1u;
    uint32_t s2 = 0u;
    size_t i = 0;
    while (i < len) {
        size_t chunk = len - i;
        if (chunk > 5552u) chunk = 5552u;
        size_t end = i + chunk;
        for (; i < end; ++i) {
            s1 += data[i];
            s2 += s1;
        }
        s1 %= 65521u;
        s2 %= 65521u;
    }
    return (s2 << 16) | s1;
}

static inline uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static inline void wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xFFu);
}

static inline uint32_t bit_reverse(uint32_t v, int nbits) {
    uint32_t r = 0;
    for (int i = 0; i < nbits; ++i) {
        r = (r << 1) | (v & 1u);
        v >>= 1;
    }
    return r;
}

/* RFC 1951 Length and Distance tables */
static const uint16_t LEN_BASE[29] = {
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
    35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
};
static const uint8_t LEN_EXTRA[29] = {
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
    3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
};
static const uint16_t DIST_BASE[30] = {
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
    257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
};
static const uint8_t DIST_EXTRA[30] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
    7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
};

/* --- Dynamic byte vector + LSB-first bit writer for Deflate Encoder --- */
typedef struct {
    uint8_t *data;
    size_t   len;
    size_t   cap;
    uint64_t bitbuf;
    int      bitcnt;
    int      err;
} bit_writer_t;

static int bw_reserve(bit_writer_t *bw, size_t extra) {
    if (bw->err) return -1;
    if (extra > SIZE_MAX - bw->len) {
        bw->err = 1;
        return -1;
    }
    if (bw->len + extra <= bw->cap) return 0;
    size_t new_cap = (bw->cap == 0) ? 4096u : bw->cap;
    while (new_cap < bw->len + extra) {
        if (new_cap > (SIZE_MAX >> 1)) {
            bw->err = 1;
            return -1;
        }
        new_cap <<= 1;
    }
    uint8_t *nd = (uint8_t *)realloc(bw->data, new_cap);
    if (!nd) {
        bw->err = 1;
        return -1;
    }
    bw->data = nd;
    bw->cap = new_cap;
    return 0;
}

static inline void bw_put_bits(bit_writer_t *bw, uint32_t val, int nbits) {
    if (bw->err) return;
    bw->bitbuf |= ((uint64_t)val << bw->bitcnt);
    bw->bitcnt += nbits;
    if (bw->bitcnt >= 32) {
        if (bw_reserve(bw, 8u) != 0) {
            bw->bitbuf = 0;
            bw->bitcnt = 0;
            return;
        }
        while (bw->bitcnt >= 8) {
            bw->data[bw->len++] = (uint8_t)(bw->bitbuf & 0xFFu);
            bw->bitbuf >>= 8;
            bw->bitcnt -= 8;
        }
    }
}

static void bw_flush_bits(bit_writer_t *bw) {
    if (bw->err) return;
    if (bw_reserve(bw, 16u) != 0) {
        bw->bitbuf = 0;
        bw->bitcnt = 0;
        return;
    }
    while (bw->bitcnt >= 8) {
        bw->data[bw->len++] = (uint8_t)(bw->bitbuf & 0xFFu);
        bw->bitbuf >>= 8;
        bw->bitcnt -= 8;
    }
    if (bw->bitcnt > 0) {
        bw->data[bw->len++] = (uint8_t)(bw->bitbuf & 0xFFu);
        bw->bitbuf = 0;
        bw->bitcnt = 0;
    }
}

static void bw_put_bytes(bit_writer_t *bw, const uint8_t *src, size_t n) {
    if (bw->err) return;
    if (bw_reserve(bw, n) != 0) return;
    memcpy(bw->data + bw->len, src, n);
    bw->len += n;
}

static inline void emit_fixed_litlen(bit_writer_t *bw, uint32_t sym) {
    if (sym <= 143u) {
        bw_put_bits(bw, bit_reverse(0x30u + sym, 8), 8);
    } else if (sym <= 255u) {
        bw_put_bits(bw, bit_reverse(0x190u + (sym - 144u), 9), 9);
    } else if (sym <= 279u) {
        bw_put_bits(bw, bit_reverse(sym - 256u, 7), 7);
    } else {
        bw_put_bits(bw, bit_reverse(0xC0u + (sym - 280u), 8), 8);
    }
}

static void emit_fixed_match(bit_writer_t *bw, uint32_t length, uint32_t dist) {
    /* Encode length (3..258) */
    uint32_t lidx = 28u;
    if (length < 258u) {
        uint32_t lo = 0, hi = 27u;
        while (lo <= hi) {
            uint32_t mid = (lo + hi) >> 1;
            if (length >= LEN_BASE[mid]) {
                lidx = mid;
                lo = mid + 1u;
            } else {
                if (mid == 0) break;
                hi = mid - 1u;
            }
        }
    }
    emit_fixed_litlen(bw, 257u + lidx);
    if (LEN_EXTRA[lidx] > 0) {
        bw_put_bits(bw, length - LEN_BASE[lidx], (int)LEN_EXTRA[lidx]);
    }

    /* Encode distance (1..32768) */
    uint32_t didx = 0;
    uint32_t lo = 0, hi = 29u;
    while (lo <= hi) {
        uint32_t mid = (lo + hi) >> 1;
        if (dist >= DIST_BASE[mid]) {
            didx = mid;
            lo = mid + 1u;
        } else {
            if (mid == 0) break;
            hi = mid - 1u;
        }
    }
    bw_put_bits(bw, bit_reverse(didx, 5), 5);
    if (DIST_EXTRA[didx] > 0) {
        bw_put_bits(bw, dist - DIST_BASE[didx], (int)DIST_EXTRA[didx]);
    }
}

static inline uint32_t lz_hash3(const uint8_t *p) {
    uint32_t v = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
    return (v * 2654435761u) >> 17; /* 15-bit hash: 0..32767 */
}

static int zlib_compress_fixed(const uint8_t *in, size_t in_len,
                               uint8_t **out_buf, size_t *out_len) {
    int32_t *head = (int32_t *)malloc(32768u * sizeof(int32_t));
    int32_t *prev = (int32_t *)malloc(32768u * sizeof(int32_t));
    if (!head || !prev) {
        free(head);
        free(prev);
        return -1;
    }
    for (size_t i = 0; i < 32768u; ++i) {
        head[i] = -1;
        prev[i] = -1;
    }

    bit_writer_t bw;
    memset(&bw, 0, sizeof(bw));
    if (bw_reserve(&bw, (in_len >> 2) + 64u) != 0) {
        free(head);
        free(prev);
        return -1;
    }

    /* RFC 1950 Zlib header: CMF=0x78 (deflate, 32K), FLG=0x01 (check valid: 30721 % 31 == 0) */
    uint8_t zhdr[2] = { 0x78u, 0x01u };
    bw_put_bytes(&bw, zhdr, 2u);

    /* RFC 1951 single final Fixed-Huffman block: BFINAL=1, BTYPE=01 -> 0b011 = 3 */
    bw_put_bits(&bw, 3u, 3);

    size_t pos = 0;
    while (pos < in_len && !bw.err) {
        uint32_t best_len = 0;
        uint32_t best_dist = 0;

        if (pos + 3u <= in_len) {
            const uint32_t max_match = ((in_len - pos) > 258u) ? 258u : (uint32_t)(in_len - pos);
            const uint32_t h = lz_hash3(in + pos);
            int32_t cand = head[h];
            head[h] = (int32_t)pos;
            prev[pos & 32767u] = cand;

            /* Fast RLE check at dist=1 (extremely common after Sub filter) */
            if (pos >= 1u && in[pos] == in[pos - 1u] && in[pos + 1u] == in[pos] && in[pos + 2u] == in[pos]) {
                uint32_t rlen = 3u;
                uint8_t b0 = in[pos];
                while (rlen < max_match && in[pos + rlen] == b0) {
                    rlen++;
                }
                best_len = rlen;
                best_dist = 1u;
            }

            /* Search hash chain (bounded to 8 steps for blazing speed) */
            if (best_len < 128u) {
                int steps = 8;
                while (cand >= 0 && steps-- > 0) {
                    size_t cpos = (size_t)cand;
                    if (pos <= cpos || (pos - cpos) > 32767u) {
                        break;
                    }
                    if (in[cpos] == in[pos] && in[cpos + 1u] == in[pos + 1u] &&
                        in[cpos + 2u] == in[pos + 2u]) {
                        uint32_t mlen = 3u;
                        while (mlen < max_match && in[cpos + mlen] == in[pos + mlen]) {
                            mlen++;
                        }
                        if (mlen > best_len) {
                            best_len = mlen;
                            best_dist = (uint32_t)(pos - cpos);
                            if (best_len >= 128u) break;
                        }
                    }
                    int32_t next_cand = prev[cpos & 32767u];
                    if (next_cand >= cand) break;
                    cand = next_cand;
                }
            }
        }

        if (best_len >= 3u) {
            emit_fixed_match(&bw, best_len, best_dist);
            /* Update hash table selectively for skipped bytes */
            size_t end_pos = pos + best_len;
            if (best_len <= 16u) {
                for (size_t k = pos + 1u; k < end_pos && k + 3u <= in_len; ++k) {
                    uint32_t hk = lz_hash3(in + k);
                    prev[k & 32767u] = head[hk];
                    head[hk] = (int32_t)k;
                }
            } else {
                /* Insert first & last position of long run to keep speed high */
                if (pos + 1u + 3u <= in_len) {
                    uint32_t hk = lz_hash3(in + pos + 1u);
                    prev[(pos + 1u) & 32767u] = head[hk];
                    head[hk] = (int32_t)(pos + 1u);
                }
                if (end_pos >= 2u && end_pos - 1u + 3u <= in_len) {
                    size_t k = end_pos - 1u;
                    uint32_t hk = lz_hash3(in + k);
                    prev[k & 32767u] = head[hk];
                    head[hk] = (int32_t)k;
                }
            }
            pos = end_pos;
        } else {
            emit_fixed_litlen(&bw, in[pos]);
            pos++;
        }
    }

    /* End-of-block symbol 256 */
    emit_fixed_litlen(&bw, 256u);
    bw_flush_bits(&bw);

    /* Adler-32 trailer (big-endian) */
    uint8_t adler_be[4];
    wr_be32(adler_be, adler32_calc(in, in_len));
    bw_put_bytes(&bw, adler_be, 4u);

    free(head);
    free(prev);

    if (bw.err) {
        free(bw.data);
        return -1;
    }

    *out_buf = bw.data;
    *out_len = bw.len;
    return 0;
}

static void png_write_chunk(uint8_t *dst, size_t *offset, const char tag[4],
                            const uint8_t *payload, uint32_t payload_len) {
    uint8_t *p = dst + *offset;
    wr_be32(p, payload_len);
    memcpy(p + 4, tag, 4u);
    if (payload_len > 0 && payload) {
        memcpy(p + 8, payload, payload_len);
    }
    uint32_t crc = crc32_update(0u, p + 4, (size_t)payload_len + 4u);
    wr_be32(p + 8 + payload_len, crc);
    *offset += 12u + (size_t)payload_len;
}

int talon_encode_png(const uint8_t *rgba, uint32_t w, uint32_t h,
                     uint8_t **out_png, size_t *out_len) {
    if (out_png) *out_png = NULL;
    if (out_len) *out_len = 0;
    if (!rgba || !out_png || !out_len || !dims_valid(w, h)) {
        return -1;
    }

    const uint64_t row_raw = (uint64_t)w * 4u;
    const uint64_t filt_len64 = (uint64_t)h * (row_raw + 1u);
    if (filt_len64 >= (uint64_t)INT32_MAX || filt_len64 > (uint64_t)SIZE_MAX) {
        return -1;
    }

    const size_t stride = (size_t)row_raw;
    const size_t filt_len = (size_t)filt_len64;
    uint8_t *filtered = (uint8_t *)malloc(filt_len);
    if (!filtered) {
        return -1;
    }

    /* PNG Scanline Sub filter (type 1) */
    for (uint32_t y = 0; y < h; ++y) {
        const uint8_t *src = rgba + (size_t)y * stride;
        uint8_t *dst = filtered + (size_t)y * (stride + 1u);
        dst[0] = 1u; /* Sub filter */
        dst[1] = src[0];
        dst[2] = src[1];
        dst[3] = src[2];
        dst[4] = src[3];
        for (size_t i = 4u; i < stride; ++i) {
            dst[1u + i] = (uint8_t)(src[i] - src[i - 4u]);
        }
    }

    uint8_t *zdata = NULL;
    size_t zlen = 0;
    int zrc = zlib_compress_fixed(filtered, filt_len, &zdata, &zlen);
    free(filtered);
    if (zrc != 0 || zlen > 0x7FFFFFFFu) {
        free(zdata);
        return -1;
    }

    /* Assemble final PNG: sig(8) + IHDR(25) + IDAT(12+zlen) + IEND(12) */
    const size_t total_len = 8u + 25u + 12u + zlen + 12u;
    uint8_t *png = (uint8_t *)malloc(total_len);
    if (!png) {
        free(zdata);
        return -1;
    }

    size_t off = 0;
    memcpy(png, PNG_SIG, 8u);
    off += 8u;

    uint8_t ihdr[13];
    wr_be32(ihdr + 0, w);
    wr_be32(ihdr + 4, h);
    ihdr[8]  = 8u; /* bit depth */
    ihdr[9]  = 6u; /* RGBA */
    ihdr[10] = 0u; /* deflate */
    ihdr[11] = 0u; /* adaptive filter method 0 */
    ihdr[12] = 0u; /* non-interlaced */
    png_write_chunk(png, &off, "IHDR", ihdr, 13u);
    png_write_chunk(png, &off, "IDAT", zdata, (uint32_t)zlen);
    png_write_chunk(png, &off, "IEND", NULL, 0u);

    free(zdata);
    *out_png = png;
    *out_len = off;
    return 0;
}

/* --- Full RFC 1951 Inflate Decoder (Uncompressed + Fixed + Dynamic Huffman) --- */

#define HUFF_MAX_BITS 15
#define HUFF_FAST_BITS 9
#define HUFF_FAST_SIZE (1 << HUFF_FAST_BITS)
#define HUFF_FAST_MASK (HUFF_FAST_SIZE - 1)

typedef struct {
    const uint8_t *src;
    size_t         len;
    size_t         pos;
    uint64_t       bitbuf;
    int            bitcnt;
} bit_reader_t;

static inline void br_refill(bit_reader_t *br) {
    while (br->bitcnt <= 56 && br->pos < br->len) {
        br->bitbuf |= ((uint64_t)br->src[br->pos++] << br->bitcnt);
        br->bitcnt += 8;
    }
}

static inline int br_read_bits(bit_reader_t *br, int n, uint32_t *out) {
    if (n == 0) {
        *out = 0;
        return 0;
    }
    if (br->bitcnt < n) {
        br_refill(br);
        if (br->bitcnt < n) return -1;
    }
    *out = (uint32_t)(br->bitbuf & ((UINT64_C(1) << n) - 1u));
    br->bitbuf >>= n;
    br->bitcnt -= n;
    return 0;
}

static inline void br_align_byte(bit_reader_t *br) {
    int discard = br->bitcnt & 7;
    br->bitbuf >>= discard;
    br->bitcnt -= discard;
}

static inline int br_read_aligned_bytes(bit_reader_t *br, uint8_t *dst, size_t n) {
    br_align_byte(br);
    while (n > 0 && br->bitcnt >= 8) {
        *dst++ = (uint8_t)(br->bitbuf & 0xFFu);
        br->bitbuf >>= 8;
        br->bitcnt -= 8;
        n--;
    }
    if (n > 0) {
        if (br->pos + n > br->len) return -1;
        memcpy(dst, br->src + br->pos, n);
        br->pos += n;
    }
    return 0;
}

typedef struct {
    uint16_t fast[HUFF_FAST_SIZE]; /* (sym << 4) | len; 0 if len > 9 or invalid */
    uint16_t count[HUFF_MAX_BITS + 1];
    uint16_t first_code[HUFF_MAX_BITS + 1];
    uint16_t first_sym[HUFF_MAX_BITS + 1];
    uint16_t symbols[320];
    int      max_bits;
} huff_dec_t;

static int huff_build(huff_dec_t *h, const uint8_t *lengths, int num_syms, int allow_empty) {
    memset(h, 0, sizeof(*h));
    if (num_syms > 320) return -1;

    int total_used = 0;
    int max_bits = 0;
    for (int i = 0; i < num_syms; ++i) {
        int l = (int)lengths[i];
        if (l > HUFF_MAX_BITS) return -1;
        if (l > 0) {
            h->count[l]++;
            total_used++;
            if (l > max_bits) max_bits = l;
        }
    }

    if (total_used == 0) {
        return allow_empty ? 0 : -1;
    }

    /* Check tree completeness / oversubscription */
    int left = 1;
    for (int len = 1; len <= HUFF_MAX_BITS; ++len) {
        left <<= 1;
        left -= (int)h->count[len];
        if (left < 0) return -1; /* oversubscribed */
    }
    /* RFC 1951 permits incomplete single-code tree (e.g. 1 distance code of length 1) */
    if (left > 0 && !(total_used == 1 && max_bits == 1)) {
        return -1;
    }

    uint16_t code = 0;
    uint16_t sym_off = 0;
    uint16_t next_off[HUFF_MAX_BITS + 1];
    uint16_t next_code[HUFF_MAX_BITS + 1];
    for (int len = 1; len <= HUFF_MAX_BITS; ++len) {
        code = (uint16_t)(code << 1);
        h->first_code[len] = code;
        h->first_sym[len] = sym_off;
        next_code[len] = code;
        next_off[len] = sym_off;
        code = (uint16_t)(code + h->count[len]);
        sym_off = (uint16_t)(sym_off + h->count[len]);
    }

    for (int sym = 0; sym < num_syms; ++sym) {
        int len = (int)lengths[sym];
        if (len == 0) continue;
        h->symbols[next_off[len]++] = (uint16_t)sym;
        uint32_t c = next_code[len]++;
        if (len <= HUFF_FAST_BITS) {
            uint32_t rev = bit_reverse(c, len);
            uint32_t step = 1u << len;
            uint16_t entry = (uint16_t)(((uint32_t)sym << 4) | (uint32_t)len);
            for (uint32_t idx = rev; idx < HUFF_FAST_SIZE; idx += step) {
                h->fast[idx] = entry;
            }
        }
    }

    h->max_bits = max_bits;
    return 0;
}

static inline int huff_decode(bit_reader_t *br, const huff_dec_t *h, uint32_t *out_sym) {
    if (h->max_bits == 0) return -1;
    if (br->bitcnt < HUFF_MAX_BITS) {
        br_refill(br);
    }

    uint16_t entry = h->fast[br->bitbuf & HUFF_FAST_MASK];
    int len = (int)(entry & 0x0Fu);
    if (len != 0) {
        if (br->bitcnt < len) return -1;
        br->bitbuf >>= len;
        br->bitcnt -= len;
        *out_sym = (uint32_t)(entry >> 4);
        return 0;
    }

    /* Slow path for 10..15 bit codes */
    uint32_t code = 0;
    for (int l = 1; l <= h->max_bits; ++l) {
        uint32_t bit = 0;
        if (br_read_bits(br, 1, &bit) != 0) return -1;
        code = (code << 1) | bit;
        uint32_t fc = h->first_code[l];
        uint32_t cnt = h->count[l];
        if (code >= fc && (code - fc) < cnt) {
            *out_sym = h->symbols[h->first_sym[l] + (code - fc)];
            return 0;
        }
    }
    return -1;
}

static int inflate_huff_block(bit_reader_t *br, const huff_dec_t *lit_h, const huff_dec_t *dist_h,
                              uint8_t *out, size_t out_cap, size_t *out_pos) {
    for (;;) {
        uint32_t sym = 0;
        if (huff_decode(br, lit_h, &sym) != 0) return -1;
        if (sym < 256u) {
            if (*out_pos >= out_cap) return -1;
            out[(*out_pos)++] = (uint8_t)sym;
        } else if (sym == 256u) {
            return 0;
        } else if (sym <= 285u) {
            uint32_t lidx = sym - 257u;
            uint32_t extra = 0;
            if (br_read_bits(br, (int)LEN_EXTRA[lidx], &extra) != 0) return -1;
            uint32_t length = (uint32_t)LEN_BASE[lidx] + extra;

            uint32_t dsym = 0;
            if (huff_decode(br, dist_h, &dsym) != 0 || dsym >= 30u) return -1;
            uint32_t dextra = 0;
            if (br_read_bits(br, (int)DIST_EXTRA[dsym], &dextra) != 0) return -1;
            uint32_t dist = (uint32_t)DIST_BASE[dsym] + dextra;

            if (dist == 0 || (size_t)dist > *out_pos) return -1;
            if (*out_pos + (size_t)length > out_cap) return -1;

            /* Byte-by-byte copy handles overlapping RLE distances (dist < length) */
            size_t pos = *out_pos;
            for (uint32_t k = 0; k < length; ++k) {
                out[pos + k] = out[pos - (size_t)dist + k];
            }
            *out_pos = pos + (size_t)length;
        } else {
            return -1;
        }
    }
}

static int zlib_decompress(const uint8_t *zdata, size_t zlen,
                           uint8_t *out, size_t expected_len) {
    if (zlen < 6u) return -1;
    uint8_t cmf = zdata[0];
    uint8_t flg = zdata[1];
    if ((cmf & 0x0Fu) != 8u || (cmf >> 4) > 7u) return -1;
    if ((((uint32_t)cmf << 8) | (uint32_t)flg) % 31u != 0u) return -1;
    if ((flg & 0x20u) != 0u) return -1; /* preset dictionary not used in PNG */

    bit_reader_t br;
    br.src = zdata + 2u;
    br.len = zlen - 2u;
    br.pos = 0;
    br.bitbuf = 0;
    br.bitcnt = 0;

    static const uint8_t CL_ORDER[19] = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    };

    size_t out_pos = 0;
    uint32_t bfinal = 0;

    do {
        uint32_t btype = 0;
        if (br_read_bits(&br, 1, &bfinal) != 0) return -1;
        if (br_read_bits(&br, 2, &btype) != 0) return -1;

        if (btype == 0u) {
            /* Stored / uncompressed block */
            uint8_t hdr[4];
            if (br_read_aligned_bytes(&br, hdr, 4u) != 0) return -1;
            uint16_t blen  = (uint16_t)((uint16_t)hdr[0] | ((uint16_t)hdr[1] << 8));
            uint16_t bnlen = (uint16_t)((uint16_t)hdr[2] | ((uint16_t)hdr[3] << 8));
            if ((uint16_t)(~blen) != bnlen) return -1;
            if (out_pos + (size_t)blen > expected_len) return -1;
            if (br_read_aligned_bytes(&br, out + out_pos, (size_t)blen) != 0) return -1;
            out_pos += (size_t)blen;
        } else if (btype == 1u) {
            /* Fixed Huffman block */
            uint8_t lit_lens[288];
            uint8_t dist_lens[32];
            for (int i = 0; i <= 143; ++i) lit_lens[i] = 8;
            for (int i = 144; i <= 255; ++i) lit_lens[i] = 9;
            for (int i = 256; i <= 279; ++i) lit_lens[i] = 7;
            for (int i = 280; i <= 287; ++i) lit_lens[i] = 8;
            for (int i = 0; i < 32; ++i) dist_lens[i] = 5;

            huff_dec_t lit_h, dist_h;
            if (huff_build(&lit_h, lit_lens, 288, 0) != 0 ||
                huff_build(&dist_h, dist_lens, 32, 0) != 0) {
                return -1;
            }
            if (inflate_huff_block(&br, &lit_h, &dist_h, out, expected_len, &out_pos) != 0) {
                return -1;
            }
        } else if (btype == 2u) {
            /* Dynamic Huffman block */
            uint32_t hlit = 0, hdist = 0, hclen = 0;
            if (br_read_bits(&br, 5, &hlit) != 0 ||
                br_read_bits(&br, 5, &hdist) != 0 ||
                br_read_bits(&br, 4, &hclen) != 0) {
                return -1;
            }
            hlit += 257u;
            hdist += 1u;
            hclen += 4u;
            if (hlit > 286u || hdist > 32u || hclen > 19u) return -1;

            uint8_t cl_lens[19];
            memset(cl_lens, 0, sizeof(cl_lens));
            for (uint32_t i = 0; i < hclen; ++i) {
                uint32_t v = 0;
                if (br_read_bits(&br, 3, &v) != 0) return -1;
                cl_lens[CL_ORDER[i]] = (uint8_t)v;
            }

            huff_dec_t cl_h;
            if (huff_build(&cl_h, cl_lens, 19, 0) != 0) return -1;

            uint8_t all_lens[286 + 32];
            uint32_t total = hlit + hdist;
            uint32_t idx = 0;
            while (idx < total) {
                uint32_t sym = 0;
                if (huff_decode(&br, &cl_h, &sym) != 0) return -1;
                if (sym < 16u) {
                    all_lens[idx++] = (uint8_t)sym;
                } else if (sym == 16u) {
                    if (idx == 0) return -1;
                    uint32_t rep = 0;
                    if (br_read_bits(&br, 2, &rep) != 0) return -1;
                    rep += 3u;
                    if (idx + rep > total) return -1;
                    uint8_t prev_len = all_lens[idx - 1u];
                    for (uint32_t k = 0; k < rep; ++k) all_lens[idx++] = prev_len;
                } else if (sym == 17u) {
                    uint32_t rep = 0;
                    if (br_read_bits(&br, 3, &rep) != 0) return -1;
                    rep += 3u;
                    if (idx + rep > total) return -1;
                    for (uint32_t k = 0; k < rep; ++k) all_lens[idx++] = 0;
                } else if (sym == 18u) {
                    uint32_t rep = 0;
                    if (br_read_bits(&br, 7, &rep) != 0) return -1;
                    rep += 11u;
                    if (idx + rep > total) return -1;
                    for (uint32_t k = 0; k < rep; ++k) all_lens[idx++] = 0;
                } else {
                    return -1;
                }
            }

            /* EOB symbol 256 must have non-zero code length */
            if (all_lens[256] == 0) return -1;

            huff_dec_t lit_h, dist_h;
            if (huff_build(&lit_h, all_lens, (int)hlit, 0) != 0 ||
                huff_build(&dist_h, all_lens + hlit, (int)hdist, 1) != 0) {
                return -1;
            }
            if (inflate_huff_block(&br, &lit_h, &dist_h, out, expected_len, &out_pos) != 0) {
                return -1;
            }
        } else {
            return -1;
        }
    } while (!bfinal);

    if (out_pos != expected_len) return -1;

    uint8_t adler_be[4];
    if (br_read_aligned_bytes(&br, adler_be, 4u) != 0) return -1;
    uint32_t expected_adler = rd_be32(adler_be);
    uint32_t actual_adler = adler32_calc(out, out_pos);
    if (expected_adler != actual_adler) return -1;

    return 0;
}

static inline uint8_t paeth_pred(int a, int b, int c) {
    int p = a + b - c;
    int pa = p - a; if (pa < 0) pa = -pa;
    int pb = p - b; if (pb < 0) pb = -pb;
    int pc = p - c; if (pc < 0) pc = -pc;
    if (pa <= pb && pa <= pc) return (uint8_t)a;
    if (pb <= pc) return (uint8_t)b;
    return (uint8_t)c;
}

int talon_decode_png(const uint8_t *png, size_t png_len,
                     uint8_t **out_rgba, uint32_t *out_w, uint32_t *out_h) {
    if (out_rgba) *out_rgba = NULL;
    if (out_w) *out_w = 0;
    if (out_h) *out_h = 0;
    if (!png || png_len < 33u || !out_rgba || !out_w || !out_h) {
        return -1;
    }
    if (memcmp(png, PNG_SIG, 8u) != 0) {
        return -1;
    }

    uint32_t w = 0, h = 0;
    uint8_t bit_depth = 0, color_type = 0;
    int seen_ihdr = 0, seen_idat = 0, idat_closed = 0, seen_iend = 0;

    uint8_t *idat_buf = NULL;
    size_t idat_len = 0;
    size_t idat_cap = 0;

    size_t pos = 8u;
    while (pos < png_len) {
        if (png_len - pos < 12u) {
            free(idat_buf);
            return -1;
        }
        uint32_t clen = rd_be32(png + pos);
        const uint8_t *ctype = png + pos + 4u;
        const uint8_t *cdata = png + pos + 8u;
        if ((size_t)clen > png_len - pos - 12u) {
            free(idat_buf);
            return -1;
        }
        uint32_t expected_crc = rd_be32(cdata + clen);
        uint32_t actual_crc = crc32_update(0u, ctype, (size_t)clen + 4u);
        if (expected_crc != actual_crc) {
            free(idat_buf);
            return -1;
        }

        if (memcmp(ctype, "IHDR", 4u) == 0) {
            if (seen_ihdr || clen != 13u) {
                free(idat_buf);
                return -1;
            }
            w = rd_be32(cdata + 0);
            h = rd_be32(cdata + 4);
            bit_depth  = cdata[8];
            color_type = cdata[9];
            uint8_t comp   = cdata[10];
            uint8_t filter = cdata[11];
            uint8_t inter  = cdata[12];
            if (!dims_valid(w, h) || bit_depth != 8u || comp != 0u || filter != 0u || inter != 0u ||
                (color_type != 2u && color_type != 6u && color_type != 0u && color_type != 4u)) {
                free(idat_buf);
                return -1;
            }
            seen_ihdr = 1;
        } else if (memcmp(ctype, "IDAT", 4u) == 0) {
            if (!seen_ihdr || idat_closed) {
                free(idat_buf);
                return -1;
            }
            seen_idat = 1;
            if (clen > 0) {
                if ((size_t)clen > SIZE_MAX - idat_len) {
                    free(idat_buf);
                    return -1;
                }
                if (idat_len + (size_t)clen > idat_cap) {
                    size_t new_cap = (idat_cap == 0) ? 4096u : idat_cap;
                    while (new_cap < idat_len + (size_t)clen) {
                        if (new_cap > (SIZE_MAX >> 1)) {
                            free(idat_buf);
                            return -1;
                        }
                        new_cap <<= 1;
                    }
                    uint8_t *nb = (uint8_t *)realloc(idat_buf, new_cap);
                    if (!nb) {
                        free(idat_buf);
                        return -1;
                    }
                    idat_buf = nb;
                    idat_cap = new_cap;
                }
                memcpy(idat_buf + idat_len, cdata, (size_t)clen);
                idat_len += (size_t)clen;
            }
        } else if (memcmp(ctype, "IEND", 4u) == 0) {
            if (clen != 0u) {
                free(idat_buf);
                return -1;
            }
            seen_iend = 1;
            pos += 12u + (size_t)clen;
            break;
        } else {
            if (seen_idat) {
                idat_closed = 1;
            }
            /* Reject unknown critical chunks (bit 5 of first byte == 0) */
            if ((ctype[0] & 0x20u) == 0u && memcmp(ctype, "PLTE", 4u) != 0) {
                free(idat_buf);
                return -1;
            }
        }

        pos += 12u + (size_t)clen;
    }

    if (!seen_ihdr || !seen_iend || !idat_buf || idat_len == 0) {
        free(idat_buf);
        return -1;
    }

    uint32_t bpp = 4u;
    if (color_type == 2u) bpp = 3u;
    else if (color_type == 0u) bpp = 1u;
    else if (color_type == 4u) bpp = 2u;

    size_t stride = 0;
    size_t expected_raw = 0;
    if (!checked_mul_size((size_t)w, (size_t)bpp, &stride) ||
        stride == SIZE_MAX ||
        !checked_mul_size((size_t)h, stride + 1u, &expected_raw)) {
        free(idat_buf);
        return -1;
    }
    uint8_t *raw = (uint8_t *)malloc(expected_raw);
    if (!raw) {
        free(idat_buf);
        return -1;
    }

    int zrc = zlib_decompress(idat_buf, idat_len, raw, expected_raw);
    free(idat_buf);
    if (zrc != 0) {
        free(raw);
        return -1;
    }

    /* Unfilter all 5 PNG scanline filters IN-PLACE inside `raw` (dst row y is at y*stride <= y*(stride+1)+1,
     * so writing row y never overwrites unread filter/source bytes of row y or any later row). */
    for (uint32_t y = 0; y < h; ++y) {
        const uint8_t *frow = raw + (size_t)y * (stride + 1u);
        uint8_t ftype = frow[0];
        const uint8_t *src = frow + 1u;
        uint8_t *dst = raw + (size_t)y * stride;
        const uint8_t *prev = (y > 0) ? (raw + (size_t)(y - 1u) * stride) : NULL;

        if (ftype == 0u) {
            memmove(dst, src, stride);
        } else if (ftype == 1u) {
            for (size_t i = 0; i < bpp; ++i) dst[i] = src[i];
            for (size_t i = bpp; i < stride; ++i) dst[i] = (uint8_t)(src[i] + dst[i - bpp]);
        } else if (ftype == 2u) {
            if (prev) {
                for (size_t i = 0; i < stride; ++i) dst[i] = (uint8_t)(src[i] + prev[i]);
            } else {
                memmove(dst, src, stride);
            }
        } else if (ftype == 3u) {
            for (size_t i = 0; i < stride; ++i) {
                uint32_t a = (i >= bpp) ? dst[i - bpp] : 0u;
                uint32_t b = prev ? prev[i] : 0u;
                dst[i] = (uint8_t)(src[i] + ((a + b) >> 1));
            }
        } else if (ftype == 4u) {
            for (size_t i = 0; i < stride; ++i) {
                int a = (i >= bpp) ? (int)dst[i - bpp] : 0;
                int b = prev ? (int)prev[i] : 0;
                int c = (prev && i >= bpp) ? (int)prev[i - bpp] : 0;
                dst[i] = (uint8_t)(src[i] + paeth_pred(a, b, c));
            }
        } else {
            free(raw);
            return -1;
        }
    }

    if (color_type == 6u) {
        *out_rgba = raw;
        *out_w = w;
        *out_h = h;
        return 0;
    }

    /* Convert RGB (2), Gray (0), or GrayA (4) -> RGBA */
    size_t npix = 0;
    size_t rgba_bytes = 0;
    if (!checked_mul_size((size_t)w, (size_t)h, &npix) ||
        !checked_mul_size(npix, 4u, &rgba_bytes)) {
        free(raw);
        return -1;
    }
    uint8_t *rgba = (uint8_t *)malloc(rgba_bytes);
    if (!rgba) {
        free(raw);
        return -1;
    }

    if (color_type == 2u) {
        for (size_t i = 0; i < npix; ++i) {
            rgba[i * 4u + 0u] = raw[i * 3u + 0u];
            rgba[i * 4u + 1u] = raw[i * 3u + 1u];
            rgba[i * 4u + 2u] = raw[i * 3u + 2u];
            rgba[i * 4u + 3u] = 255u;
        }
    } else if (color_type == 0u) {
        for (size_t i = 0; i < npix; ++i) {
            uint8_t g = raw[i];
            rgba[i * 4u + 0u] = g;
            rgba[i * 4u + 1u] = g;
            rgba[i * 4u + 2u] = g;
            rgba[i * 4u + 3u] = 255u;
        }
    } else {
        for (size_t i = 0; i < npix; ++i) {
            uint8_t g = raw[i * 2u + 0u];
            rgba[i * 4u + 0u] = g;
            rgba[i * 4u + 1u] = g;
            rgba[i * 4u + 2u] = g;
            rgba[i * 4u + 3u] = raw[i * 2u + 1u];
        }
    }

    free(raw);
    *out_rgba = rgba;
    *out_w = w;
    *out_h = h;
    return 0;
}

void talon_free_buf(uint8_t *ptr) {
    free(ptr);
}
