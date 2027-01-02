//! Native C11 computer vision & PNG codec FFI bindings (`native/talon_vision`)
//! with a full-featured, standards-compliant pure-Rust fallback.
//!
//! When `../../native/talon_vision/talon_vision.c` and `talon_vision.h` are present,
//! `build.rs` compiles `libtalon_vision.a` with `-O3 -std=c11 -fPIC` and activates
//! `#[cfg(has_native_vision)]`. Otherwise, the pure-Rust fallback provides full
//! functionality so `talon-core` always builds and passes tests cleanly.

#[cfg(has_native_vision)]
use std::ffi::c_int;
#[cfg(has_native_vision)]
use std::ptr;

use crate::types::{FrameDiff, FrameRgba, Rect, SomBox, TalonError, TemplateMatch};

/// C ABI struct matching `talon_box_t` in `native/talon_vision/talon_vision.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
#[allow(non_camel_case_types)]
pub struct talon_box_t {
    pub id: u32,
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub score: f32,
    pub kind: u32,
}

/// C ABI struct matching `talon_diff_t` in `native/talon_vision/talon_vision.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
#[allow(non_camel_case_types)]
pub struct talon_diff_t {
    pub mad: f64,
    pub ssim: f64,
    pub changed_ratio: f64,
    pub diff_x: i32,
    pub diff_y: i32,
    pub diff_w: i32,
    pub diff_h: i32,
}

/// C ABI struct matching `talon_match_t` in `native/talon_vision/talon_vision.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
#[allow(non_camel_case_types)]
pub struct talon_match_t {
    pub found: i32,
    pub x: i32,
    pub y: i32,
    pub score: f64,
}

#[cfg(has_native_vision)]
extern "C" {
    pub fn talon_frame_diff(
        a_rgba: *const u8,
        b_rgba: *const u8,
        w: u32,
        h: u32,
        pixel_thresh: u8,
    ) -> talon_diff_t;

    pub fn talon_detect_ui_boxes(
        rgba: *const u8,
        w: u32,
        h: u32,
        out_boxes: *mut talon_box_t,
        max_boxes: usize,
    ) -> usize;

    pub fn talon_render_som(
        rgba: *mut u8,
        w: u32,
        h: u32,
        boxes: *const talon_box_t,
        count: usize,
    );

    pub fn talon_match_template(
        hay_rgba: *const u8,
        hw: u32,
        hh: u32,
        ndl_rgba: *const u8,
        nw: u32,
        nh: u32,
        min_score: f64,
    ) -> talon_match_t;

    pub fn talon_resize_rgba(
        src_rgba: *const u8,
        sw: u32,
        sh: u32,
        dst_rgba: *mut u8,
        dw: u32,
        dh: u32,
    );

    pub fn talon_encode_png(
        rgba: *const u8,
        w: u32,
        h: u32,
        out_png: *mut *mut u8,
        out_len: *mut usize,
    ) -> c_int;

    pub fn talon_decode_png(
        png: *const u8,
        png_len: usize,
        out_rgba: *mut *mut u8,
        out_w: *mut u32,
        out_h: *mut u32,
    ) -> c_int;

    pub fn talon_free_buf(ptr: *mut u8);
}

#[cfg(has_native_vision)]
struct CBufferGuard(*mut u8);

#[cfg(has_native_vision)]
impl Drop for CBufferGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: pointer was allocated by libtalon_vision and owned by this guard.
            unsafe { talon_free_buf(self.0) };
        }
    }
}

/// Returns `true` when `libtalon_vision.a` (native C11) was compiled and linked into this binary.
pub const fn is_native_vision_enabled() -> bool {
    cfg!(has_native_vision)
}

/// Computes pixel difference metrics (MAD, tile SSIM, changed ratio, and dirty bounding box)
/// between two same-sized RGBA frames.
pub fn frame_diff(a: &FrameRgba, b: &FrameRgba, pixel_thresh: u8) -> Result<FrameDiff, TalonError> {
    a.validate()?;
    b.validate()?;
    if a.width != b.width || a.height != b.height {
        return Err(TalonError::InvalidArgument(format!(
            "frame_diff dimension mismatch: {}x{} vs {}x{}",
            a.width, a.height, b.width, b.height
        )));
    }
    if a.width == 0 || a.height == 0 {
        return Ok(FrameDiff {
            mad: 0.0,
            ssim: 1.0,
            changed_ratio: 0.0,
            diff_rect: Rect::default(),
        });
    }

    #[cfg(has_native_vision)]
    {
        // SAFETY: both slices are validated to length w * h * 4 and non-empty.
        let d = unsafe {
            talon_frame_diff(
                a.data.as_ptr(),
                b.data.as_ptr(),
                a.width,
                a.height,
                pixel_thresh,
            )
        };
        Ok(FrameDiff {
            mad: d.mad,
            ssim: d.ssim,
            changed_ratio: d.changed_ratio,
            diff_rect: Rect::new(d.diff_x, d.diff_y, d.diff_w, d.diff_h),
        })
    }

    #[cfg(not(has_native_vision))]
    {
        let d = fallback::frame_diff(&a.data, &b.data, a.width, a.height, pixel_thresh);
        Ok(FrameDiff {
            mad: d.mad,
            ssim: d.ssim,
            changed_ratio: d.changed_ratio,
            diff_rect: Rect::new(d.diff_x, d.diff_y, d.diff_w, d.diff_h),
        })
    }
}

/// Detects interactive UI element bounding boxes via edge & connected-component analysis.
pub fn detect_ui_boxes(frame: &FrameRgba, max_boxes: usize) -> Result<Vec<SomBox>, TalonError> {
    frame.validate()?;
    let cap = max_boxes.min(4096);
    if cap == 0 || frame.width == 0 || frame.height == 0 {
        return Ok(Vec::new());
    }

    let mut raw = vec![
        talon_box_t {
            id: 0,
            x: 0,
            y: 0,
            w: 0,
            h: 0,
            score: 0.0,
            kind: 0,
        };
        cap
    ];

    #[cfg(has_native_vision)]
    let count = {
        // SAFETY: `frame.data` is validated for w*h*4 and `raw` has capacity `cap`.
        unsafe {
            talon_detect_ui_boxes(
                frame.data.as_ptr(),
                frame.width,
                frame.height,
                raw.as_mut_ptr(),
                cap,
            )
        }
    };

    #[cfg(not(has_native_vision))]
    let count = fallback::detect_ui_boxes(&frame.data, frame.width, frame.height, &mut raw);

    let count = count.min(cap);
    Ok(raw[..count]
        .iter()
        .map(|b| SomBox {
            id: b.id,
            bounds: Rect::new(b.x, b.y, b.w, b.h),
            score: b.score,
            kind: b.kind,
            label: None,
            role: Some(SomBox::kind_to_role(b.kind)),
        })
        .collect())
}

/// Renders Set-of-Mark (SoM) colored outlines and numeric pill badges onto `frame` in-place.
pub fn render_som(frame: &mut FrameRgba, boxes: &[SomBox]) -> Result<(), TalonError> {
    frame.validate()?;
    if boxes.is_empty() || frame.width == 0 || frame.height == 0 {
        return Ok(());
    }

    let raw: Vec<talon_box_t> = boxes
        .iter()
        .map(|b| talon_box_t {
            id: b.id,
            x: b.bounds.x,
            y: b.bounds.y,
            w: b.bounds.w,
            h: b.bounds.h,
            score: b.score,
            kind: b.kind,
        })
        .collect();

    #[cfg(has_native_vision)]
    {
        // SAFETY: `frame.data` is validated mutable w*h*4 buffer, `raw` has `raw.len()` elements.
        unsafe {
            talon_render_som(
                frame.data.as_mut_ptr(),
                frame.width,
                frame.height,
                raw.as_ptr(),
                raw.len(),
            );
        }
    }

    #[cfg(not(has_native_vision))]
    {
        fallback::render_som(&mut frame.data, frame.width, frame.height, &raw);
    }

    Ok(())
}

/// Locates `needle` inside `haystack` using grayscale normalized cross-correlation (NCC).
pub fn match_template(
    haystack: &FrameRgba,
    needle: &FrameRgba,
    min_score: f64,
) -> Result<TemplateMatch, TalonError> {
    haystack.validate()?;
    needle.validate()?;
    if needle.width == 0
        || needle.height == 0
        || haystack.width == 0
        || haystack.height == 0
        || needle.width > haystack.width
        || needle.height > haystack.height
    {
        return Ok(TemplateMatch {
            found: false,
            x: 0,
            y: 0,
            score: 0.0,
        });
    }

    #[cfg(has_native_vision)]
    let m = {
        // SAFETY: both buffers are validated non-empty and needle fits in haystack.
        unsafe {
            talon_match_template(
                haystack.data.as_ptr(),
                haystack.width,
                haystack.height,
                needle.data.as_ptr(),
                needle.width,
                needle.height,
                min_score,
            )
        }
    };

    #[cfg(not(has_native_vision))]
    let m = fallback::match_template(
        &haystack.data,
        haystack.width,
        haystack.height,
        &needle.data,
        needle.width,
        needle.height,
        min_score,
    );

    Ok(TemplateMatch {
        found: m.found != 0,
        x: m.x,
        y: m.y,
        score: m.score,
    })
}

/// Resizes an RGBA frame to `(dst_w, dst_h)` using smooth bilinear interpolation.
pub fn resize_rgba(src: &FrameRgba, dst_w: u32, dst_h: u32) -> Result<FrameRgba, TalonError> {
    src.validate()?;
    if src.width == 0 || src.height == 0 || dst_w == 0 || dst_h == 0 {
        return Err(TalonError::InvalidArgument(
            "resize_rgba requires non-zero source and destination dimensions".to_string(),
        ));
    }
    let dst_len = FrameRgba::expected_byte_len(dst_w, dst_h)?;
    let mut dst = vec![0u8; dst_len];

    #[cfg(has_native_vision)]
    {
        // SAFETY: source and destination buffers match their exact w*h*4 dimensions.
        unsafe {
            talon_resize_rgba(
                src.data.as_ptr(),
                src.width,
                src.height,
                dst.as_mut_ptr(),
                dst_w,
                dst_h,
            );
        }
    }

    #[cfg(not(has_native_vision))]
    {
        fallback::resize_rgba(&src.data, src.width, src.height, &mut dst, dst_w, dst_h);
    }

    Ok(FrameRgba {
        width: dst_w,
        height: dst_h,
        data: dst,
    })
}

/// Encodes an RGBA frame into a standards-compliant PNG byte stream.
pub fn encode_png(frame: &FrameRgba) -> Result<Vec<u8>, TalonError> {
    frame.validate()?;
    if frame.width == 0 || frame.height == 0 {
        return Err(TalonError::InvalidArgument(
            "encode_png requires non-zero width and height".to_string(),
        ));
    }

    #[cfg(has_native_vision)]
    {
        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        // SAFETY: `frame.data` is validated for w*h*4; returned pointer is freed by `CBufferGuard`.
        let rc = unsafe {
            talon_encode_png(
                frame.data.as_ptr(),
                frame.width,
                frame.height,
                &mut out_ptr,
                &mut out_len,
            )
        };
        let _guard = CBufferGuard(out_ptr);
        if rc != 0 || out_ptr.is_null() || out_len == 0 {
            return Err(TalonError::Vision(format!(
                "native talon_encode_png failed with code {}",
                rc
            )));
        }
        // SAFETY: `out_ptr` is non-null and valid for `out_len` bytes until `_guard` drops.
        let bytes = unsafe { std::slice::from_raw_parts(out_ptr, out_len) }.to_vec();
        Ok(bytes)
    }

    #[cfg(not(has_native_vision))]
    {
        fallback::encode_png(&frame.data, frame.width, frame.height)
    }
}

/// Decodes a PNG byte stream (8-bit RGB or RGBA) into a [`FrameRgba`].
pub fn decode_png(png_bytes: &[u8]) -> Result<FrameRgba, TalonError> {
    if png_bytes.is_empty() {
        return Err(TalonError::Vision("cannot decode empty PNG buffer".to_string()));
    }

    #[cfg(has_native_vision)]
    {
        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_w: u32 = 0;
        let mut out_h: u32 = 0;
        // SAFETY: `png_bytes` is a valid slice; returned buffer is freed by `CBufferGuard`.
        let rc = unsafe {
            talon_decode_png(
                png_bytes.as_ptr(),
                png_bytes.len(),
                &mut out_ptr,
                &mut out_w,
                &mut out_h,
            )
        };
        let _guard = CBufferGuard(out_ptr);
        if rc != 0 || out_ptr.is_null() || out_w == 0 || out_h == 0 {
            return Err(TalonError::Vision(format!(
                "native talon_decode_png failed with code {}",
                rc
            )));
        }
        let byte_len = FrameRgba::expected_byte_len(out_w, out_h)?;
        // SAFETY: `out_ptr` holds `out_w * out_h * 4` RGBA bytes until `_guard` drops.
        let data = unsafe { std::slice::from_raw_parts(out_ptr, byte_len) }.to_vec();
        Ok(FrameRgba {
            width: out_w,
            height: out_h,
            data,
        })
    }

    #[cfg(not(has_native_vision))]
    {
        fallback::decode_png(png_bytes)
    }
}

#[cfg(any(not(has_native_vision), test))]
mod fallback {
    use super::{talon_box_t, talon_diff_t, talon_match_t};
    use crate::types::{FrameRgba, TalonError};

    fn luma(rgba: &[u8], idx: usize) -> f64 {
        0.299 * f64::from(rgba[idx])
            + 0.587 * f64::from(rgba[idx + 1])
            + 0.114 * f64::from(rgba[idx + 2])
    }

    pub fn frame_diff(a: &[u8], b: &[u8], w: u32, h: u32, pixel_thresh: u8) -> talon_diff_t {
        let wu = w as usize;
        let hu = h as usize;
        let total_pixels = wu * hu;
        if total_pixels == 0 {
            return talon_diff_t {
                mad: 0.0,
                ssim: 1.0,
                changed_ratio: 0.0,
                diff_x: 0,
                diff_y: 0,
                diff_w: 0,
                diff_h: 0,
            };
        }

        let mut abs_sum: u64 = 0;
        let mut changed: usize = 0;
        let mut min_x = wu;
        let mut min_y = hu;
        let mut max_x: usize = 0;
        let mut max_y: usize = 0;

        for y in 0..hu {
            for x in 0..wu {
                let idx = (y * wu + x) * 4;
                let dr = (a[idx] as i32 - b[idx] as i32).unsigned_abs();
                let dg = (a[idx + 1] as i32 - b[idx + 1] as i32).unsigned_abs();
                let db = (a[idx + 2] as i32 - b[idx + 2] as i32).unsigned_abs();
                abs_sum += u64::from(dr + dg + db);
                let max_ch = dr.max(dg).max(db);
                if max_ch > u32::from(pixel_thresh) {
                    changed += 1;
                    if x < min_x {
                        min_x = x;
                    }
                    if y < min_y {
                        min_y = y;
                    }
                    if x > max_x {
                        max_x = x;
                    }
                    if y > max_y {
                        max_y = y;
                    }
                }
            }
        }

        let mad = (abs_sum as f64) / ((total_pixels as f64) * 3.0);
        let changed_ratio = (changed as f64) / (total_pixels as f64);

        // Compute 8x8 tile SSIM over luminance.
        const C1: f64 = 6.5025; // (0.01 * 255)^2
        const C2: f64 = 58.5225; // (0.03 * 255)^2
        let mut ssim_sum = 0.0;
        let mut tile_count = 0usize;

        let mut ty = 0;
        while ty < hu {
            let bh = (hu - ty).min(8);
            let mut tx = 0;
            while tx < wu {
                let bw = (wu - tx).min(8);
                let n = (bw * bh) as f64;
                let mut sum_a = 0.0;
                let mut sum_b = 0.0;
                for y in ty..(ty + bh) {
                    for x in tx..(tx + bw) {
                        let idx = (y * wu + x) * 4;
                        sum_a += luma(a, idx);
                        sum_b += luma(b, idx);
                    }
                }
                let mean_a = sum_a / n;
                let mean_b = sum_b / n;
                let mut var_a = 0.0;
                let mut var_b = 0.0;
                let mut cov_ab = 0.0;
                for y in ty..(ty + bh) {
                    for x in tx..(tx + bw) {
                        let idx = (y * wu + x) * 4;
                        let da = luma(a, idx) - mean_a;
                        let db = luma(b, idx) - mean_b;
                        var_a += da * da;
                        var_b += db * db;
                        cov_ab += da * db;
                    }
                }
                var_a /= n;
                var_b /= n;
                cov_ab /= n;
                let num = (2.0 * mean_a * mean_b + C1) * (2.0 * cov_ab + C2);
                let den = (mean_a * mean_a + mean_b * mean_b + C1) * (var_a + var_b + C2);
                ssim_sum += num / den;
                tile_count += 1;
                tx += 8;
            }
            ty += 8;
        }

        let ssim = if tile_count > 0 {
            (ssim_sum / (tile_count as f64)).clamp(-1.0, 1.0)
        } else {
            1.0
        };

        let (diff_x, diff_y, diff_w, diff_h) = if changed > 0 {
            (
                min_x as i32,
                min_y as i32,
                (max_x - min_x + 1) as i32,
                (max_y - min_y + 1) as i32,
            )
        } else {
            (0, 0, 0, 0)
        };

        talon_diff_t {
            mad,
            ssim,
            changed_ratio,
            diff_x,
            diff_y,
            diff_w,
            diff_h,
        }
    }

    pub fn detect_ui_boxes(rgba: &[u8], w: u32, h: u32, out_boxes: &mut [talon_box_t]) -> usize {
        let wu = w as usize;
        let hu = h as usize;
        if wu < 16 || hu < 16 || out_boxes.is_empty() {
            return 0;
        }

        let mut gray = vec![0i32; wu * hu];
        for (px, dst) in rgba.as_chunks::<4>().0.iter().zip(gray.iter_mut()) {
            *dst = (77 * i32::from(px[0]) + 150 * i32::from(px[1]) + 29 * i32::from(px[2])) >> 8;
        }

        let mut edges = vec![0u8; wu * hu];
        for y in 1..(hu - 1) {
            for x in 1..(wu - 1) {
                let p = |dx: isize, dy: isize| -> i32 {
                    gray[((y as isize + dy) as usize) * wu + ((x as isize + dx) as usize)]
                };
                let gx = -p(-1, -1) + p(1, -1) - 2 * p(-1, 0) + 2 * p(1, 0) - p(-1, 1) + p(1, 1);
                let gy = -p(-1, -1) - 2 * p(0, -1) - p(1, -1) + p(-1, 1) + 2 * p(0, 1) + p(1, 1);
                if gx.abs() + gy.abs() >= 70 {
                    edges[y * wu + x] = 1;
                }
            }
        }

        // Light 3x3 morphological dilation to bridge widget borders cleanly.
        let mut dilated = vec![0u8; wu * hu];
        for y in 1..(hu - 1) {
            for x in 1..(wu - 1) {
                if edges[y * wu + x] == 1 {
                    for dy in -1..=1isize {
                        for dx in -1..=1isize {
                            let ny = (y as isize + dy) as usize;
                            let nx = (x as isize + dx) as usize;
                            dilated[ny * wu + nx] = 1;
                        }
                    }
                }
            }
        }

        let mut visited = vec![false; wu * hu];
        let mut stack = Vec::new();
        let frame_area = (wu * hu) as f64;
        let mut candidates: Vec<talon_box_t> = Vec::new();

        for y in 0..hu {
            for x in 0..wu {
                let start = y * wu + x;
                if dilated[start] == 0 || visited[start] {
                    continue;
                }
                visited[start] = true;
                stack.clear();
                stack.push((x, y));

                let mut min_x = x;
                let mut max_x = x;
                let mut min_y = y;
                let mut max_y = y;
                let mut edge_count = 0usize;

                while let Some((cx, cy)) = stack.pop() {
                    if cx < min_x {
                        min_x = cx;
                    }
                    if cx > max_x {
                        max_x = cx;
                    }
                    if cy < min_y {
                        min_y = cy;
                    }
                    if cy > max_y {
                        max_y = cy;
                    }
                    edge_count += 1;

                    let neighbors = [
                        (cx.wrapping_sub(1), cy),
                        (cx + 1, cy),
                        (cx, cy.wrapping_sub(1)),
                        (cx, cy + 1),
                    ];
                    for (nx, ny) in neighbors {
                        if nx < wu && ny < hu {
                            let ni = ny * wu + nx;
                            if dilated[ni] == 1 && !visited[ni] {
                                visited[ni] = true;
                                stack.push((nx, ny));
                            }
                        }
                    }
                }

                let bw = max_x - min_x + 1;
                let bh = max_y - min_y + 1;
                if bw < 12 || bh < 10 {
                    continue;
                }
                let area = (bw * bh) as f64;
                if area > frame_area * 0.92 {
                    continue;
                }
                let aspect = (bw as f64) / (bh as f64);
                let kind = if bh <= 52 && (1.5..=6.0).contains(&aspect) {
                    1 // button
                } else if bh <= 48 && aspect > 6.0 {
                    2 // input
                } else if bw <= 64 && bh <= 64 && (0.65..=1.5).contains(&aspect) {
                    4 // icon
                } else if bh <= 26 && aspect >= 2.0 {
                    5 // text_line
                } else {
                    3 // panel
                };
                let density = (edge_count as f64) / area;
                let score = (0.5 + 0.5 * density.min(1.0)) as f32;
                candidates.push(talon_box_t {
                    id: 0,
                    x: min_x as i32,
                    y: min_y as i32,
                    w: bw as i32,
                    h: bh as i32,
                    score,
                    kind,
                });
            }
        }

        // Sort top-to-bottom, then left-to-right.
        candidates.sort_by(|a, b| a.y.cmp(&b.y).then_with(|| a.x.cmp(&b.x)));

        let count = candidates.len().min(out_boxes.len());
        for (i, box_item) in candidates.into_iter().take(count).enumerate() {
            out_boxes[i] = talon_box_t {
                id: (i as u32) + 1,
                ..box_item
            };
        }
        count
    }

    // Crisp 5x7 bitmap digits '0'-'9' (each row is 5 MSB bits in bit 4..0).
    const FONT_5X7: [[u8; 7]; 10] = [
        [0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110], // 0
        [0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110], // 1
        [0b01110, 0b10001, 0b00001, 0b00010, 0b00100, 0b01000, 0b11111], // 2
        [0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110], // 3
        [0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010], // 4
        [0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110], // 5
        [0b01110, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b01110], // 6
        [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000], // 7
        [0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110], // 8
        [0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110], // 9
    ];

    fn put_px(rgba: &mut [u8], w: u32, h: u32, x: i32, y: i32, color: [u8; 4]) {
        if x < 0 || y < 0 || x >= w as i32 || y >= h as i32 {
            return;
        }
        let idx = ((y as usize) * (w as usize) + (x as usize)) * 4;
        rgba[idx..idx + 4].copy_from_slice(&color);
    }

    pub fn render_som(rgba: &mut [u8], w: u32, h: u32, boxes: &[talon_box_t]) {
        const PALETTE: [[u8; 4]; 6] = [
            [255, 87, 34, 255],  // unknown: vibrant orange
            [16, 185, 129, 255], // button: emerald
            [59, 130, 246, 255], // input: cobalt blue
            [168, 85, 247, 255], // panel: violet
            [245, 158, 11, 255], // icon: amber
            [236, 72, 153, 255], // text_line: magenta
        ];

        for b in boxes {
            if b.w <= 0 || b.h <= 0 {
                continue;
            }
            let color = PALETTE[(b.kind as usize) % PALETTE.len()];
            let x0 = b.x;
            let y0 = b.y;
            let x1 = b.x.saturating_add(b.w).saturating_sub(1);
            let y1 = b.y.saturating_add(b.h).saturating_sub(1);

            // 2px crisp border
            for t in 0..2 {
                let lx0 = x0.saturating_add(t).max(0);
                let lx1 = x1.saturating_sub(t).min((w as i32).saturating_sub(1));
                for x in lx0..=lx1 {
                    put_px(rgba, w, h, x, y0.saturating_add(t), color);
                    put_px(rgba, w, h, x, y1.saturating_sub(t), color);
                }
                let ly0 = y0.saturating_add(t).max(0);
                let ly1 = y1.saturating_sub(t).min((h as i32).saturating_sub(1));
                for y in ly0..=ly1 {
                    put_px(rgba, w, h, x0.saturating_add(t), y, color);
                    put_px(rgba, w, h, x1.saturating_sub(t), y, color);
                }
            }

            // Pill badge with decimal ID
            let digits = b.id.to_string();
            let pill_w = (digits.len() as i32).saturating_mul(6).saturating_add(4);
            let pill_h = 11;
            let px = x0.clamp(0, (w as i32).saturating_sub(pill_w).max(0));
            let py = y0.clamp(0, (h as i32).saturating_sub(pill_h).max(0));

            for dy in 0..pill_h {
                for dx in 0..pill_w {
                    put_px(rgba, w, h, px + dx, py + dy, [15, 23, 42, 255]);
                }
            }
            for (d_idx, ch) in digits.bytes().enumerate() {
                if !ch.is_ascii_digit() {
                    continue;
                }
                let glyph = &FONT_5X7[(ch - b'0') as usize];
                let gx = px + 2 + (d_idx as i32) * 6;
                let gy = py + 2;
                for (row_idx, &bits) in glyph.iter().enumerate() {
                    for col in 0..5 {
                        if (bits >> (4 - col)) & 1 == 1 {
                            put_px(
                                rgba,
                                w,
                                h,
                                gx + col,
                                gy + (row_idx as i32),
                                [255, 255, 255, 255],
                            );
                        }
                    }
                }
            }
        }
    }

    pub fn match_template(
        hay_rgba: &[u8],
        hw: u32,
        hh: u32,
        ndl_rgba: &[u8],
        nw: u32,
        nh: u32,
        min_score: f64,
    ) -> talon_match_t {
        let hwu = hw as usize;
        let hhu = hh as usize;
        let nwu = nw as usize;
        let nhu = nh as usize;
        if nwu == 0 || nhu == 0 || nwu > hwu || nhu > hhu {
            return talon_match_t {
                found: 0,
                x: 0,
                y: 0,
                score: 0.0,
            };
        }

        let hay_luma: Vec<f64> = (0..(hwu * hhu)).map(|i| luma(hay_rgba, i * 4)).collect();
        let ndl_luma: Vec<f64> = (0..(nwu * nhu)).map(|i| luma(ndl_rgba, i * 4)).collect();

        let n_px = (nwu * nhu) as f64;
        let ndl_mean = ndl_luma.iter().sum::<f64>() / n_px;
        let ndl_zm: Vec<f64> = ndl_luma.iter().map(|&v| v - ndl_mean).collect();
        let ndl_norm_sq: f64 = ndl_zm.iter().map(|v| v * v).sum();
        if ndl_norm_sq < 1e-9 {
            return talon_match_t {
                found: 0,
                x: 0,
                y: 0,
                score: 0.0,
            };
        }
        let ndl_norm = ndl_norm_sq.sqrt();

        let mut best_score = f64::NEG_INFINITY;
        let mut best_x = 0i32;
        let mut best_y = 0i32;

        for y in 0..=(hhu - nhu) {
            for x in 0..=(hwu - nwu) {
                let mut sum_h = 0.0;
                for ny in 0..nhu {
                    let row = (y + ny) * hwu + x;
                    for nx in 0..nwu {
                        sum_h += hay_luma[row + nx];
                    }
                }
                let mean_h = sum_h / n_px;

                let mut dot = 0.0;
                let mut h_norm_sq = 0.0;
                for ny in 0..nhu {
                    let h_row = (y + ny) * hwu + x;
                    let n_row = ny * nwu;
                    for nx in 0..nwu {
                        let hv = hay_luma[h_row + nx] - mean_h;
                        dot += hv * ndl_zm[n_row + nx];
                        h_norm_sq += hv * hv;
                    }
                }
                if h_norm_sq < 1e-9 {
                    continue;
                }
                let score = dot / (h_norm_sq.sqrt() * ndl_norm);
                if score > best_score {
                    best_score = score;
                    best_x = x as i32;
                    best_y = y as i32;
                }
            }
        }

        if best_score.is_finite() && best_score >= min_score {
            talon_match_t {
                found: 1,
                x: best_x,
                y: best_y,
                score: best_score,
            }
        } else {
            talon_match_t {
                found: 0,
                x: best_x,
                y: best_y,
                score: if best_score.is_finite() { best_score } else { 0.0 },
            }
        }
    }

    pub fn resize_rgba(src: &[u8], sw: u32, sh: u32, dst: &mut [u8], dw: u32, dh: u32) {
        let swu = sw as usize;
        let shu = sh as usize;
        let dwu = dw as usize;
        let dhu = dh as usize;

        for y in 0..dhu {
            let fy = if dhu > 1 {
                (y as f64) * ((shu - 1) as f64) / ((dhu - 1) as f64)
            } else {
                0.0
            };
            let y0 = (fy.floor() as usize).min(shu - 1);
            let y1 = (y0 + 1).min(shu - 1);
            let wy = fy - (y0 as f64);

            for x in 0..dwu {
                let fx = if dwu > 1 {
                    (x as f64) * ((swu - 1) as f64) / ((dwu - 1) as f64)
                } else {
                    0.0
                };
                let x0 = (fx.floor() as usize).min(swu - 1);
                let x1 = (x0 + 1).min(swu - 1);
                let wx = fx - (x0 as f64);

                let i00 = (y0 * swu + x0) * 4;
                let i10 = (y0 * swu + x1) * 4;
                let i01 = (y1 * swu + x0) * 4;
                let i11 = (y1 * swu + x1) * 4;
                let out_i = (y * dwu + x) * 4;

                for c in 0..4 {
                    let top = f64::from(src[i00 + c]) * (1.0 - wx) + f64::from(src[i10 + c]) * wx;
                    let bot = f64::from(src[i01 + c]) * (1.0 - wx) + f64::from(src[i11 + c]) * wx;
                    let val = top * (1.0 - wy) + bot * wy;
                    dst[out_i + c] = val.round().clamp(0.0, 255.0) as u8;
                }
            }
        }
    }

    // ---- Pure-Rust PNG Encoder & Full RFC 1950 / RFC 1951 PNG Decoder ----

    const PNG_SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];

    fn crc32_ieee(data: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                if crc & 1 != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }

    fn adler32(data: &[u8]) -> u32 {
        const MOD: u32 = 65521;
        let mut s1: u32 = 1;
        let mut s2: u32 = 0;
        for &b in data {
            s1 = (s1 + u32::from(b)) % MOD;
            s2 = (s2 + s1) % MOD;
        }
        (s2 << 16) | s1
    }

    fn write_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], payload: &[u8]) {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        let crc_start = out.len();
        out.extend_from_slice(chunk_type);
        out.extend_from_slice(payload);
        let crc = crc32_ieee(&out[crc_start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    }

    pub fn encode_png(rgba: &[u8], w: u32, h: u32) -> Result<Vec<u8>, TalonError> {
        let stride = (w as usize) * 4;
        let mut raw_scanlines = Vec::with_capacity((stride + 1) * (h as usize));
        for y in 0..(h as usize) {
            raw_scanlines.push(0u8); // Filter type 0 (None)
            raw_scanlines.extend_from_slice(&rgba[y * stride..(y + 1) * stride]);
        }

        // RFC 1950 zlib stream containing stored deflate blocks (BTYPE=00).
        let mut zlib = Vec::with_capacity(raw_scanlines.len() + (raw_scanlines.len() / 65535 + 1) * 5 + 6);
        zlib.push(0x78); // CMF: deflate, 32K window
        zlib.push(0x01); // FLG: FCHECK so (0x78*256 + 0x01) % 31 == 0

        let mut offset = 0usize;
        loop {
            let remaining = raw_scanlines.len() - offset;
            let block_len = remaining.min(65535);
            let is_final = offset + block_len >= raw_scanlines.len();
            zlib.push(if is_final { 0x01 } else { 0x00 });
            let len16 = block_len as u16;
            let nlen16 = !len16;
            zlib.extend_from_slice(&len16.to_le_bytes());
            zlib.extend_from_slice(&nlen16.to_le_bytes());
            zlib.extend_from_slice(&raw_scanlines[offset..offset + block_len]);
            offset += block_len;
            if is_final {
                break;
            }
        }
        zlib.extend_from_slice(&adler32(&raw_scanlines).to_be_bytes());

        let mut out = Vec::with_capacity(zlib.len() + 64);
        out.extend_from_slice(&PNG_SIG);

        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&w.to_be_bytes());
        ihdr[4..8].copy_from_slice(&h.to_be_bytes());
        ihdr[8] = 8; // bit depth
        ihdr[9] = 6; // color type RGBA
        ihdr[10] = 0; // compression
        ihdr[11] = 0; // filter
        ihdr[12] = 0; // interlace
        write_chunk(&mut out, b"IHDR", &ihdr);
        write_chunk(&mut out, b"IDAT", &zlib);
        write_chunk(&mut out, b"IEND", &[]);
        Ok(out)
    }

    struct BitReader<'a> {
        data: &'a [u8],
        byte_pos: usize,
        bit_buf: u32,
        bit_cnt: u32,
    }

    impl<'a> BitReader<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self {
                data,
                byte_pos: 0,
                bit_buf: 0,
                bit_cnt: 0,
            }
        }

        fn ensure_bits(&mut self, n: u32) -> Result<(), TalonError> {
            while self.bit_cnt < n {
                if self.byte_pos >= self.data.len() {
                    return Err(TalonError::Vision("unexpected EOF in deflate stream".into()));
                }
                self.bit_buf |= u32::from(self.data[self.byte_pos]) << self.bit_cnt;
                self.byte_pos += 1;
                self.bit_cnt += 8;
            }
            Ok(())
        }

        fn read_bits(&mut self, n: u32) -> Result<u32, TalonError> {
            if n == 0 {
                return Ok(0);
            }
            self.ensure_bits(n)?;
            let mask = (1u32 << n) - 1;
            let val = self.bit_buf & mask;
            self.bit_buf >>= n;
            self.bit_cnt -= n;
            Ok(val)
        }

        fn align_to_byte(&mut self) {
            let drop_bits = self.bit_cnt % 8;
            self.bit_buf >>= drop_bits;
            self.bit_cnt -= drop_bits;
        }

        fn read_aligned_bytes(&mut self, n: usize) -> Result<Vec<u8>, TalonError> {
            let mut out = Vec::with_capacity(n);
            while self.bit_cnt >= 8 && out.len() < n {
                out.push((self.bit_buf & 0xFF) as u8);
                self.bit_buf >>= 8;
                self.bit_cnt -= 8;
            }
            let rem = n - out.len();
            if self.byte_pos + rem > self.data.len() {
                return Err(TalonError::Vision(
                    "unexpected EOF reading stored deflate block".into(),
                ));
            }
            out.extend_from_slice(&self.data[self.byte_pos..self.byte_pos + rem]);
            self.byte_pos += rem;
            Ok(out)
        }
    }

    struct HuffTree {
        counts: [u16; 16],
        symbols: Vec<u16>,
    }

    impl HuffTree {
        fn from_lengths(lengths: &[u8]) -> Result<Self, TalonError> {
            let mut counts = [0u16; 16];
            for &len in lengths {
                if len > 15 {
                    return Err(TalonError::Vision("invalid Huffman code length > 15".into()));
                }
                if len > 0 {
                    counts[len as usize] += 1;
                }
            }
            // Reject oversubscribed Huffman trees (RFC 1951 Section 3.2.2)
            let mut left: i32 = 1;
            for &c in &counts[1..=15] {
                left = (left << 1) - i32::from(c);
                if left < 0 {
                    return Err(TalonError::Vision("oversubscribed Huffman tree".into()));
                }
            }
            let mut offs = [0usize; 16];
            let mut total = 0usize;
            for bits in 1..=15 {
                offs[bits] = total;
                total += counts[bits] as usize;
            }
            let mut symbols = vec![0u16; total];
            for (sym, &len) in lengths.iter().enumerate() {
                if len > 0 {
                    let l = len as usize;
                    symbols[offs[l]] = sym as u16;
                    offs[l] += 1;
                }
            }
            Ok(Self { counts, symbols })
        }

        fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, TalonError> {
            let mut code: i32 = 0;
            let mut first: i32 = 0;
            let mut index: usize = 0;
            for len in 1..=15 {
                code |= reader.read_bits(1)? as i32;
                let count = self.counts[len] as i32;
                if code - count < first {
                    return Ok(self.symbols[index + (code - first) as usize]);
                }
                index += count as usize;
                first = (first + count) << 1;
                code <<= 1;
            }
            Err(TalonError::Vision("invalid Huffman code in deflate stream".into()))
        }
    }

    fn zlib_decompress(zlib: &[u8], max_out: usize) -> Result<Vec<u8>, TalonError> {
        if zlib.len() < 6 {
            return Err(TalonError::Vision("zlib stream too short".into()));
        }
        let cmf = zlib[0];
        let flg = zlib[1];
        if (cmf & 0x0F) != 8 {
            return Err(TalonError::Vision("unsupported zlib compression method".into()));
        }
        if ((u16::from(cmf) << 8) | u16::from(flg)) % 31 != 0 {
            return Err(TalonError::Vision("invalid zlib header checksum".into()));
        }
        if (flg & 0x20) != 0 {
            return Err(TalonError::Vision("preset zlib dictionary not supported".into()));
        }

        let deflate_payload = &zlib[2..zlib.len() - 4];
        let expected_adler = u32::from_be_bytes([
            zlib[zlib.len() - 4],
            zlib[zlib.len() - 3],
            zlib[zlib.len() - 2],
            zlib[zlib.len() - 1],
        ]);

        let mut reader = BitReader::new(deflate_payload);
        let mut out = Vec::with_capacity(max_out.min(1024 * 1024));

        const LEN_BASE: [u16; 29] = [
            3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99,
            115, 131, 163, 195, 227, 258,
        ];
        const LEN_EXTRA: [u32; 29] = [
            0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
        ];
        const DIST_BASE: [u16; 30] = [
            1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025,
            1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
        ];
        const DIST_EXTRA: [u32; 30] = [
            0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12,
            12, 13, 13,
        ];
        const CL_ORDER: [usize; 19] = [
            16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
        ];

        loop {
            let bfinal = reader.read_bits(1)?;
            let btype = reader.read_bits(2)?;
            match btype {
                0 => {
                    reader.align_to_byte();
                    let hdr = reader.read_aligned_bytes(4)?;
                    let len = u16::from_le_bytes([hdr[0], hdr[1]]);
                    let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                    if len != !nlen {
                        return Err(TalonError::Vision("corrupted stored deflate block length".into()));
                    }
                    if out.len().saturating_add(len as usize) > max_out {
                        return Err(TalonError::Vision("deflate output exceeds expected PNG size".into()));
                    }
                    let block = reader.read_aligned_bytes(len as usize)?;
                    out.extend_from_slice(&block);
                }
                1 | 2 => {
                    let (litlen_tree, dist_tree) = if btype == 1 {
                        let mut litlen = [0u8; 288];
                        for l in &mut litlen[0..=143] {
                            *l = 8;
                        }
                        for l in &mut litlen[144..=255] {
                            *l = 9;
                        }
                        for l in &mut litlen[256..=279] {
                            *l = 7;
                        }
                        for l in &mut litlen[280..=287] {
                            *l = 8;
                        }
                        let dist = [5u8; 32];
                        (HuffTree::from_lengths(&litlen)?, HuffTree::from_lengths(&dist)?)
                    } else {
                        let hlit = (reader.read_bits(5)? + 257) as usize;
                        let hdist = (reader.read_bits(5)? + 1) as usize;
                        let hclen = (reader.read_bits(4)? + 4) as usize;
                        let mut cl_lens = [0u8; 19];
                        for i in 0..hclen {
                            cl_lens[CL_ORDER[i]] = reader.read_bits(3)? as u8;
                        }
                        let cl_tree = HuffTree::from_lengths(&cl_lens)?;
                        let total = hlit + hdist;
                        let mut all_lens = Vec::with_capacity(total);
                        while all_lens.len() < total {
                            let sym = cl_tree.decode(&mut reader)?;
                            match sym {
                                0..=15 => all_lens.push(sym as u8),
                                16 => {
                                    let prev = *all_lens.last().ok_or_else(|| {
                                        TalonError::Vision("repeat code 16 with no previous length".into())
                                    })?;
                                    let rep = (reader.read_bits(2)? + 3) as usize;
                                    all_lens.extend(std::iter::repeat_n(prev, rep));
                                }
                                17 => {
                                    let rep = (reader.read_bits(3)? + 3) as usize;
                                    all_lens.extend(std::iter::repeat_n(0, rep));
                                }
                                18 => {
                                    let rep = (reader.read_bits(7)? + 11) as usize;
                                    all_lens.extend(std::iter::repeat_n(0, rep));
                                }
                                _ => {
                                    return Err(TalonError::Vision("invalid code length symbol".into()));
                                }
                            }
                        }
                        if all_lens.len() != total {
                            return Err(TalonError::Vision("dynamic Huffman code table overflow".into()));
                        }
                        (
                            HuffTree::from_lengths(&all_lens[..hlit])?,
                            HuffTree::from_lengths(&all_lens[hlit..])?,
                        )
                    };

                    loop {
                        let sym = litlen_tree.decode(&mut reader)?;
                        if sym < 256 {
                            if out.len() >= max_out {
                                return Err(TalonError::Vision("deflate output exceeds expected PNG size".into()));
                            }
                            out.push(sym as u8);
                        } else if sym == 256 {
                            break;
                        } else {
                            let len_idx = (sym - 257) as usize;
                            if len_idx >= LEN_BASE.len() {
                                return Err(TalonError::Vision("invalid deflate length symbol".into()));
                            }
                            let length = usize::from(LEN_BASE[len_idx])
                                + (reader.read_bits(LEN_EXTRA[len_idx])? as usize);
                            let dist_sym = dist_tree.decode(&mut reader)? as usize;
                            if dist_sym >= DIST_BASE.len() {
                                return Err(TalonError::Vision("invalid deflate distance symbol".into()));
                            }
                            let distance = usize::from(DIST_BASE[dist_sym])
                                + (reader.read_bits(DIST_EXTRA[dist_sym])? as usize);
                            if distance == 0 || distance > out.len() {
                                return Err(TalonError::Vision("deflate back-reference out of range".into()));
                            }
                            if out.len().saturating_add(length) > max_out {
                                return Err(TalonError::Vision("deflate output exceeds expected PNG size".into()));
                            }
                            for _ in 0..length {
                                let b = out[out.len() - distance];
                                out.push(b);
                            }
                        }
                    }
                }
                _ => {
                    return Err(TalonError::Vision("invalid deflate block type 3".into()));
                }
            }
            if bfinal == 1 {
                break;
            }
        }

        let actual_adler = adler32(&out);
        if actual_adler != expected_adler {
            return Err(TalonError::Vision(format!(
                "zlib Adler-32 mismatch: expected {:08x}, got {:08x}",
                expected_adler, actual_adler
            )));
        }
        Ok(out)
    }

    fn paeth(a: u8, b: u8, c: u8) -> u8 {
        let ai = i32::from(a);
        let bi = i32::from(b);
        let ci = i32::from(c);
        let p = ai + bi - ci;
        let pa = (p - ai).abs();
        let pb = (p - bi).abs();
        let pc = (p - ci).abs();
        if pa <= pb && pa <= pc {
            a
        } else if pb <= pc {
            b
        } else {
            c
        }
    }

    pub fn decode_png(png: &[u8]) -> Result<FrameRgba, TalonError> {
        const MAX_PNG_DIM: u32 = 32_768;
        if png.len() < 8 || png[0..8] != PNG_SIG {
            return Err(TalonError::Vision("invalid PNG signature".into()));
        }

        let mut pos = 8usize;
        let mut width: u32 = 0;
        let mut height: u32 = 0;
        let mut color_type: u8 = 0;
        let mut got_ihdr = false;
        let mut idat = Vec::new();

        while pos + 12 <= png.len() {
            let len = u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
            let ctype = &png[pos + 4..pos + 8];
            let data_start = pos + 8;
            let data_end = data_start
                .checked_add(len)
                .ok_or_else(|| TalonError::Vision("PNG chunk length overflow".into()))?;
            if data_end + 4 > png.len() {
                return Err(TalonError::Vision("truncated PNG chunk".into()));
            }
            let stored_crc = u32::from_be_bytes([
                png[data_end],
                png[data_end + 1],
                png[data_end + 2],
                png[data_end + 3],
            ]);
            let calc_crc = crc32_ieee(&png[pos + 4..data_end]);
            if stored_crc != calc_crc {
                return Err(TalonError::Vision("PNG chunk CRC-32 mismatch".into()));
            }

            let payload = &png[data_start..data_end];
            match ctype {
                b"IHDR" => {
                    if payload.len() != 13 {
                        return Err(TalonError::Vision("invalid IHDR chunk size".into()));
                    }
                    width = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    height = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                    let bit_depth = payload[8];
                    color_type = payload[9];
                    let comp = payload[10];
                    let filt = payload[11];
                    let interlace = payload[12];
                    if width == 0 || height == 0 || width > MAX_PNG_DIM || height > MAX_PNG_DIM {
                        return Err(TalonError::Vision(format!(
                            "PNG dimensions out of range: {}x{}",
                            width, height
                        )));
                    }
                    if bit_depth != 8 || (color_type != 2 && color_type != 6) || comp != 0 || filt != 0 || interlace != 0 {
                        return Err(TalonError::Vision(format!(
                            "unsupported PNG format (depth={}, color_type={}, interlace={})",
                            bit_depth, color_type, interlace
                        )));
                    }
                    got_ihdr = true;
                }
                b"IDAT" => idat.extend_from_slice(payload),
                b"IEND" => break,
                _ => {}
            }
            pos = data_end + 4;
        }

        if !got_ihdr || idat.is_empty() {
            return Err(TalonError::Vision("PNG missing IHDR or IDAT chunk".into()));
        }

        let bpp: usize = if color_type == 6 { 4 } else { 3 };
        let row_bytes = (width as usize)
            .checked_mul(bpp)
            .ok_or_else(|| TalonError::Vision("PNG row byte size overflow".into()))?;
        let stride = row_bytes
            .checked_add(1)
            .ok_or_else(|| TalonError::Vision("PNG scanline stride overflow".into()))?;
        let expected_raw = stride
            .checked_mul(height as usize)
            .ok_or_else(|| TalonError::Vision("PNG raw buffer size overflow".into()))?;
        let rgba_bytes = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or_else(|| TalonError::Vision("PNG RGBA buffer size overflow".into()))?;
        let raw = zlib_decompress(&idat, expected_raw)?;
        if raw.len() != expected_raw {
            return Err(TalonError::Vision(format!(
                "decompressed PNG size mismatch: got {}, expected {}",
                raw.len(),
                expected_raw
            )));
        }

        let mut prev_row = vec![0u8; row_bytes];
        let mut curr_row = vec![0u8; row_bytes];
        let mut rgba = Vec::with_capacity(rgba_bytes);

        for y in 0..(height as usize) {
            let line = &raw[y * stride..(y + 1) * stride];
            let filter = line[0];
            let src = &line[1..];
            for i in 0..row_bytes {
                let left = if i >= bpp { curr_row[i - bpp] } else { 0 };
                let up = prev_row[i];
                let up_left = if i >= bpp { prev_row[i - bpp] } else { 0 };
                curr_row[i] = match filter {
                    0 => src[i],
                    1 => src[i].wrapping_add(left),
                    2 => src[i].wrapping_add(up),
                    3 => src[i].wrapping_add(((u16::from(left) + u16::from(up)) >> 1) as u8),
                    4 => src[i].wrapping_add(paeth(left, up, up_left)),
                    other => {
                        return Err(TalonError::Vision(format!(
                            "unknown PNG scanline filter {}",
                            other
                        )));
                    }
                };
            }
            if bpp == 4 {
                rgba.extend_from_slice(&curr_row);
            } else {
                for px in curr_row.as_chunks::<3>().0 {
                    rgba.extend_from_slice(&[px[0], px[1], px[2], 255]);
                }
            }
            prev_row.copy_from_slice(&curr_row);
        }

        FrameRgba::new(width, height, rgba)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_synthetic_desktop() -> FrameRgba {
        let mut frame = FrameRgba::filled(160, 120, [24, 28, 36, 255]).unwrap();
        // Draw two high-contrast UI buttons
        frame.fill_rect(Rect::new(16, 20, 60, 24), [59, 130, 246, 255]);
        frame.fill_rect(Rect::new(90, 20, 56, 24), [16, 185, 129, 255]);
        // Draw a distinct textured icon block for template matching
        for y in 0..16u32 {
            for x in 0..16u32 {
                let r = ((x * 16) % 256) as u8;
                let g = ((y * 16) % 256) as u8;
                let b = (((x + y) * 11) % 256) as u8;
                frame.set_pixel(40 + x, 70 + y, [r, g, b, 255]);
            }
        }
        frame
    }

    #[test]
    fn png_encode_decode_round_trip_is_bit_exact() {
        let orig = make_synthetic_desktop();
        let png = encode_png(&orig).expect("encode_png");
        assert!(png.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]));

        let decoded = decode_png(&png).expect("decode_png");
        assert_eq!(decoded, orig);

        // Also cross-verify pure-Rust fallback decoder can decode whatever encoder produced
        // (including compressed PNGs when native C11 encoder is active!).
        let fallback_decoded = fallback::decode_png(&png).expect("fallback decode_png");
        assert_eq!(fallback_decoded, orig);
    }

    #[test]
    fn frame_diff_identical_and_mutated_region() {
        let a = make_synthetic_desktop();
        let same = frame_diff(&a, &a, 5).expect("identical diff");
        assert_eq!(same.mad, 0.0);
        assert!((same.ssim - 1.0).abs() < 1e-9);
        assert_eq!(same.changed_ratio, 0.0);
        assert_eq!(same.diff_rect, Rect::new(0, 0, 0, 0));

        let mut b = a.clone();
        b.fill_rect(Rect::new(100, 60, 20, 15), [250, 250, 250, 255]);
        let diff = frame_diff(&a, &b, 10).expect("mutated diff");
        assert!(diff.mad > 0.0);
        assert!(diff.ssim < 1.0);
        assert!(diff.changed_ratio > 0.0);
        assert_eq!(diff.diff_rect, Rect::new(100, 60, 20, 15));
    }

    #[test]
    fn detect_ui_boxes_render_som_template_match_and_resize() {
        let frame = make_synthetic_desktop();
        let boxes = detect_ui_boxes(&frame, 32).expect("detect_ui_boxes");
        assert!(
            boxes.len() >= 2,
            "expected at least 2 detected UI widgets, got {}",
            boxes.len()
        );

        let mut annotated = frame.clone();
        render_som(&mut annotated, &boxes).expect("render_som");
        assert_ne!(annotated.data, frame.data, "SoM overlay should modify pixels");

        let needle = frame.crop(Rect::new(40, 70, 16, 16)).unwrap();
        let m = match_template(&frame, &needle, 0.95).expect("match_template");
        assert!(m.found, "template should be found");
        assert_eq!((m.x, m.y), (40, 70));
        assert!(m.score > 0.99, "expected NCC > 0.99, got {}", m.score);

        let resized = resize_rgba(&frame, 80, 60).expect("resize_rgba");
        assert_eq!((resized.width, resized.height), (80, 60));
        assert_eq!(resized.data.len(), 80 * 60 * 4);
    }

    #[test]
    fn fallback_png_rejects_corrupted_crc() {
        let orig = FrameRgba::filled(8, 8, [12, 34, 56, 255]).unwrap();
        let mut png = fallback::encode_png(&orig.data, orig.width, orig.height).unwrap();
        // Flip a byte inside IHDR payload so CRC fails.
        png[18] ^= 0xFF;
        assert!(fallback::decode_png(&png).is_err());
    }

    #[test]
    fn fallback_vision_pipeline_and_bidirectional_png_interop() {
        let frame = make_synthetic_desktop();
        let mut mutated = frame.clone();
        mutated.fill_rect(Rect::new(100, 60, 20, 15), [240, 240, 240, 255]);

        // Fallback frame diff
        let d_same = fallback::frame_diff(&frame.data, &frame.data, frame.width, frame.height, 5);
        assert_eq!(d_same.mad, 0.0);
        assert!((d_same.ssim - 1.0).abs() < 1e-9);

        let d_mut = fallback::frame_diff(&frame.data, &mutated.data, frame.width, frame.height, 10);
        assert!(d_mut.mad > 0.0 && d_mut.ssim < 1.0);
        assert_eq!((d_mut.diff_x, d_mut.diff_y, d_mut.diff_w, d_mut.diff_h), (100, 60, 20, 15));

        // Fallback UI detection & SoM rendering
        let mut raw_boxes = vec![
            talon_box_t {
                id: 0,
                x: 0,
                y: 0,
                w: 0,
                h: 0,
                score: 0.0,
                kind: 0,
            };
            16
        ];
        let count = fallback::detect_ui_boxes(&frame.data, frame.width, frame.height, &mut raw_boxes);
        assert!(count >= 2);
        let mut som_buf = frame.data.clone();
        fallback::render_som(&mut som_buf, frame.width, frame.height, &raw_boxes[..count]);
        assert_ne!(som_buf, frame.data);

        // Fallback NCC template match
        let needle = frame.crop(Rect::new(40, 70, 16, 16)).unwrap();
        let m = fallback::match_template(
            &frame.data,
            frame.width,
            frame.height,
            &needle.data,
            needle.width,
            needle.height,
            0.95,
        );
        assert_eq!(m.found, 1);
        assert_eq!((m.x, m.y), (40, 70));
        assert!(m.score > 0.99);

        // Fallback bilinear resize
        let mut small = vec![0u8; 40 * 30 * 4];
        fallback::resize_rgba(&frame.data, frame.width, frame.height, &mut small, 40, 30);
        assert_eq!(small.len(), 40 * 30 * 4);

        // Bidirectional PNG interop: fallback encoder -> primary (native C11 if enabled) decoder
        let rust_png = fallback::encode_png(&frame.data, frame.width, frame.height).unwrap();
        let decoded_by_primary = decode_png(&rust_png).expect("primary decode of fallback PNG");
        assert_eq!(decoded_by_primary, frame);
    }
}
