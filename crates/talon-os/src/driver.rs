//! Unified cross-platform `DesktopDriver` trait and high-level `DesktopController`
//! providing human-like mouse motion, visual stability waiting, and hybrid
//! Accessibility + C11 Vision Set-of-Mark desktop inspection.

use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use talon_core::{
    base64_encode, detect_ui_boxes, encode_png, frame_diff, plan_trajectory, render_som,
    resize_rgba, FrameDiff, FrameRgba, JsonValue, MouseButton, Point, Rect, ScrollDirection,
    SomBox, TalonError, TrajectoryConfig, UiNode, UiRole, WindowInfo,
};

/// Minimum IoU overlap threshold to consider a vision-detected box already
/// represented by an accessibility tree element during hybrid fusion.
pub const HYBRID_IOU_DEDUP_THRESHOLD: f64 = 0.35;

/// Maximum changed-pixel ratio permitted for two consecutive frames to count
/// as visually stable in [`DesktopController::wait_screen_stable`].
pub const STABLE_MAX_CHANGED_RATIO: f64 = 0.002;

/// Unified cross-platform desktop automation driver interface.
///
/// Implementations must be thread-safe (`Send + Sync`) so multiple MCP tool calls,
/// background safety monitors, and the live Control Center UI can share a single
/// `Arc<dyn DesktopDriver>`.
pub trait DesktopDriver: Send + Sync {
    /// Short identifier for this backend (e.g., `"linux-x11"`, `"virtual-desktop"`,
    /// `"windows-win32"`, `"macos-ax"`).
    fn backend_name(&self) -> &'static str;

    /// Returns the primary display dimensions `(width, height)` in pixels.
    fn screen_size(&self) -> Result<(u32, u32), TalonError>;

    /// Captures the full display (`region == None`) or a cropped screen rectangle (`Some(rect)`)
    /// as tightly-packed 8-bit RGBA pixels.
    fn capture_screen(&self, region: Option<Rect>) -> Result<FrameRgba, TalonError>;

    /// Queries the current OS cursor position in screen coordinates.
    fn get_cursor_position(&self) -> Result<Point, TalonError>;

    /// Moves the OS pointer immediately to `pt` (clamped to screen bounds).
    fn mouse_move_raw(&self, pt: Point) -> Result<(), TalonError>;

    /// Presses (`press == true`) or releases (`press == false`) a mouse button at the
    /// current cursor location.
    fn mouse_button(&self, button: MouseButton, press: bool) -> Result<(), TalonError>;

    /// Emits `clicks` mouse wheel scroll ticks in `dir` at the current cursor location.
    fn mouse_scroll(&self, dir: ScrollDirection, clicks: u32) -> Result<(), TalonError>;

    /// Types arbitrary UTF-8 text (including Arabic, English, symbols, and newlines).
    fn type_text(&self, text: &str) -> Result<(), TalonError>;

    /// Presses and releases a key chord / hotkey combination (e.g., `["ctrl", "s"]`,
    /// `["alt", "tab"]`, `["return"]`, `["super", "l"]`).
    fn press_hotkey(&self, keys: &[String]) -> Result<(), TalonError>;

    /// Lists visible top-level desktop windows.
    fn list_windows(&self) -> Result<Vec<WindowInfo>, TalonError>;

    /// Returns metadata for the currently focused/active window, if any.
    fn active_window(&self) -> Result<Option<WindowInfo>, TalonError>;

    /// Raises and focuses the window identified by `window_id`.
    fn focus_window(&self, window_id: u64) -> Result<(), TalonError>;

    /// Requests a graceful close of the window identified by `window_id` (e.g. Win32
    /// `WM_CLOSE`, respecting unsaved-document prompts rather than forcefully killing the PID).
    fn close_window(&self, window_id: u64) -> Result<(), TalonError> {
        Err(TalonError::Io(format!(
            "graceful close_window({}) is not supported on backend '{}'",
            window_id,
            self.backend_name()
        )))
    }

    /// Retrieves the structured accessibility / UI element tree for `window_id`
    /// (or for the active window / desktop when `window_id` is `None`).
    fn ui_tree(&self, window_id: Option<u64>) -> Result<Vec<UiNode>, TalonError>;

    /// Reads the current system clipboard text.
    fn clipboard_get(&self) -> Result<String, TalonError>;

    /// Writes `text` to the system clipboard.
    fn clipboard_set(&self, text: &str) -> Result<(), TalonError>;

    /// Launches an application process and returns its OS process ID (PID).
    fn launch_app(&self, command: &str, args: &[String]) -> Result<u32, TalonError>;

    /// Briefly displays a non-intrusive visual highlight overlay around `rect`
    /// (click-through, never steals focus) to show the user which UI target is
    /// being interacted with. No-op on headless/virtual backends.
    fn highlight_rect(&self, _rect: Rect, _duration_ms: u64) {}
}

/// Telemetry emitted at each waypoint during [`DesktopController::move_mouse_human`].
///
/// Safety monitors (such as the Human Takeover Kill-Switch) inspect `expected` vs
/// `actual` before each micro-step and can return `Err(...)` to abort immediately
/// before any further pointer movement occurs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MotionStep {
    /// Zero-based waypoint index along the planned trajectory.
    pub index: usize,
    /// Total number of waypoints in the planned trajectory.
    pub total: usize,
    /// Cursor location TALON expects the OS pointer to be at right now.
    pub expected: Point,
    /// Actual OS cursor location reported by `get_cursor_position()`.
    pub actual: Point,
    /// Next waypoint TALON is about to move the pointer to if `on_step` returns `Ok(())`.
    pub next: Point,
}

/// Diagnostics returned by [`DesktopController::wait_screen_stable_in_region`].
#[derive(Debug, Clone)]
pub struct StableWaitReport {
    pub diff: FrameDiff,
    pub reset_count: u32,
    pub max_consecutive_stable_ms: u64,
    pub last_unstable_rect: Option<Rect>,
    pub region: Option<Rect>,
}

/// Complete hybrid desktop inspection snapshot fusing OS Accessibility Tree nodes
/// with C11 computer-vision UI box detections and optional Set-of-Mark PNG rendering.
#[derive(Debug, Clone)]
pub struct InspectSnapshot {
    pub backend: String,
    pub screen_width: u32,
    pub screen_height: u32,
    pub cursor: Point,
    pub active_window: Option<WindowInfo>,
    pub windows: Vec<WindowInfo>,
    /// Redacted accessibility tree + vision-fused leaf nodes.
    pub ui_tree: Vec<UiNode>,
    /// Unified Set-of-Mark boxes in native screen coordinates.
    pub som_boxes: Vec<SomBox>,
    /// Count of nodes originated from the OS accessibility tree.
    pub a11y_node_count: usize,
    /// Count of additional UI elements discovered purely by C11 vision and fused via IoU.
    pub vision_fused_count: usize,
    /// SHA-256 hex digest of the raw captured RGBA screen buffer.
    pub frame_sha256: String,
    /// Compact 320x180 downscaled RGBA thumbnail used for sub-2ms visual staleness checks
    /// before executing cached `som_id` clicks.
    pub screen_thumb: Option<FrameRgba>,
    /// Optional PNG-encoded screenshot overlaid with crisp Set-of-Mark badges.
    pub som_png: Option<Vec<u8>>,
    /// Width of `som_png` (or full screen width if `som_png` is `None`).
    pub image_width: u32,
    /// Height of `som_png` (or full screen height if `som_png` is `None`).
    pub image_height: u32,
    /// UNIX epoch timestamp in milliseconds when the frame was captured.
    pub captured_at_ms: u64,
    /// Measured screen capture elapsed time in milliseconds.
    pub capture_ms: f64,
    /// Measured C11 vision detection elapsed time in milliseconds.
    pub detect_ms: f64,
}

impl InspectSnapshot {
    /// Finds a Set-of-Mark bounding box by its 1-based numeric badge `som_id`.
    pub fn find_som_box(&self, som_id: u32) -> Option<&SomBox> {
        self.som_boxes.iter().find(|b| b.id == som_id)
    }

    /// Finds a UI tree node (accessibility or vision-fused) by its `som_id`.
    pub fn find_ui_node(&self, som_id: u32) -> Option<&UiNode> {
        for root in &self.ui_tree {
            if let Some(found) = root.find_by_som_id(som_id) {
                return Some(found);
            }
        }
        None
    }

    /// Returns all nodes across `self.ui_tree` in pre-order traversal.
    pub fn flattened_nodes(&self) -> Vec<&UiNode> {
        let mut out = Vec::new();
        for root in &self.ui_tree {
            out.extend(root.flatten());
        }
        out
    }

    /// Serializes the snapshot to a deterministic [`JsonValue`] (including base64 PNG when present).
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("backend", JsonValue::from(self.backend.as_str())),
            ("screen_width", JsonValue::from(self.screen_width)),
            ("screen_height", JsonValue::from(self.screen_height)),
            ("cursor", self.cursor.to_json()),
            (
                "active_window",
                match &self.active_window {
                    Some(w) => w.to_json(),
                    None => JsonValue::Null,
                },
            ),
            (
                "windows",
                JsonValue::arr(self.windows.iter().map(WindowInfo::to_json)),
            ),
            (
                "ui_tree",
                JsonValue::arr(self.ui_tree.iter().map(UiNode::to_json)),
            ),
            (
                "som_boxes",
                JsonValue::arr(self.som_boxes.iter().map(SomBox::to_json)),
            ),
            ("a11y_node_count", JsonValue::from(self.a11y_node_count as u64)),
            (
                "vision_fused_count",
                JsonValue::from(self.vision_fused_count as u64),
            ),
            ("frame_sha256", JsonValue::from(self.frame_sha256.as_str())),
            (
                "som_png_b64",
                match &self.som_png {
                    Some(bytes) => JsonValue::from(base64_encode(bytes)),
                    None => JsonValue::Null,
                },
            ),
            ("image_width", JsonValue::from(self.image_width)),
            ("image_height", JsonValue::from(self.image_height)),
            ("captured_at_ms", JsonValue::from(self.captured_at_ms)),
            ("capture_ms", JsonValue::from(self.capture_ms)),
            ("detect_ms", JsonValue::from(self.detect_ms)),
        ])
    }
}

/// High-level controller wrapping an [`Arc<dyn DesktopDriver>`] with human-like
/// trajectory execution, visual settle waiting, and hybrid A11y+Vision inspection.
#[derive(Clone)]
pub struct DesktopController {
    driver: Arc<dyn DesktopDriver>,
}

impl DesktopController {
    /// Creates a new [`DesktopController`] wrapping `driver`.
    pub fn new(driver: Arc<dyn DesktopDriver>) -> Self {
        Self { driver }
    }

    /// Returns a reference to the underlying [`DesktopDriver`].
    pub fn driver(&self) -> &Arc<dyn DesktopDriver> {
        &self.driver
    }

    /// Moves the pointer from its current location to `target` along a minimum-jerk
    /// cubic Bezier trajectory planned by [`talon_core::trajectory::plan_trajectory`].
    ///
    /// Before every waypoint step, queries the live OS cursor position and invokes
    /// `on_step(MotionStep { index, total, expected, actual, next })`. If `on_step`
    /// returns an error (for example, a Human Takeover Kill-Switch abort), movement
    /// halts immediately without moving the cursor any further.
    ///
    /// Returns the sequence of screen points actually visited.
    pub fn move_mouse_human<F>(
        &self,
        target: Point,
        cfg: TrajectoryConfig,
        mut on_step: F,
    ) -> Result<Vec<Point>, TalonError>
    where
        F: FnMut(MotionStep) -> Result<(), TalonError>,
    {
        let (sw, sh) = self.driver.screen_size()?;
        let max_x = (sw as i32).saturating_sub(1).max(0);
        let max_y = (sh as i32).saturating_sub(1).max(0);
        let clamp_pt = |p: Point| Point::new(p.x.clamp(0, max_x), p.y.clamp(0, max_y));

        let start = self.driver.get_cursor_position()?;
        let trajectory = plan_trajectory(start, clamp_pt(target), &cfg);
        let total = trajectory.len();
        let mut expected = start;
        let mut visited = Vec::with_capacity(total);
        #[cfg(target_os = "windows")]
        let _high_res_timer = if !cfg.instant && total > 1 {
            Some(WindowsHighResTimer::acquire())
        } else {
            None
        };
        let motion_start = std::time::Instant::now();
        let mut target_elapsed_us = 0u64;

        for (index, wp) in trajectory.iter().enumerate() {
            if wp.delay_us > 0 {
                target_elapsed_us = target_elapsed_us.saturating_add(wp.delay_us);
                wait_until_elapsed_us(motion_start, target_elapsed_us);
            }
            let actual = self.driver.get_cursor_position()?;
            let next = clamp_pt(Point::new(wp.x, wp.y));

            on_step(MotionStep {
                index,
                total,
                expected,
                actual,
                next,
            })?;

            self.driver.mouse_move_raw(next)?;
            expected = next;
            visited.push(next);
        }

        Ok(visited)
    }

    /// Convenience wrapper around [`Self::move_mouse_human`] with a no-op step callback.
    pub fn move_mouse(
        &self,
        target: Point,
        cfg: TrajectoryConfig,
    ) -> Result<Vec<Point>, TalonError> {
        self.move_mouse_human(target, cfg, |_| Ok(()))
    }

    /// Smoothly moves the pointer to `target` (checking `on_step` mid-flight) and performs
    /// a single press+release click with `button`.
    pub fn click_at<F>(
        &self,
        target: Point,
        button: MouseButton,
        cfg: TrajectoryConfig,
        on_step: F,
    ) -> Result<(), TalonError>
    where
        F: FnMut(MotionStep) -> Result<(), TalonError>,
    {
        let instant = cfg.instant;
        self.move_mouse_human(target, cfg, on_step)?;
        if !instant {
            // Brief hover settle so WinUI 3 (WhatsApp), Electron, and WPF register PointerEntered
            // before PointerPressed arrives.
            thread::sleep(Duration::from_millis(16));
        }
        self.driver.mouse_button(button, true)?;
        thread::sleep(Duration::from_millis(if instant { 12 } else { 28 }));
        self.driver.mouse_button(button, false)?;
        Ok(())
    }

    /// Smoothly moves the pointer to `target` and performs a double click.
    pub fn double_click_at<F>(
        &self,
        target: Point,
        button: MouseButton,
        cfg: TrajectoryConfig,
        on_step: F,
    ) -> Result<(), TalonError>
    where
        F: FnMut(MotionStep) -> Result<(), TalonError>,
    {
        let instant = cfg.instant;
        self.move_mouse_human(target, cfg, on_step)?;
        if !instant {
            thread::sleep(Duration::from_millis(16));
        }
        for click_idx in 0..2 {
            self.driver.mouse_button(button, true)?;
            thread::sleep(Duration::from_millis(if instant { 10 } else { 18 }));
            self.driver.mouse_button(button, false)?;
            if click_idx == 0 {
                thread::sleep(Duration::from_millis(45));
            }
        }
        Ok(())
    }

    /// Smoothly drags from `from` to `to` while holding `button`, guaranteeing button release
    /// even if `on_step` aborts mid-drag.
    pub fn drag_between<F>(
        &self,
        from: Point,
        to: Point,
        button: MouseButton,
        cfg: TrajectoryConfig,
        mut on_step: F,
    ) -> Result<(), TalonError>
    where
        F: FnMut(MotionStep) -> Result<(), TalonError>,
    {
        self.move_mouse_human(from, cfg.clone(), &mut on_step)?;
        self.driver.mouse_button(button, true)?;
        let drag_res = self.move_mouse_human(to, cfg, &mut on_step);
        let release_res = self.driver.mouse_button(button, false);
        drag_res?;
        release_res?;
        Ok(())
    }

    /// Polls screen frames until consecutive frames satisfy
    /// `diff.ssim >= min_ssim && diff.changed_ratio <= 0.002` continuously for `stable_ms`.
    ///
    /// Returns the final stable [`FrameDiff`], or an error if `timeout_ms` elapses before
    /// the display stabilizes.
    pub fn wait_screen_stable(
        &self,
        timeout_ms: u64,
        stable_ms: u64,
        poll_ms: u64,
        min_ssim: f64,
    ) -> Result<FrameDiff, TalonError> {
        self.wait_screen_stable_in_region(None, timeout_ms, stable_ms, poll_ms, min_ssim)
            .map(|r| r.diff)
    }

    /// Polls screen frames (optionally scoped to `region` so background clocks, animations, or
    /// other windows do not reset stability) until consecutive frames satisfy
    /// `diff.ssim >= min_ssim && diff.changed_ratio <= 0.002` continuously for `stable_ms`.
    ///
    /// On timeout, includes rich diagnostics (`reset_count`, `max_consecutive_stable_ms`,
    /// `last_diff_rect`) so callers can immediately see what caused instability.
    pub fn wait_screen_stable_in_region(
        &self,
        region: Option<Rect>,
        timeout_ms: u64,
        stable_ms: u64,
        poll_ms: u64,
        min_ssim: f64,
    ) -> Result<StableWaitReport, TalonError> {
        let timeout = Duration::from_millis(timeout_ms);
        let required_stable = Duration::from_millis(stable_ms);
        let poll = Duration::from_millis(poll_ms.max(1));

        let start = Instant::now();
        let mut prev = self.driver.capture_screen(region)?;
        let mut stable_since: Option<Instant> = None;
        let mut last_diff: Option<FrameDiff> = None;
        let mut reset_count: u32 = 0;
        let mut max_consecutive_stable_ms: u64 = 0;
        let mut last_unstable_rect: Option<Rect> = None;

        loop {
            let elapsed = start.elapsed();
            if elapsed >= timeout && last_diff.is_some() {
                break;
            }
            let remaining = timeout.saturating_sub(elapsed);
            let sleep_dur = if remaining.is_zero() {
                Duration::from_millis(0)
            } else {
                poll.min(remaining)
            };
            if !sleep_dur.is_zero() {
                thread::sleep(sleep_dur);
            }

            let curr = self.driver.capture_screen(region)?;
            let diff = frame_diff(&prev, &curr, 4)?;
            last_diff = Some(diff);

            if diff.ssim >= min_ssim && diff.changed_ratio <= STABLE_MAX_CHANGED_RATIO {
                let since = *stable_since.get_or_insert_with(Instant::now);
                let run_ms = since.elapsed().as_millis() as u64;
                if run_ms > max_consecutive_stable_ms {
                    max_consecutive_stable_ms = run_ms;
                }
                if since.elapsed() >= required_stable {
                    return Ok(StableWaitReport {
                        diff,
                        reset_count,
                        max_consecutive_stable_ms,
                        last_unstable_rect,
                        region,
                    });
                }
            } else {
                if let Some(since) = stable_since.take() {
                    let run_ms = since.elapsed().as_millis() as u64;
                    if run_ms > max_consecutive_stable_ms {
                        max_consecutive_stable_ms = run_ms;
                    }
                    reset_count = reset_count.saturating_add(1);
                } else {
                    reset_count = reset_count.saturating_add(1);
                }
                if diff.diff_rect.w > 0 && diff.diff_rect.h > 0 {
                    let mut r = diff.diff_rect;
                    if let Some(reg) = region {
                        r.x += reg.x.max(0);
                        r.y += reg.y.max(0);
                    }
                    last_unstable_rect = Some(r);
                }
            }

            prev = curr;
            if start.elapsed() >= timeout {
                break;
            }
        }

        let rect_str = match last_unstable_rect {
            Some(r) => format!("({},{},{}x{})", r.x, r.y, r.w, r.h),
            None => "none".to_string(),
        };
        let summary = match last_diff {
            Some(d) => format!(
                "last ssim={:.4} (need >= {:.4}), changed_ratio={:.5} (need <= {:.3}), \
                 reset_count={}, max_consecutive_stable_ms={}ms (need {}ms), last_diff_rect={}",
                d.ssim,
                min_ssim,
                d.changed_ratio,
                STABLE_MAX_CHANGED_RATIO,
                reset_count,
                max_consecutive_stable_ms,
                stable_ms,
                rect_str
            ),
            None => "no diff computed".to_string(),
        };
        Err(TalonError::Io(format!(
            "timeout waiting for screen to stabilize after {}ms: {}",
            timeout_ms, summary
        )))
    }

    /// Performs hybrid desktop inspection combining:
    /// 1. OS Accessibility Tree (`ui_tree`), with password/sensitive values redacted.
    /// 2. Native C11 computer-vision UI box detection (`detect_ui_boxes`), IoU-fused to
    ///    add any visual interactive boxes not already covered by the accessibility tree.
    /// 3. Optional crisp Set-of-Mark overlay rendering (`render_som`) and PNG encoding
    ///    (`encode_png`), optionally resized to `max_width` before badge rendering so
    ///    numeric pills remain razor-sharp.
    pub fn hybrid_inspect(
        &self,
        include_som_png: bool,
        max_width: Option<u32>,
    ) -> Result<InspectSnapshot, TalonError> {
        self.hybrid_inspect_with_options(include_som_png, max_width, true)
    }

    /// Hybrid desktop inspection with optional control over C11 vision box fusion.
    pub fn hybrid_inspect_with_options(
        &self,
        include_som_png: bool,
        max_width: Option<u32>,
        include_vision_boxes: bool,
    ) -> Result<InspectSnapshot, TalonError> {
        let captured_at_ms = now_unix_ms();
        let cap_t0 = Instant::now();
        let frame = self.driver.capture_screen(None)?;
        let capture_ms = (cap_t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
        let frame_sha256 = frame.sha256_hex();
        let screen_width = frame.width;
        let screen_height = frame.height;
        let screen_area = (screen_width as f64) * (screen_height as f64);

        let cursor = self.driver.get_cursor_position()?;
        let windows = self.driver.list_windows()?;
        let active_window = self.driver.active_window()?;

        let raw_tree = self.driver.ui_tree(None)?;

        // 1. Redact sensitive nodes and normalize sequential 1-based som_ids across the tree.
        let mut next_som_id: u32 = 1;
        let mut ui_tree: Vec<UiNode> = Vec::with_capacity(raw_tree.len());
        let mut som_boxes: Vec<SomBox> = Vec::new();
        let mut container_rects: Vec<Rect> = Vec::new();
        let mut a11y_node_count: usize = 0;

        for root in raw_tree {
            let mut redacted = root.redacted_clone();
            assign_som_ids_and_collect_boxes(
                &mut redacted,
                &mut next_som_id,
                &mut som_boxes,
                &mut container_rects,
                &mut a11y_node_count,
                screen_area,
            );
            ui_tree.push(redacted);
        }

        // 2. Run C11 vision UI box detector and IoU-fuse ungrounded visual boxes.
        let det_t0 = Instant::now();
        let vision_boxes = if include_vision_boxes {
            detect_ui_boxes(&frame, 96)?
        } else {
            Vec::new()
        };
        let detect_ms = (det_t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
        let mut vision_fused_count: usize = 0;

        for vb in vision_boxes {
            if vb.bounds.w < 12 || vb.bounds.h < 10 {
                continue;
            }
            if screen_area > 0.0 && (vb.bounds.area() as f64) > screen_area * 0.85 {
                continue;
            }

            let vb_area = vb.bounds.area().max(1) as f64;
            let overlaps_som = som_boxes.iter().any(|existing| {
                if existing.bounds.iou(&vb.bounds) >= HYBRID_IOU_DEDUP_THRESHOLD {
                    return true;
                }
                // Also suppress unlabeled `vision_text_line_*` fragments that sit substantially
                // inside an already-named accessibility widget (prevents bloat in dense web pages).
                if let Some(inter) = existing.bounds.intersection(&vb.bounds) {
                    (inter.area() as f64) / vb_area >= 0.45
                } else {
                    false
                }
            });
            if overlaps_som {
                continue;
            }

            let matches_window_chrome = container_rects
                .iter()
                .any(|cr| cr.iou(&vb.bounds) >= 0.70);
            if matches_window_chrome {
                continue;
            }

            let id = next_som_id;
            next_som_id = next_som_id.saturating_add(1);
            let role = SomBox::kind_to_role(vb.kind);
            let label = format!("vision_{}_{}", vb.kind_name(), id);

            som_boxes.push(SomBox {
                id,
                bounds: vb.bounds,
                score: vb.score,
                kind: vb.kind,
                label: Some(label.clone()),
                role: Some(role),
            });

            ui_tree.push(UiNode {
                som_id: id,
                node_id: format!("vision-{}", id),
                role,
                name: label,
                value: None,
                bounds: vb.bounds,
                enabled: true,
                focused: false,
                sensitive: false,
                children: Vec::new(),
            });
            vision_fused_count += 1;
        }

        // 3. Optionally render crisp Set-of-Mark overlays and encode PNG.
        let (som_png, image_width, image_height) = if include_som_png {
            let (mut canvas, draw_boxes) = match max_width {
                Some(mw) if mw > 0 && frame.width > mw => {
                    let target_w = mw;
                    let target_h = (((frame.height as u64) * (target_w as u64))
                        / (frame.width as u64).max(1))
                    .max(1) as u32;
                    let resized = resize_rgba(&frame, target_w, target_h)?;
                    let sx = (target_w as f64) / (frame.width as f64);
                    let sy = (target_h as f64) / (frame.height as f64);
                    let scaled: Vec<SomBox> = som_boxes
                        .iter()
                        .map(|b| SomBox {
                            id: b.id,
                            bounds: Rect::new(
                                ((b.bounds.x as f64) * sx).round() as i32,
                                ((b.bounds.y as f64) * sy).round() as i32,
                                ((b.bounds.w as f64) * sx).round().max(1.0) as i32,
                                ((b.bounds.h as f64) * sy).round().max(1.0) as i32,
                            ),
                            score: b.score,
                            kind: b.kind,
                            label: b.label.clone(),
                            role: b.role,
                        })
                        .collect();
                    (resized, scaled)
                }
                _ => (frame.clone(), som_boxes.clone()),
            };

            render_som(&mut canvas, &draw_boxes)?;
            let out_w = canvas.width;
            let out_h = canvas.height;
            let png = encode_png(&canvas)?;
            (Some(png), out_w, out_h)
        } else {
            (None, screen_width, screen_height)
        };

        let screen_thumb = if frame.width > 0 && frame.height > 0 {
            let tw = frame.width.clamp(1, 320);
            let th = (((frame.height as u64) * (tw as u64)) / (frame.width as u64).max(1))
                .max(1) as u32;
            resize_rgba(&frame, tw, th).ok()
        } else {
            None
        };

        Ok(InspectSnapshot {
            backend: self.driver.backend_name().to_string(),
            screen_width,
            screen_height,
            cursor,
            active_window,
            windows,
            ui_tree,
            som_boxes,
            a11y_node_count,
            vision_fused_count,
            frame_sha256,
            screen_thumb,
            som_png,
            image_width,
            image_height,
            captured_at_ms,
            capture_ms,
            detect_ms,
        })
    }
}

/// Maps a [`UiRole`] into the native C11 vision `kind` color/badge code.
pub const fn ui_role_to_som_kind(role: UiRole) -> u32 {
    match role {
        UiRole::Button | UiRole::Link | UiRole::MenuItem | UiRole::Tab | UiRole::Checkbox => 1,
        UiRole::TextField | UiRole::PasswordField => 2,
        UiRole::Window | UiRole::Panel | UiRole::Dialog | UiRole::Toolbar => 3,
        UiRole::Image => 4,
        UiRole::Text | UiRole::ListItem => 5,
        UiRole::Unknown => 0,
    }
}

fn assign_som_ids_and_collect_boxes(
    node: &mut UiNode,
    next_id: &mut u32,
    som_boxes: &mut Vec<SomBox>,
    container_rects: &mut Vec<Rect>,
    a11y_count: &mut usize,
    screen_area: f64,
) {
    let id = *next_id;
    *next_id = next_id.saturating_add(1);
    node.som_id = id;
    *a11y_count += 1;

    let is_container = matches!(node.role, UiRole::Window | UiRole::Panel | UiRole::Dialog)
        && !node.children.is_empty();
    let area = node.bounds.area() as f64;

    if is_container {
        container_rects.push(node.bounds);
    } else if node.bounds.w >= 8
        && node.bounds.h >= 8
        && (screen_area <= 0.0 || area <= screen_area * 0.85)
    {
        som_boxes.push(SomBox {
            id,
            bounds: node.bounds,
            score: 1.0,
            kind: ui_role_to_som_kind(node.role),
            label: if node.name.is_empty() {
                None
            } else {
                Some(node.name.clone())
            },
            role: Some(node.role),
        });
    }

    for child in &mut node.children {
        assign_som_ids_and_collect_boxes(
            child,
            next_id,
            som_boxes,
            container_rects,
            a11y_count,
            screen_area,
        );
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(target_os = "windows")]
#[link(name = "winmm")]
extern "system" {
    fn timeBeginPeriod(u_period: u32) -> u32;
    fn timeEndPeriod(u_period: u32) -> u32;
}

/// RAII guard enabling Windows 1 ms multimedia timer resolution during curved pointer
/// motion so 144Hz/180Hz/240Hz displays receive silky-smooth cursor updates instead of
/// 15.6 ms (~64Hz) OS timer ticks.
#[cfg(target_os = "windows")]
struct WindowsHighResTimer {
    active: bool,
}

#[cfg(target_os = "windows")]
impl WindowsHighResTimer {
    fn acquire() -> Self {
        let ok = unsafe { timeBeginPeriod(1) } == 0;
        Self { active: ok }
    }
}

#[cfg(target_os = "windows")]
impl Drop for WindowsHighResTimer {
    fn drop(&mut self) {
        if self.active {
            unsafe {
                let _ = timeEndPeriod(1);
            }
        }
    }
}

/// Hybrid sleep + sub-millisecond spin-wait for jitter-free high-refresh pointer pacing.
fn wait_until_elapsed_us(start: std::time::Instant, target_us: u64) {
    loop {
        let elapsed_us = start.elapsed().as_micros() as u64;
        if elapsed_us >= target_us {
            break;
        }
        let remaining_us = target_us - elapsed_us;
        if remaining_us > 2_000 {
            thread::sleep(Duration::from_micros(remaining_us - 1_500));
        } else {
            std::hint::spin_loop();
        }
    }
}
