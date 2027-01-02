//! Senior human-like mouse motion planner using cubic Bezier arcs and a
//! minimum-jerk velocity profile (`s(t) = 10t^3 - 15t^4 + 6t^5`).

use crate::crypto::os_random_bytes;
use crate::json::JsonValue;
use crate::types::{Point, TalonError};

/// Single timed waypoint along a planned mouse trajectory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrajectoryPoint {
    pub x: i32,
    pub y: i32,
    /// Delay to wait BEFORE moving to `(x, y)` (in microseconds).
    pub delay_us: u64,
}

impl TrajectoryPoint {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("x", JsonValue::from(self.x)),
            ("y", JsonValue::from(self.y)),
            ("delay_us", JsonValue::from(self.delay_us)),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, TalonError> {
        let x = v.get_i64("x").ok_or_else(|| TalonError::JsonType {
            expected: "i32",
            field: "x".to_string(),
        })? as i32;
        let y = v.get_i64("y").ok_or_else(|| TalonError::JsonType {
            expected: "i32",
            field: "y".to_string(),
        })? as i32;
        let delay_us = v.get_u64("delay_us").ok_or_else(|| TalonError::JsonType {
            expected: "u64",
            field: "delay_us".to_string(),
        })?;
        Ok(Self { x, y, delay_us })
    }
}

/// Configuration for human-like or instant pointer trajectory synthesis.
#[derive(Debug, Clone, PartialEq)]
pub struct TrajectoryConfig {
    /// If `true`, emit a single immediate jump straight to the destination with 0 delay.
    pub instant: bool,
    /// Optional explicit number of interpolation segments (minimum 2 when non-instant).
    /// When `None`, derived automatically from travel distance.
    pub steps: Option<usize>,
    /// Optional total motion duration in microseconds.
    /// When `None`, derived from travel distance using a Fitts-like timing curve.
    pub duration_us: Option<u64>,
    /// Maximum perpendicular Bezier micro-arc curvature as a fraction of chord length (e.g. `0.10`).
    pub curvature: f64,
    /// Damped overshoot amplitude along the chord axis (`0.0` = critically damped / strictly monotonic;
    /// small values like `0.015`..`0.05` add a subtle natural overshoot-and-settle).
    pub overshoot: f64,
    /// Optional deterministic RNG seed; when `None`, seeds each plan from OS entropy.
    pub seed: Option<u64>,
}

impl Default for TrajectoryConfig {
    fn default() -> Self {
        Self::human()
    }
}

impl TrajectoryConfig {
    /// Smooth, critically-damped human-like motion profile.
    pub fn human() -> Self {
        Self {
            instant: false,
            steps: None,
            duration_us: None,
            curvature: 0.10,
            overshoot: 0.0,
            seed: None,
        }
    }

    /// Deterministic human-like motion profile for reproducible tests and replays.
    pub fn deterministic(seed: u64) -> Self {
        Self {
            seed: Some(seed),
            ..Self::human()
        }
    }

    /// Fast smooth motion profile for rapid UI interactions.
    pub fn fast() -> Self {
        Self {
            instant: false,
            steps: Some(12),
            duration_us: Some(65_000),
            curvature: 0.06,
            overshoot: 0.0,
            seed: None,
        }
    }

    /// Zero-latency instant jump profile.
    pub fn instant() -> Self {
        Self {
            instant: true,
            steps: Some(1),
            duration_us: Some(0),
            curvature: 0.0,
            overshoot: 0.0,
            seed: None,
        }
    }
}

/// Stateful wrapper around [`TrajectoryConfig`] for repeated motion planning.
#[derive(Debug, Clone)]
pub struct TrajectoryPlanner {
    pub config: TrajectoryConfig,
}

impl TrajectoryPlanner {
    pub fn new(config: TrajectoryConfig) -> Self {
        Self { config }
    }

    pub fn plan(&self, from: Point, to: Point) -> Vec<TrajectoryPoint> {
        plan_trajectory(from, to, &self.config)
    }
}

/// Minimum-jerk time-scaling polynomial (Flash & Hogan, 1985):
/// `s(t) = 10t^3 - 15t^4 + 6t^5` for `t in [0, 1]`.
///
/// Guarantees zero velocity and zero acceleration at both endpoints and strict
/// monotonicity on `[0, 1]`.
pub fn minimum_jerk(t: f64) -> f64 {
    let t = t.clamp(0.0, 1.0);
    let t2 = t * t;
    let t3 = t2 * t;
    t3 * (10.0 + t * (-15.0 + 6.0 * t))
}

/// First derivative of the minimum-jerk profile: `s'(t) = 30 t^2 (1 - t)^2`.
pub fn minimum_jerk_velocity(t: f64) -> f64 {
    let t = t.clamp(0.0, 1.0);
    let one_minus_t = 1.0 - t;
    30.0 * t * t * one_minus_t * one_minus_t
}

/// Evaluates a 2D cubic Bezier curve at parameter `u`.
pub fn cubic_bezier(
    p0: (f64, f64),
    p1: (f64, f64),
    p2: (f64, f64),
    p3: (f64, f64),
    u: f64,
) -> (f64, f64) {
    let v = 1.0 - u;
    let v2 = v * v;
    let v3 = v2 * v;
    let u2 = u * u;
    let u3 = u2 * u;

    let x = v3 * p0.0 + 3.0 * v2 * u * p1.0 + 3.0 * v * u2 * p2.0 + u3 * p3.0;
    let y = v3 * p0.1 + 3.0 * v2 * u * p1.1 + 3.0 * v * u2 * p2.1 + u3 * p3.1;
    (x, y)
}

/// Tiny deterministic SplitMix64 generator for subtle human micro-arc variation.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform float in `[0.0, 1.0)`.
    fn next_unit(&mut self) -> f64 {
        let bits = self.next_u64() >> 11;
        (bits as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    /// Uniform float in `[-1.0, 1.0)`.
    fn next_signed(&mut self) -> f64 {
        self.next_unit() * 2.0 - 1.0
    }
}

/// Plans a pointer trajectory from `from` to `to` according to `cfg`.
///
/// Guarantees:
/// - If `cfg.instant` is `true` or `from == to`, returns a single point at `to` with `delay_us == 0`.
/// - Otherwise returns `steps + 1` points starting at exact `from` (`delay_us == 0`) and ending
///   at exact `to`, following a cubic Bezier curve paced by the minimum-jerk velocity profile.
pub fn plan_trajectory(from: Point, to: Point, cfg: &TrajectoryConfig) -> Vec<TrajectoryPoint> {
    if cfg.instant || from == to {
        return vec![TrajectoryPoint {
            x: to.x,
            y: to.y,
            delay_us: 0,
        }];
    }

    let dx = f64::from(to.x) - f64::from(from.x);
    let dy = f64::from(to.y) - f64::from(from.y);
    let dist = (dx * dx + dy * dy).sqrt();

    let steps = cfg
        .steps
        .unwrap_or_else(|| {
            // High-refresh-rate (144-180Hz) adaptive step count: 16 steps for short moves
            // up to 44 for full 2K/4K sweeps (~4-6ms per frame when paired with 1ms OS timer).
            let auto = (16.0 + dist.sqrt() * 1.15).round() as usize;
            auto.clamp(16, 44)
        })
        .clamp(2, 2048);

    let total_duration_us = cfg.duration_us.unwrap_or_else(|| {
        // Snappy Fitts's Law human timing: ~85ms base + logarithmic distance scaling (capped at 260ms).
        let ms = 75.0 + 38.0 * (1.0 + dist / 45.0).ln();
        (ms.clamp(85.0, 260.0) * 1000.0).round() as u64
    });

    let seed = cfg.seed.unwrap_or_else(|| {
        let raw = os_random_bytes::<8>();
        u64::from_le_bytes(raw)
    });
    let mut rng = SplitMix64(seed ^ ((from.x as u64).wrapping_shl(16)) ^ (to.y as u64));

    // Unit tangent and unit normal of the chord.
    let tx = dx / dist;
    let ty = dy / dist;
    let nx = -ty;
    let ny = tx;

    // Subtle micro-arc control points along [0.22..0.36] and [0.66..0.82] of the chord.
    // Keeping 0 < alpha1 < alpha2 < 1 guarantees monotonic chord projection on [0, 1].
    let max_curv = if cfg.curvature.is_finite() {
        cfg.curvature.clamp(0.0, 0.35)
    } else {
        0.0
    };
    let arc_sign = if rng.next_u64() & 1 == 0 { 1.0 } else { -1.0 };
    let alpha1 = 0.25 + 0.10 * rng.next_unit();
    let alpha2 = 0.68 + 0.12 * rng.next_unit();
    let offset1 = arc_sign * max_curv * dist * (0.35 + 0.65 * rng.next_unit());
    let offset2 = arc_sign * max_curv * dist * (0.20 + 0.55 * rng.next_unit())
        + 0.15 * max_curv * dist * rng.next_signed();

    let p0 = (f64::from(from.x), f64::from(from.y));
    let p3 = (f64::from(to.x), f64::from(to.y));
    let p1 = (p0.0 + alpha1 * dx + offset1 * nx, p0.1 + alpha1 * dy + offset1 * ny);
    let p2 = (p0.0 + alpha2 * dx + offset2 * nx, p0.1 + alpha2 * dy + offset2 * ny);

    let overshoot = if cfg.overshoot.is_finite() {
        cfg.overshoot.clamp(0.0, 0.20)
    } else {
        0.0
    };
    let base_step_us = total_duration_us / (steps as u64);
    let mut remainder_us = total_duration_us % (steps as u64);

    let mut points = Vec::with_capacity(steps + 1);
    points.push(TrajectoryPoint {
        x: from.x,
        y: from.y,
        delay_us: 0,
    });

    for i in 1..steps {
        let tau = (i as f64) / (steps as f64);
        let u = minimum_jerk(tau);
        let (mut bx, mut by) = cubic_bezier(p0, p1, p2, p3, u);

        // Optional damped overshoot near target that smoothly decays to 0 at tau = 1.0.
        if overshoot > 0.0 && dist > 16.0 {
            let damp = (std::f64::consts::PI * tau.powi(4)).sin() * (1.0 - 0.35 * (1.0 - tau));
            let boost = overshoot * dist * damp;
            bx += tx * boost;
            by += ty * boost;
        }

        let extra = if remainder_us > 0 {
            remainder_us -= 1;
            1
        } else {
            0
        };

        points.push(TrajectoryPoint {
            x: bx.round() as i32,
            y: by.round() as i32,
            delay_us: base_step_us + extra,
        });
    }

    let final_extra = if remainder_us > 0 { 1 } else { 0 };
    points.push(TrajectoryPoint {
        x: to.x,
        y: to.y,
        delay_us: base_step_us + final_extra,
    });

    points
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimum_jerk_endpoints_symmetry_and_strict_monotonicity() {
        assert_eq!(minimum_jerk(0.0), 0.0);
        assert_eq!(minimum_jerk(1.0), 1.0);
        assert!((minimum_jerk(0.5) - 0.5).abs() < 1e-12);

        // Zero velocity at endpoints, peak velocity 1.875 at midpoint.
        assert_eq!(minimum_jerk_velocity(0.0), 0.0);
        assert_eq!(minimum_jerk_velocity(1.0), 0.0);
        assert!((minimum_jerk_velocity(0.5) - 1.875).abs() < 1e-12);

        let mut prev = -1.0;
        for i in 0..=100 {
            let t = (i as f64) / 100.0;
            let s = minimum_jerk(t);
            assert!(s > prev, "minimum_jerk not strictly monotonic at t={}", t);
            prev = s;
        }
    }

    #[test]
    fn planned_trajectory_endpoints_determinism_and_monotonic_chord_progress() {
        let from = Point::new(100, 120);
        let to = Point::new(920, 640);
        let cfg = TrajectoryConfig {
            instant: false,
            steps: Some(40),
            duration_us: Some(200_000),
            curvature: 0.12,
            overshoot: 0.0,
            seed: Some(0xDEAD_BEEF),
        };

        let p1 = plan_trajectory(from, to, &cfg);
        let p2 = plan_trajectory(from, to, &cfg);
        assert_eq!(p1, p2, "seeded trajectory must be 100% deterministic");
        assert_eq!(p1.len(), 41);
        assert_eq!((p1.first().unwrap().x, p1.first().unwrap().y), (from.x, from.y));
        assert_eq!(p1.first().unwrap().delay_us, 0);
        assert_eq!((p1.last().unwrap().x, p1.last().unwrap().y), (to.x, to.y));

        // Total delay matches configured duration.
        let total_delay: u64 = p1.iter().map(|p| p.delay_us).sum();
        assert_eq!(total_delay, 200_000);

        // Projection along chord must be monotonically non-decreasing when overshoot == 0.
        let dx = f64::from(to.x - from.x);
        let dy = f64::from(to.y - from.y);
        let norm = (dx * dx + dy * dy).sqrt();
        let mut prev_proj = -1e-6;
        let mut max_perp = 0.0f64;
        for pt in &p1 {
            let rx = f64::from(pt.x - from.x);
            let ry = f64::from(pt.y - from.y);
            let proj = (rx * dx + ry * dy) / norm;
            let perp = ((rx * (-dy) + ry * dx) / norm).abs();
            assert!(
                proj >= prev_proj - 1.5, // allow <=1px integer rounding tolerance
                "chord progress moved backward: {} < {}",
                proj,
                prev_proj
            );
            if proj > prev_proj {
                prev_proj = proj;
            }
            if perp > max_perp {
                max_perp = perp;
            }
        }
        // Micro-arc actually curves subtly away from straight line.
        assert!(max_perp > 5.0, "expected subtle arc curvature, got {}", max_perp);

        // Minimum-jerk profile: middle steps cover significantly more distance than start/end steps.
        let start_step = Point::new(p1[0].x, p1[0].y).distance_to(Point::new(p1[1].x, p1[1].y));
        let mid_step = Point::new(p1[19].x, p1[19].y).distance_to(Point::new(p1[20].x, p1[20].y));
        let end_step = Point::new(p1[39].x, p1[39].y).distance_to(Point::new(p1[40].x, p1[40].y));
        assert!(mid_step > start_step * 5.0);
        assert!(mid_step > end_step * 5.0);
    }

    #[test]
    fn instant_and_zero_distance_and_overshoot_dampening() {
        let from = Point::new(50, 50);
        let to = Point::new(500, 300);

        let inst = plan_trajectory(from, to, &TrajectoryConfig::instant());
        assert_eq!(inst.len(), 1);
        assert_eq!(inst[0], TrajectoryPoint { x: 500, y: 300, delay_us: 0 });

        let noop = plan_trajectory(from, from, &TrajectoryConfig::human());
        assert_eq!(noop.len(), 1);
        assert_eq!(noop[0], TrajectoryPoint { x: 50, y: 50, delay_us: 0 });

        // With subtle overshoot, cursor passes slightly past target then dampens back to exact target.
        let over_cfg = TrajectoryConfig {
            instant: false,
            steps: Some(40),
            duration_us: Some(160_000),
            curvature: 0.04,
            overshoot: 0.05,
            seed: Some(7),
        };
        let over = plan_trajectory(Point::new(0, 0), Point::new(400, 0), &over_cfg);
        assert_eq!(over.last().unwrap().x, 400);
        assert_eq!(over.last().unwrap().y, 0);
        let max_x = over.iter().map(|p| p.x).max().unwrap();
        assert!(max_x > 400 && max_x <= 425, "expected dampened overshoot, max_x={}", max_x);
    }
}
