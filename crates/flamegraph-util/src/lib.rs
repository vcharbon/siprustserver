//! On-demand CPU flamegraph capture for the runner binaries.
//!
//! A SIGPROF-sampling profiler (pprof-rs) that, on request, samples ALL threads
//! of the current process for a fixed window and renders an inferno flamegraph
//! SVG. No `perf`, no privileges, no kernel PMU — works in an unprivileged
//! container on a kernel where `perf` is unavailable. Backs the
//! `/debug/flamegraph` HTTP route of probe-http's `flamegraph` feature, on the
//! loopback listeners of a profiling build of the b2bua worker or the front
//! proxy (e.g. around a chaos reboot), and the load driver's.
//!
//! When idle there is ZERO overhead: the SIGPROF handler exists only while a
//! [`pprof::ProfilerGuard`] is alive (i.e. only during an active capture).

// The panic set at deny outside test code (ADR-0051 §3).
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::string_slice,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

mod fold;

use std::time::Duration;

/// Sample the current process for `seconds` at `freq` Hz and return a flamegraph
/// SVG; a window with no sample gives an SVG that says so.
///
/// Blocking (it `thread::sleep`s the window and renders synchronously) — call it
/// from `tokio::task::spawn_blocking` so it never parks an async worker. Errs if
/// a profiler is already running (pprof permits one active guard per process) or
/// if report/SVG rendering fails.
pub fn capture_svg(seconds: u64, freq: i32) -> Result<Vec<u8>, String> {
    let guard = pprof::ProfilerGuardBuilder::default()
        .frequency(freq)
        // Don't attribute samples to the unwinder/runtime/libc frames — keeps
        // the graph to application stacks.
        .blocklist(&["libc", "libgcc", "pthread", "vdso"])
        .build()
        .map_err(|e| format!("profiler start failed (already running?): {e}"))?;
    std::thread::sleep(Duration::from_secs(seconds));
    let report = guard.report().build().map_err(|e| format!("report build failed: {e}"))?;
    let lines: Vec<String> =
        report.data.iter().map(|(frames, count)| fold::folded_line(frames, *count)).collect();
    render(&lines, seconds)
}

/// The flamegraph SVG of folded `lines`; of none, an SVG saying the window of
/// `seconds` held no CPU sample.
fn render(lines: &[String], seconds: u64) -> Result<Vec<u8>, String> {
    if lines.is_empty() {
        return Ok(format!(
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="480" height="60"><text x="20" y="35" font-family="sans-serif" font-size="16">no CPU sample in {seconds} s</text></svg>"#
        )
        .into_bytes());
    }
    let mut svg = Vec::new();
    inferno::flamegraph::from_lines(
        &mut inferno::flamegraph::Options::default(),
        lines.iter().map(String::as_str),
        &mut svg,
    )
    .map_err(|e| format!("flamegraph render failed: {e}"))?;
    Ok(svg)
}

/// Parse `?seconds=N` out of a raw HTTP request target (e.g.
/// `/debug/flamegraph?seconds=30`), falling back to `default` and clamping to
/// `[1, max]`. Shared by both metrics servers' route handlers.
pub fn parse_seconds(target: &str, default: u64, max: u64) -> u64 {
    target
        .split('?')
        .nth(1)
        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("seconds=")))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(default)
        .clamp(1, max)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_seconds_defaults_and_clamps() {
        assert_eq!(parse_seconds("/debug/flamegraph", 20, 120), 20);
        assert_eq!(parse_seconds("/debug/flamegraph?seconds=30", 20, 120), 30);
        assert_eq!(parse_seconds("/debug/flamegraph?seconds=9999", 20, 120), 120);
        assert_eq!(parse_seconds("/debug/flamegraph?seconds=0", 20, 120), 1);
        assert_eq!(parse_seconds("/debug/flamegraph?x=1&seconds=5", 20, 120), 5);
        assert_eq!(parse_seconds("/debug/flamegraph?seconds=junk", 20, 120), 20);
    }

    #[test]
    fn a_window_with_no_sample_is_an_svg_that_says_so() {
        let svg = String::from_utf8(render(&[], 3).expect("render")).expect("UTF-8");
        assert!(svg.starts_with("<svg") && svg.ends_with("</svg>"), "{svg}");
        assert!(svg.contains("no CPU sample in 3 s"), "{svg}");
    }

    #[test]
    #[ignore = "slow lane: real clock >= 1 s"]
    fn capture_produces_an_svg() {
        // Burn CPU in worker threads for the whole window so the sampler has
        // real stacks to collect.
        let handles: Vec<_> = (0..2)
            .map(|_| {
                std::thread::spawn(|| {
                    let mut x = 0u64;
                    let start = std::time::Instant::now();
                    while start.elapsed().as_millis() < 1200 {
                        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                    }
                    x
                })
            })
            .collect();
        let svg = capture_svg(1, 197).expect("capture");
        for h in handles {
            let _ = h.join();
        }
        // inferno emits a standalone SVG document; the `<svg` tag always appears.
        assert!(!svg.is_empty(), "empty svg");
        assert!(svg.windows(4).any(|w| w == b"<svg"), "no <svg tag in {} bytes", svg.len());
        let text = String::from_utf8_lossy(&svg);
        assert!(!text.contains("no CPU sample"), "the sampler saw none of the burn");
    }
}
