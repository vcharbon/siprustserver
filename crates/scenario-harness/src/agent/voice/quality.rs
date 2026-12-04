//! What the media measure accepts of one direction of a call, and how a
//! measure is judged against it: the cut at the start of a stream against
//! its own window, the longest silence in the middle as one hole, and the
//! loss in the middle by its share of what was owed past the cut, judged
//! only past the milliseconds that pass unnoticed (ADR-0072 §11).

use std::time::Duration;

/// What the measure accepts; each figure is judged by its own thresholds
/// and the verdict is the worst. A cut at the start up to `reported_up_to`
/// passes, its figure reported; up to `start_window` it is a degradation;
/// past it the run fails. The longest silence in the middle up to
/// `reported_up_to` passes; up to `fails_past` it is a degradation; past it
/// the run fails. The total lost in the middle is shown in milliseconds and
/// judged by its ratio alone, in thousandths of what was owed past the cut,
/// once it is past `reported_up_to`: up to `ratio_reported_up_to` it is
/// reported, up to `ratio_fails_past` a degradation, past it the run fails.
/// A run sets the listener judgement's with
/// [`Harness::listener_quality`](crate::Harness::listener_quality) and the
/// media measure's with
/// [`Harness::measure_quality`](crate::Harness::measure_quality).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenerQuality {
    pub reported_up_to: Duration,
    pub fails_past: Duration,
    pub start_window: Duration,
    pub ratio_reported_up_to: u32,
    pub ratio_fails_past: u32,
}

impl ListenerQuality {
    /// A 200 ms cut or hole passes unnoticed, as a listener hears it; a cut
    /// or a hole up to 500 ms is a degradation, more fails. A loss in the
    /// middle past 200 ms in all is reported up to 1 % of what was owed, a
    /// degradation up to 5 %, a failure past. Provisional figures.
    pub const DEFAULT: ListenerQuality = ListenerQuality {
        reported_up_to: Duration::from_millis(200),
        fails_past: Duration::from_millis(500),
        start_window: Duration::from_millis(500),
        ratio_reported_up_to: 10,
        ratio_fails_past: 50,
    };

    /// Nothing may be cut or lost: one packet the measure counts fails the
    /// run. For a test whose subject is that nothing is lost.
    pub const NOTHING_LOST: ListenerQuality = ListenerQuality {
        reported_up_to: Duration::ZERO,
        fails_past: Duration::ZERO,
        start_window: Duration::ZERO,
        ratio_reported_up_to: 0,
        ratio_fails_past: 0,
    };

    /// The listener judgement of the suites whose relay is simulated on a
    /// lossless fabric ([`Harness::simulated_relay`](crate::Harness::simulated_relay)):
    /// nothing lost in the middle, any silence there failing, a ratio of
    /// zero, and a cut at the start of one 20 ms frame at most, which
    /// passes: the anchored call's relay drops the callee's first packet,
    /// which reaches it before its side is stated. The media measure of
    /// those suites accepts nothing ([`NOTHING_LOST`](Self::NOTHING_LOST)):
    /// the rules do not count that packet owed.
    pub const SIMULATED_RELAY: ListenerQuality = ListenerQuality {
        reported_up_to: Duration::from_millis(20),
        start_window: Duration::from_millis(20),
        ..Self::NOTHING_LOST
    };

    /// The level of `measured` and every reason at that level: the worse of
    /// [`judge_cut`](Self::judge_cut) and [`judge_middle`](Self::judge_middle).
    pub(crate) fn judge(&self, measured: &Measured) -> Verdict {
        self.judge_cut(measured).worse(self.judge_middle(measured))
    }

    /// The cut at the start against the start window: reported up to
    /// `reported_up_to`, a degradation up to `start_window`, a failure past.
    pub(crate) fn judge_cut(&self, measured: &Measured) -> Verdict {
        let cut = measured.cut;
        if cut > self.start_window {
            Verdict::fails(format!(
                "cut at the start past the {} ms start window",
                ms(self.start_window)
            ))
        } else if cut > self.reported_up_to {
            Verdict::degraded(format!("cut at the start {}", self.unnoticed()))
        } else {
            Verdict::HEARD
        }
    }

    /// The loss in the middle: its longest silence, one hole, against
    /// `reported_up_to` and `fails_past`; its total by its ratio to what was
    /// owed alone, and only past `reported_up_to`. A path whose frames cannot
    /// be told apart in order holds its whole loss for its longest silence.
    pub(crate) fn judge_middle(&self, measured: &Measured) -> Verdict {
        let longest = measured.longest.unwrap_or(measured.middle);
        let hole = if longest > self.fails_past {
            let accepted = ms(self.fails_past);
            Verdict::fails(format!("longest silence past the {accepted} ms the measure accepts"))
        } else if longest > self.reported_up_to {
            Verdict::degraded(format!("longest silence {}", self.unnoticed()))
        } else {
            Verdict::HEARD
        };
        let past_floor = measured.middle > self.reported_up_to;
        let ratio = |permille: u32, level: Level| {
            let lost = format!("{} of what it owed lost in the middle", percent(measured.ratio()));
            let why = format!("{lost}, past the {} the measure accepts", percent(permille));
            (past_floor && measured.exceeds(permille)).then_some(Verdict { level, why: Some(why) })
        };
        let by_ratio = ratio(self.ratio_fails_past, Level::Fails)
            .or_else(|| ratio(self.ratio_reported_up_to, Level::Degraded))
            .unwrap_or(Verdict::HEARD);
        hole.worse(by_ratio)
    }

    /// `past the N ms that pass unnoticed`.
    fn unnoticed(&self) -> String {
        format!("past the {} ms that pass unnoticed", ms(self.reported_up_to))
    }
}

impl Default for ListenerQuality {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// How a measure ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Level {
    /// Within what passes unnoticed: the figure is reported.
    Heard,
    /// A degradation: the run passes and reports it.
    Degraded,
    /// The run fails.
    Fails,
}

/// A measure's level, and the threshold it went past when it is not heard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Verdict {
    pub(crate) level: Level,
    pub(crate) why: Option<String>,
}

impl Verdict {
    const HEARD: Verdict = Verdict { level: Level::Heard, why: None };

    fn fails(why: String) -> Self {
        Self { level: Level::Fails, why: Some(why) }
    }

    fn degraded(why: String) -> Self {
        Self { level: Level::Degraded, why: Some(why) }
    }

    /// The worse of `self` and `other`; on a tie past heard, both reasons,
    /// `self`'s first.
    pub(crate) fn worse(self, other: Verdict) -> Verdict {
        match other.level.cmp(&self.level) {
            std::cmp::Ordering::Greater => other,
            std::cmp::Ordering::Less => self,
            std::cmp::Ordering::Equal => {
                let why = match (self.why, other.why) {
                    (Some(first), Some(second)) => Some(format!("{first}; {second}")),
                    (first, second) => first.or(second),
                };
                Verdict { level: self.level, why }
            }
        }
    }

    /// The verdict, and `figure` as it states it ([`detail`](Self::detail)).
    pub(crate) fn detail_of(self, figure: String) -> (Verdict, String) {
        let detail = self.detail(figure);
        (self, detail)
    }

    /// `figure` as the verdict states it: marked `degraded:` and followed by
    /// the thresholds passed, or followed by the thresholds that fail it.
    pub(crate) fn detail(&self, figure: String) -> String {
        match (&self.level, &self.why) {
            (Level::Heard, _) | (_, None) => figure,
            (Level::Degraded, Some(why)) => format!("degraded: {figure}, {why}"),
            (Level::Fails, Some(why)) => format!("{figure}, {why}"),
        }
    }
}

/// One direction's measure: the cut at the start of its stream, the loss
/// in the middle, what was owed past the cut, and its longest silence,
/// `None` where the frames cannot be told apart in order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Measured {
    pub(crate) cut: Duration,
    pub(crate) middle: Duration,
    pub(crate) owed: Duration,
    pub(crate) longest: Option<Duration>,
}

impl Measured {
    /// The loss in the middle in thousandths of what was owed past the cut,
    /// rounded; none lost of nothing owed is 0.
    fn ratio(&self) -> u64 {
        let (middle, owed) = (ms(self.middle), ms(self.owed));
        let scaled = middle.saturating_mul(1000).saturating_add(owed / 2);
        scaled.checked_div(owed).unwrap_or_default()
    }

    /// Whether the loss in the middle is more than `permille` thousandths
    /// of what was owed past the cut.
    fn exceeds(&self, permille: u32) -> bool {
        let allowed = u64::from(permille).saturating_mul(ms(self.owed));
        ms(self.middle).saturating_mul(1000) > allowed
    }

    /// The figures, in the words a report line gives them.
    pub(crate) fn figures(&self) -> String {
        format!("{}, {}", self.cut_figure(), self.middle_figures())
    }

    /// The cut at the start, in the words a report line gives it.
    pub(crate) fn cut_figure(&self) -> String {
        format!("cut at the start {} ms", ms(self.cut))
    }

    /// The loss in the middle, its ratio and its longest silence, in the
    /// words a report line gives them.
    pub(crate) fn middle_figures(&self) -> String {
        let longest = match self.longest {
            Some(longest) => format!("{} ms", ms(longest)),
            None => "not known, the path renumbers the frames".to_string(),
        };
        format!(
            "lost in the middle {} ms ({} of what it owed), longest silence {longest}",
            ms(self.middle),
            percent(self.ratio())
        )
    }
}

/// `duration` in whole milliseconds.
fn ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// `permille` thousandths as a percentage with one decimal: `2.0 %`.
fn percent(permille: impl Into<u64>) -> String {
    let permille = permille.into();
    format!("{}.{} %", permille / 10, permille % 10)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn measured(cut: u64, middle: u64, owed: u64) -> Measured {
        Measured {
            cut: Duration::from_millis(cut),
            middle: Duration::from_millis(middle),
            owed: Duration::from_millis(owed),
            longest: Some(Duration::from_millis(middle)),
        }
    }

    /// [`measured`] whose loss in the middle is scattered: its longest
    /// silence `longest`.
    fn scattered(middle: u64, owed: u64, longest: u64) -> Measured {
        Measured { longest: Some(Duration::from_millis(longest)), ..measured(0, middle, owed) }
    }

    #[test]
    fn a_loss_within_the_floor_is_never_judged_by_its_ratio() {
        let one_packet_of_600_ms = measured(0, 20, 600);
        assert_eq!(ListenerQuality::DEFAULT.judge(&one_packet_of_600_ms).level, Level::Heard);
    }

    #[test]
    fn a_loss_past_the_floor_fails_past_its_ratio_and_not_at_it() {
        let quality = ListenerQuality::DEFAULT;
        assert_eq!(quality.judge(&scattered(300, 6000, 20)).level, Level::Degraded);
        let failed = quality.judge(&scattered(300, 5999, 20));
        assert_eq!(failed.level, Level::Fails);
        assert_eq!(
            failed.why.as_deref(),
            Some("5.0 % of what it owed lost in the middle, past the 5.0 % the measure accepts")
        );
    }

    #[test]
    fn a_scattered_loss_is_judged_by_its_ratio_and_never_by_its_total() {
        let quality = ListenerQuality::DEFAULT;
        assert_eq!(quality.judge(&scattered(580, 58_000, 20)).level, Level::Heard);
        assert_eq!(quality.judge(&scattered(600, 58_000, 20)).level, Level::Degraded);
    }

    #[test]
    fn the_longest_silence_is_judged_as_one_hole_and_not_at_its_bounds() {
        let quality = ListenerQuality::DEFAULT;
        assert_eq!(quality.judge(&scattered(200, 60_000, 200)).level, Level::Heard);
        assert_eq!(quality.judge(&scattered(220, 60_000, 220)).level, Level::Degraded);
        assert_eq!(quality.judge(&scattered(500, 60_000, 500)).level, Level::Degraded);
        let failed = quality.judge(&scattered(520, 60_000, 520));
        assert_eq!(failed.level, Level::Fails);
        assert_eq!(
            failed.why.as_deref(),
            Some("longest silence past the 500 ms the measure accepts")
        );
    }

    #[test]
    fn every_figure_that_fails_is_named_with_its_threshold() {
        let failed = ListenerQuality::DEFAULT
            .judge(&Measured { cut: Duration::from_millis(600), ..scattered(600, 1000, 600) });
        assert_eq!(
            failed.why.as_deref(),
            Some(
                "cut at the start past the 500 ms start window; longest silence past the 500 ms \
                 the measure accepts; 60.0 % of what it owed lost in the middle, past the 5.0 % \
                 the measure accepts"
            )
        );
    }

    #[test]
    fn the_cut_is_judged_against_its_window_and_not_the_losss_thresholds() {
        let wide =
            ListenerQuality { start_window: Duration::from_secs(1), ..ListenerQuality::DEFAULT };
        assert_eq!(wide.judge(&measured(600, 0, 10_000)).level, Level::Degraded);
        let failed = ListenerQuality::DEFAULT.judge(&measured(600, 0, 10_000));
        assert_eq!(failed.why.as_deref(), Some("cut at the start past the 500 ms start window"));
    }

    #[test]
    fn nothing_lost_fails_one_packet_cut_or_lost() {
        let quality = ListenerQuality::NOTHING_LOST;
        assert_eq!(quality.judge(&measured(20, 0, 10_000)).level, Level::Fails);
        assert_eq!(quality.judge(&measured(0, 20, 10_000)).level, Level::Fails);
        assert_eq!(quality.judge(&measured(0, 0, 10_000)).level, Level::Heard);
    }

    #[test]
    fn a_path_that_renumbers_its_frames_holds_its_whole_loss_for_its_longest_silence() {
        let quality = ListenerQuality::DEFAULT;
        let unplaced = |middle| Measured { longest: None, ..measured(0, middle, 60_000) };
        assert_eq!(quality.judge(&unplaced(500)).level, Level::Degraded);
        let failed = quality.judge(&unplaced(520));
        assert_eq!(
            failed.why.as_deref(),
            Some("longest silence past the 500 ms the measure accepts")
        );
    }

    #[test]
    fn the_simulated_relays_listener_passes_one_frame_at_the_start_and_nothing_more() {
        let quality = ListenerQuality::SIMULATED_RELAY;
        assert_eq!(quality.judge(&measured(20, 0, 10_000)).level, Level::Heard);
        let failed = quality.judge(&measured(40, 0, 10_000));
        assert_eq!(failed.why.as_deref(), Some("cut at the start past the 20 ms start window"));
        assert_eq!(quality.judge(&measured(0, 20, 10_000)).level, Level::Fails);
    }
}
