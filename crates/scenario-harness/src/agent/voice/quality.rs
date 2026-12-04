//! What the media measure accepts of one direction of a call, and how a
//! measure is judged against it: the cut at the start of a stream against
//! its own window, the loss in the middle in milliseconds, and that loss's
//! share of what was owed past the cut, judged only past the milliseconds
//! that pass unnoticed (ADR-0072 §11).

use std::time::Duration;

/// What the measure accepts. A cut at the start up to `reported_up_to`
/// passes, its figure reported; up to `start_window` it is a degradation;
/// past it the run fails. A loss in the middle up to `reported_up_to`
/// passes; up to `fails_past` it is a degradation; past it the run fails.
/// A loss in the middle past `reported_up_to` is judged by its ratio too, in
/// thousandths of what was owed past the cut: up to `ratio_reported_up_to`
/// it is reported, up to `ratio_fails_past` a degradation, past it the run
/// fails. A run sets its own with
/// [`Harness::listener_quality`](crate::Harness::listener_quality), the one
/// place a test tightens or widens what the measure accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenerQuality {
    pub reported_up_to: Duration,
    pub fails_past: Duration,
    pub start_window: Duration,
    pub ratio_reported_up_to: u32,
    pub ratio_fails_past: u32,
}

impl ListenerQuality {
    /// 200 ms cut or lost passes unnoticed, as a listener hears it; a cut up
    /// to 500 ms, or a loss up to 500 ms and 5 % of what was owed, is a
    /// degradation; more fails. A loss past 200 ms and up to 1 % is
    /// reported. Provisional figures.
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

    /// The level of `measured`, and why when it is not heard: the reason of
    /// the cut first, then of the loss in milliseconds, then of its ratio.
    pub(crate) fn judge(&self, measured: &Measured) -> Verdict {
        let unnoticed = || format!("past the {} ms that pass unnoticed", ms(self.reported_up_to));
        let cut = if measured.cut > self.start_window {
            Verdict::fails(format!("past the {} ms start window", ms(self.start_window)))
        } else if measured.cut > self.reported_up_to {
            Verdict::degraded(unnoticed())
        } else {
            Verdict::HEARD
        };
        let loss = if measured.middle > self.fails_past {
            Verdict::fails(format!("past the {} ms the judgement accepts", ms(self.fails_past)))
        } else if measured.middle > self.reported_up_to {
            Verdict::degraded(unnoticed())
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
        [cut, loss, by_ratio].into_iter().fold(Verdict::HEARD, Verdict::worse)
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

    /// The worse of `self` and `other`, the earlier on a tie.
    fn worse(self, other: Verdict) -> Verdict {
        if other.level > self.level {
            other
        } else {
            self
        }
    }

    /// `figure` as the verdict states it: marked `degraded:` and followed by
    /// the threshold passed, or followed by the threshold that fails it.
    pub(crate) fn detail(&self, figure: String) -> String {
        match (&self.level, &self.why) {
            (Level::Heard, _) | (_, None) => figure,
            (Level::Degraded, Some(why)) => format!("degraded: {figure}, {why}"),
            (Level::Fails, Some(why)) => format!("{figure}, {why}"),
        }
    }
}

/// One direction's measure: the cut at the start of its stream, the loss
/// in the middle, what was owed past the cut, and the longest silence one
/// loss made, `None` where the frames cannot be told apart in order.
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
        let longest = match self.longest {
            Some(longest) => format!("{} ms", ms(longest)),
            None => "not known, the path renumbers the frames".to_string(),
        };
        format!(
            "cut at the start {} ms, lost in the middle {} ms ({} of what it owed), longest silence {longest}",
            ms(self.cut),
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

    #[test]
    fn a_loss_within_the_floor_is_never_judged_by_its_ratio() {
        let one_packet_of_600_ms = measured(0, 20, 600);
        assert_eq!(ListenerQuality::DEFAULT.judge(&one_packet_of_600_ms).level, Level::Heard);
    }

    #[test]
    fn a_loss_past_the_floor_fails_past_its_ratio_and_not_at_it() {
        let quality = ListenerQuality::DEFAULT;
        assert_eq!(quality.judge(&measured(0, 300, 6000)).level, Level::Degraded);
        let failed = quality.judge(&measured(0, 300, 5999));
        assert_eq!(failed.level, Level::Fails);
        assert_eq!(
            failed.why.as_deref(),
            Some("5.0 % of what it owed lost in the middle, past the 5.0 % the measure accepts")
        );
    }

    #[test]
    fn the_cut_is_judged_against_its_window_and_not_the_losss_thresholds() {
        let wide =
            ListenerQuality { start_window: Duration::from_secs(1), ..ListenerQuality::DEFAULT };
        assert_eq!(wide.judge(&measured(600, 0, 10_000)).level, Level::Degraded);
        let failed = ListenerQuality::DEFAULT.judge(&measured(600, 0, 10_000));
        assert_eq!(failed.why.as_deref(), Some("past the 500 ms start window"));
    }

    #[test]
    fn nothing_lost_fails_one_packet_cut_or_lost() {
        let quality = ListenerQuality::NOTHING_LOST;
        assert_eq!(quality.judge(&measured(20, 0, 10_000)).level, Level::Fails);
        assert_eq!(quality.judge(&measured(0, 20, 10_000)).level, Level::Fails);
        assert_eq!(quality.judge(&measured(0, 0, 10_000)).level, Level::Heard);
    }
}
