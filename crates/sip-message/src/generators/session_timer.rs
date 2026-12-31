//! RFC 4028 on a message the back-to-back UA mints toward a leg: whether that
//! message offers the session timer, its interval and refresher, the floor
//! that interval is held to, raising an interval below it, and withdrawing the
//! negotiation from one that takes no part in it.

use crate::header::{self, HeaderName, HeaderValue};
use crate::types::SipHeader;

/// The option tag naming the session timer extension (RFC 4028 §3).
const TIMER: &str = "timer";

/// The smallest session interval and `Min-SE` any message may state, in
/// seconds (RFC 4028 §5), and the floor a request without `Min-SE` names.
pub const MIN_SESSION_INTERVAL: u32 = 90;

/// True iff `headers` offer the session timer: their `Supported` lines, read
/// as one set (RFC 3261 §7.3.1), name `timer` (RFC 4028 §7.1).
pub fn offers_session_timer(headers: &[SipHeader]) -> bool {
    headers
        .iter()
        .filter(|h| HeaderName::Supported.matches(&h.name))
        .filter_map(|h| header::Supported::parse(&h.value).ok())
        .any(|set| set.contains(TIMER))
}

/// True iff `headers` name `timer` in `Supported` or in `Require`: the
/// request's sender takes part in the session timer and can retry after a
/// 422 (RFC 4028 §7.1, §7.3).
pub fn names_session_timer(headers: &[SipHeader]) -> bool {
    let requires = headers
        .iter()
        .filter(|h| HeaderName::Require.matches(&h.name))
        .filter_map(|h| header::Require::parse(&h.value).ok())
        .any(|set| set.contains(TIMER));
    requires || offers_session_timer(headers)
}

/// The session interval `headers` state in `Session-Expires`, in seconds;
/// `None` where it is absent or does not read.
pub fn session_interval(headers: &[SipHeader]) -> Option<u32> {
    session_expires(headers)?.token().parse().ok()
}

/// The side of a transaction that refreshes the session, as the `refresher`
/// parameter names it (RFC 4028 §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refresher {
    Uac,
    Uas,
}

impl Refresher {
    /// The parameter's value.
    pub fn as_wire_str(self) -> &'static str {
        match self {
            Refresher::Uac => "uac",
            Refresher::Uas => "uas",
        }
    }
}

/// The refresher `headers` name on the `Session-Expires` line
/// [`session_interval`] reads; `None` where that line is absent or does not
/// read, or its parameter names neither side.
pub fn session_refresher(headers: &[SipHeader]) -> Option<Refresher> {
    let stated = session_expires(headers)?;
    let named = stated.param("refresher")?.as_token()?;
    [Refresher::Uac, Refresher::Uas]
        .into_iter()
        .find(|r| r.as_wire_str().eq_ignore_ascii_case(named))
}

/// The first `Session-Expires` line of `headers`, where it reads.
fn session_expires(headers: &[SipHeader]) -> Option<header::SessionExpires> {
    let line = headers.iter().find(|h| HeaderName::SessionExpires.matches(&h.name))?;
    header::SessionExpires::parse(&line.value).ok()
}

/// The `Min-SE` `headers` state, in seconds; `None` where it is absent or
/// does not read.
pub fn min_se(headers: &[SipHeader]) -> Option<u32> {
    let line = headers.iter().find(|h| HeaderName::MinSe.matches(&h.name))?;
    header::MinSe::parse(&line.value).ok().map(|m| m.value())
}

/// The smallest session interval a request stating `headers` admits: its
/// `Min-SE`, read as [`MIN_SESSION_INTERVAL`] where it is absent or below it
/// (RFC 4028 §5).
pub fn interval_floor(headers: &[SipHeader]) -> u32 {
    min_se(headers).map_or(MIN_SESSION_INTERVAL, |m| m.max(MIN_SESSION_INTERVAL))
}

/// The `Min-SE` a 422 owes a request stating `headers`: its floor
/// ([`interval_floor`]), where the request names `timer`
/// ([`names_session_timer`]) and asks an interval below that floor (RFC 4028
/// §8.1, §9). `None` for a request fit to carry on: a request without
/// `timer` has its interval raised instead ([`raise_to_interval_floor`]).
pub fn interval_too_small(headers: &[SipHeader]) -> Option<u32> {
    interval_under(headers, MIN_SESSION_INTERVAL)
}

/// [`interval_too_small`] for a receiver that accepts no interval under
/// `least` either: the floor is the larger of the two.
pub fn interval_under(headers: &[SipHeader], least: u32) -> Option<u32> {
    let floor = interval_floor(headers).max(least);
    let asked = session_interval(headers)?;
    (asked < floor && names_session_timer(headers)).then_some(floor)
}

/// Hold a request's session timer to its floor (RFC 4028 §5, §8.1): a
/// `Min-SE` below [`MIN_SESSION_INTERVAL`] states that minimum, and a
/// `Session-Expires` below the floor ([`interval_floor`]) rises to it, its
/// parameters kept, with a `Min-SE` stating the floor added where the
/// request carried none. An interval at or above the floor and every other
/// line stay as they were.
pub fn raise_to_interval_floor(headers: &mut Vec<SipHeader>) {
    let floor = interval_floor(headers);
    let mut floor_stated = false;
    for line in headers.iter_mut().filter(|h| HeaderName::MinSe.matches(&h.name)) {
        floor_stated = true;
        let read = header::MinSe::parse(&line.value).ok().map(|m| m.value());
        if read.is_some_and(|m| m < MIN_SESSION_INTERVAL) {
            line.value = MIN_SESSION_INTERVAL.to_string().into();
        }
    }
    if session_interval(headers).is_none_or(|asked| asked >= floor) {
        return;
    }
    for line in headers.iter_mut().filter(|h| HeaderName::SessionExpires.matches(&h.name)) {
        if let Ok(asked) = header::SessionExpires::parse(&line.value) {
            line.value = asked.with_token(floor.to_string()).to_wire().into();
        }
    }
    if !floor_stated {
        let name = HeaderName::MinSe.as_wire_str().to_string();
        headers.push(SipHeader { name: name.into(), value: floor.to_string().into() });
    }
}

/// What an INVITE, an UPDATE or its 2xx states of the session timer its
/// sender runs itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionTimerLines {
    /// The `Session-Expires`, in seconds.
    pub interval: u32,
    /// The refresher it names; `None` leaves the choice to the receiver.
    pub refresher: Option<Refresher>,
    /// The `Min-SE`, in seconds.
    pub min_se: Option<u32>,
}

/// State `lines` on `headers`, which carry neither a `Session-Expires` nor a
/// `Min-SE` ([`withdraw_session_timer`]).
pub fn state_session_timer(headers: &mut Vec<SipHeader>, lines: SessionTimerLines) {
    let named = |r: Refresher| format!(";refresher={}", r.as_wire_str());
    let refresher = lines.refresher.map(named).unwrap_or_default();
    push_line(headers, HeaderName::SessionExpires, format!("{}{refresher}", lines.interval));
    if let Some(floor) = lines.min_se {
        push_line(headers, HeaderName::MinSe, floor.to_string());
    }
}

/// Name `timer` in the `Supported` of `headers`, on the line they carry or on
/// one of its own; nothing where they offer it ([`offers_session_timer`]).
pub fn offer_session_timer(headers: &mut Vec<SipHeader>) {
    if offers_session_timer(headers) {
        return;
    }
    let reads = |h: &&mut SipHeader| {
        HeaderName::Supported.matches(&h.name)
            && header::Supported::parse(&h.value).is_ok_and(|set| !set.is_empty())
    };
    match headers.iter_mut().find(reads) {
        Some(line) => line.value = format!("{}, {TIMER}", line.value).into(),
        None => push_line(headers, HeaderName::Supported, TIMER.to_string()),
    }
}

/// Require `timer` on a 2xx whose request's sender refreshes the session or
/// takes part in its timer (RFC 4028 §9); `headers` require it nowhere else.
pub fn require_session_timer(headers: &mut Vec<SipHeader>) {
    push_line(headers, HeaderName::Require, TIMER.to_string());
}

fn push_line(headers: &mut Vec<SipHeader>, name: HeaderName, value: String) {
    let name = name.as_wire_str().to_string();
    headers.push(SipHeader { name: name.into(), value: value.into() });
}

/// Withdraw the session-timer negotiation from a minted message whose leg
/// takes no part in it: `Session-Expires` and `Min-SE` go, and each `Require`
/// line loses its `timer` tag, a line left naming nothing going with it. Every
/// other line stays byte-identical.
pub fn withdraw_session_timer(headers: &mut Vec<SipHeader>) {
    headers.retain(|h| {
        !HeaderName::SessionExpires.matches(&h.name) && !HeaderName::MinSe.matches(&h.name)
    });
    let mut kept = Vec::with_capacity(headers.len());
    for h in std::mem::take(headers) {
        if !HeaderName::Require.matches(&h.name) {
            kept.push(h);
            continue;
        }
        let Ok(required) = header::Require::parse(&h.value) else {
            kept.push(h);
            continue;
        };
        if !required.contains(TIMER) {
            kept.push(h);
            continue;
        }
        let rest = required.without(TIMER);
        if !rest.is_empty() {
            kept.push(SipHeader { name: h.name, value: rest.to_wire().into() });
        }
    }
    *headers = kept;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdr(name: &str, value: &str) -> SipHeader {
        SipHeader { name: name.to_string().into(), value: value.to_string().into() }
    }

    fn pairs(headers: &[SipHeader]) -> Vec<(String, String)> {
        headers.iter().map(|h| (h.name.to_string(), h.value.to_string())).collect()
    }

    #[test]
    fn the_offer_is_the_timer_tag_in_any_supported_line() {
        assert!(offers_session_timer(&[hdr("Supported", "100rel"), hdr("supported", "Timer")]));
        assert!(!offers_session_timer(&[hdr("Supported", "100rel"), hdr("Require", "timer")]));
        assert!(!offers_session_timer(&[]));
    }

    /// The refresher is one of two tokens, case aside, under the header's either
    /// name; any other value, a quoted one included, names nobody.
    #[test]
    fn the_refresher_is_uac_or_uas_and_nothing_else() {
        let named = |value: &str| session_refresher(&[hdr("Session-Expires", value)]);
        assert_eq!(named("600;refresher=uac"), Some(Refresher::Uac));
        assert_eq!(named("600 ; Refresher = UAS ;x=1"), Some(Refresher::Uas));
        assert_eq!(session_refresher(&[hdr("x", "600;refresher=uas")]), Some(Refresher::Uas));
        for value in ["600", "600;refresher", "600;refresher=x", "600;refresher=\"uac\"", "abc"] {
            assert_eq!(named(value), None, "{value}");
        }
        assert_eq!(session_refresher(&[hdr("Supported", "timer")]), None);
    }

    /// RFC 4028 §8.1, §9: only a request that names `timer` and asks below its
    /// floor is owed a 422, stating that floor; Min-SE under 90 reads 90.
    #[test]
    fn a_422_is_owed_only_below_the_floor_and_with_timer() {
        let asked = |rows: &[(&str, &str)]| {
            interval_too_small(&rows.iter().map(|(n, v)| hdr(n, v)).collect::<Vec<_>>())
        };
        assert_eq!(asked(&[("Supported", "timer"), ("Session-Expires", "60")]), Some(90));
        assert_eq!(asked(&[("Require", "timer"), ("x", "60;refresher=uac")]), Some(90));
        assert_eq!(
            asked(&[("Supported", "timer"), ("Session-Expires", "100"), ("Min-SE", "120")]),
            Some(120)
        );
        assert_eq!(
            asked(&[("Supported", "timer"), ("Session-Expires", "90"), ("Min-SE", "60")]),
            None
        );
        assert_eq!(asked(&[("Supported", "timer"), ("Session-Expires", "90")]), None);
        assert_eq!(asked(&[("Session-Expires", "60")]), None, "no timer: raised, not refused");
        assert_eq!(asked(&[("Supported", "timer")]), None, "no interval asked");
    }

    /// RFC 4028 §8.1: without `timer` a sub-floor interval rises to the floor,
    /// its parameters kept, and Min-SE states the floor.
    #[test]
    fn a_sub_floor_interval_rises_to_the_floor() {
        let mut headers = vec![hdr("Session-Expires", "60;refresher=uac"), hdr("X-Kept", "1")];
        raise_to_interval_floor(&mut headers);
        assert_eq!(
            pairs(&headers),
            vec![
                ("Session-Expires".to_string(), "90;refresher=uac".to_string()),
                ("X-Kept".to_string(), "1".to_string()),
                ("Min-SE".to_string(), "90".to_string()),
            ]
        );

        let mut headers = vec![hdr("x", "100"), hdr("Min-SE", "120")];
        raise_to_interval_floor(&mut headers);
        assert_eq!(
            pairs(&headers),
            vec![("x".to_string(), "120".to_string()), ("Min-SE".to_string(), "120".to_string())]
        );

        let mut headers = vec![hdr("Session-Expires", "1800"), hdr("Min-SE", "60")];
        raise_to_interval_floor(&mut headers);
        assert_eq!(
            pairs(&headers),
            vec![
                ("Session-Expires".to_string(), "1800".to_string()),
                ("Min-SE".to_string(), "90".to_string()),
            ],
            "a Min-SE under 90 states 90; an interval above the floor stays"
        );

        for rows in [
            vec![hdr("Session-Expires", "1800;refresher=uas"), hdr("Min-SE", "90")],
            vec![hdr("Session-Expires", "1800")],
            vec![hdr("Supported", "timer")],
            vec![],
        ] {
            let mut untouched = rows;
            let before = pairs(&untouched);
            raise_to_interval_floor(&mut untouched);
            assert_eq!(pairs(&untouched), before, "at or above the floor, or no interval");
        }
    }

    /// A receiver's own floor holds beside the request's, for a sender that
    /// can retry.
    #[test]
    fn a_receivers_own_floor_is_the_larger_of_the_two() {
        let asks = |rows: &[(&str, &str)], least| {
            interval_under(&rows.iter().map(|(n, v)| hdr(n, v)).collect::<Vec<_>>(), least)
        };
        let asked = [("Supported", "timer"), ("Session-Expires", "200")];
        assert_eq!(asks(&asked, 300), Some(300));
        assert_eq!(asks(&asked, 200), None);
        assert_eq!(asks(&asked, 0), None, "never under 90, and 200 is above");
        let floored = [asked[0], asked[1], ("Min-SE", "400")];
        assert_eq!(asks(&floored, 300), Some(400));
        assert_eq!(asks(&asked[1..], 300), None, "no timer: it could not retry");
    }

    /// The lines a sender's own timer adds: the tag joins the `Supported` line
    /// carried, once, and the refresher and the floor are stated as given.
    #[test]
    fn a_senders_own_timer_is_stated_once() {
        let mut headers = vec![hdr("Supported", "100rel")];
        offer_session_timer(&mut headers);
        offer_session_timer(&mut headers);
        let refresher = Some(Refresher::Uas);
        let lines = SessionTimerLines { interval: 600, refresher, min_se: Some(120) };
        state_session_timer(&mut headers, lines);
        require_session_timer(&mut headers);
        let stated = [
            ("Supported", "100rel, timer"),
            ("Session-Expires", "600;refresher=uas"),
            ("Min-SE", "120"),
            ("Require", "timer"),
        ];
        assert_eq!(pairs(&headers), stated.map(|(n, v)| (n.to_string(), v.to_string())));

        for carried in [vec![], vec![hdr("Supported", "")]] {
            let mut headers = carried;
            offer_session_timer(&mut headers);
            assert!(offers_session_timer(&headers));
            let lines = SessionTimerLines { interval: 90, refresher: None, min_se: None };
            state_session_timer(&mut headers, lines);
            assert_eq!(headers.last(), Some(&hdr("Session-Expires", "90")));
        }
    }

    /// The interval and floor go, `Require` keeps every other tag, and lines
    /// that say nothing about the timer are untouched.
    #[test]
    fn withdrawing_leaves_every_other_line_as_it_was() {
        let mut headers = vec![
            hdr("Session-Expires", "1800;refresher=uac"),
            hdr("Require", "timer"),
            hdr("Require", "100rel, timer"),
            hdr("Require", "precondition"),
            hdr("Min-SE", "90"),
            hdr("Supported", "timer"),
            hdr("X-Vendor-Thing", "kept"),
        ];
        withdraw_session_timer(&mut headers);
        assert_eq!(
            pairs(&headers),
            vec![
                ("Require".to_string(), "100rel".to_string()),
                ("Require".to_string(), "precondition".to_string()),
                ("Supported".to_string(), "timer".to_string()),
                ("X-Vendor-Thing".to_string(), "kept".to_string()),
            ]
        );
    }
}
