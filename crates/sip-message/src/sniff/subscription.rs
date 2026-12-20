//! The SIP-events fields of a datagram (RFC 6665): the `Event` a request names,
//! the `Subscription-State` a NOTIFY reports and the `Refer-Sub` a REFER
//! transaction states (RFC 4488), each read by its own value reader, and the
//! values of a list header a request states.

use crate::header::{Event, HeaderValue, ReferSub, SubscriptionState};
use crate::parser::custom::structured_headers::top_level_comma_entries;
use crate::sip_str::SipStr;

use super::header_rows_compact;

/// The `Event` row (compact `o`, RFC 6665 §8.2.1) as its value reader reads it:
/// the package as the leading token, `id` among the parameters. `None` where
/// the message states none, or its first row does not read.
pub fn event(raw: &[u8]) -> Option<Event> {
    let row = header_rows_compact(raw, "Event").into_iter().next()?;
    Event::parse(&SipStr::owned(&row)).ok()
}

/// The `Subscription-State` row (RFC 6665 §8.2.3) as its value reader reads
/// it: the state as the leading token, `expires` and `reason` among the
/// parameters. `None` where the message states none, or its first row does
/// not read.
pub fn subscription_state(raw: &[u8]) -> Option<SubscriptionState> {
    let row = header_rows_compact(raw, "Subscription-State").into_iter().next()?;
    SubscriptionState::parse(&SipStr::owned(&row)).ok()
}

/// The `Refer-Sub` row (RFC 4488 §4) as its value reader reads it: `true` or
/// `false` as the leading token. `None` where the message states none, or its
/// first row does not read.
pub fn refer_sub(raw: &[u8]) -> Option<ReferSub> {
    let row = header_rows_compact(raw, "Refer-Sub").into_iter().next()?;
    ReferSub::parse(&SipStr::owned(&row)).ok()
}

/// Every value header `name` states (compact spelling included), in wire
/// order: each row split at its top-level commas (RFC 3261 §7.3.1), a comma
/// inside a quoted string or `<...>` kept as data. A value is counted whether
/// or not its own reader accepts it.
pub fn list_values(raw: &[u8], name: &str) -> Vec<String> {
    header_rows_compact(raw, name)
        .iter()
        .flat_map(|row| top_level_comma_entries(row).map(str::to_string).collect::<Vec<_>>())
        .collect()
}
