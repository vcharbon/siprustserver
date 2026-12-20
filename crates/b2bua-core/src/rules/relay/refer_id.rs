//! The `id` a relayed NOTIFY carries (RFC 3515 §2.4.6): it names the REFER of
//! the dialog it rides by that REFER's CSeq, and each dialog numbers its own
//! requests (RFC 3261 §12.2.1.1), so toward the REFER's originator it names
//! the CSeq the originator gave it.

use call::Dialog;
use sip_message::header::{Event, HeaderName, HeaderValue, ParamValue};
use sip_message::{SipHeader, SipRequest, SipStr};

/// Restate the `id` of the Event line in `headers`, those of the NOTIFY
/// `notify` relayed from the dialog `source`, as the CSeq the REFER of the
/// subscription it reports arrived with on its originator's dialog. A NOTIFY
/// with no `id` names the first REFER of each dialog and leaves as it came,
/// as does one reporting no REFER this stack relayed onto `source`.
pub fn restate_refer_id(headers: &mut [SipHeader], source: Option<&Dialog>, notify: &SipRequest) {
    let Some(Ok(event)) = notify.header::<Event>() else { return };
    let Some(id) = event.param("id").and_then(|v| v.as_str()).filter(|_| event.is("refer")) else {
        return;
    };
    let Some(origin) = source.and_then(|d| d.subscribed_origin("refer", Some(id))) else {
        return;
    };
    let restated = event
        .clone()
        .without_param("id")
        .with_param("id", ParamValue::Token(SipStr::owned(&origin.to_string())));
    for h in headers.iter_mut().filter(|h| HeaderName::Event.matches(&h.name)) {
        if Event::parse(&h.value).is_ok() {
            h.value = SipStr::owned(&restated.to_string());
        }
    }
}
