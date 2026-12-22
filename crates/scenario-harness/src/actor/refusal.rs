//! A UA's refusal of a request: its reason phrase and the header fields a
//! failure response must carry by its status code (RFC 3261 §20, §21; RFC
//! 4028 §6 for 422). Every non-2xx final an endpoint refuses with is built
//! here.

use crate::agent::{Respond, ServerTxn};

/// A 3xx's Contact: the target the redirect names (§21.3, RFC 5737 address).
const REDIRECT_CONTACT: &str = "sip:moved@192.0.2.9";

/// The refusal `code` of `uas`: its reason phrase, the header fields `stated`
/// names, or with none stated those `code` requires, a 3xx's Contact, and a
/// `Retry-After` of `retry_after` seconds when one is given (§20.33).
pub(super) fn refusal<'a>(
    uas: &'a mut ServerTxn,
    code: u16,
    stated: &[(&str, &str)],
    retry_after: Option<u32>,
) -> Respond<'a> {
    let allow = (code == 405 && stated.is_empty()).then(|| uas.allow_but_this());
    let mut r = uas.respond(code, reason(code));
    if let Some(allow) = &allow {
        r = r.with_header("Allow", allow);
    }
    let headers = if stated.is_empty() { required(code) } else { stated };
    for (name, value) in headers {
        r = r.with_header(name, value);
    }
    if let Some(seconds) = retry_after {
        r = r.with_header("Retry-After", &seconds.to_string());
    }
    if (300..400).contains(&code) {
        r = r.with_contact(REDIRECT_CONTACT);
    }
    r
}

/// The header fields `code` requires, beyond those every response carries; a
/// 3xx's Contact is [`REDIRECT_CONTACT`], stated as the response's Contact,
/// and a `405`'s Allow [`ServerTxn::allow_but_this`].
fn required(code: u16) -> &'static [(&'static str, &'static str)] {
    match code {
        401 => &[(
            "WWW-Authenticate",
            "Digest realm=\"example.com\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", algorithm=MD5, qop=\"auth\"",
        )],
        407 => &[(
            "Proxy-Authenticate",
            "Digest realm=\"example.com\", nonce=\"a7c6b2f1e0d9c8b7a6f5e4d3c2b1a0f9\", algorithm=MD5, qop=\"auth\"",
        )],
        415 => &[("Accept", "application/sdp")],
        420 => &[("Unsupported", "foo")],
        422 => &[("Min-SE", "1800")],
        423 => &[("Min-Expires", "3600")],
        _ => &[],
    }
}

/// The reason phrase a UA refuses with (§21).
pub(super) fn reason(code: u16) -> &'static str {
    match code {
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Moved Temporarily",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        407 => "Proxy Authentication Required",
        413 => "Request Entity Too Large",
        415 => "Unsupported Media Type",
        420 => "Bad Extension",
        480 => "Temporarily Unavailable",
        481 => "Call/Transaction Does Not Exist",
        484 => "Address Incomplete",
        485 => "Ambiguous",
        486 => "Busy Here",
        487 => "Request Terminated",
        488 => "Not Acceptable Here",
        491 => "Request Pending",
        500 => "Server Internal Error",
        503 => "Service Unavailable",
        504 => "Server Time-out",
        603 => "Decline",
        _ => "Error",
    }
}
