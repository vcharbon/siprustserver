//! The header fields a failure response must carry by its status code (RFC
//! 3261 §20, §21; RFC 4028 §6 for 422), stated on every final a UA rejects an
//! INVITE with.

/// A 3xx's Contact: the target the redirect names (§21.3, RFC 5737 address).
pub(super) const REDIRECT_CONTACT: &str = "sip:moved@192.0.2.9";

/// The header fields `code` requires, beyond those every response carries; a
/// 3xx's Contact is [`REDIRECT_CONTACT`], stated as the response's Contact.
pub(super) fn required(code: u16) -> &'static [(&'static str, &'static str)] {
    match code {
        401 => &[(
            "WWW-Authenticate",
            "Digest realm=\"example.com\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", algorithm=MD5, qop=\"auth\"",
        )],
        405 => &[("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS, PRACK, UPDATE, INFO")],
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

/// The reason phrase a UA rejects with.
pub(super) fn reason(code: u16) -> &'static str {
    match code {
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Moved Temporarily",
        401 => "Unauthorized",
        404 => "Not Found",
        407 => "Proxy Authentication Required",
        413 => "Request Entity Too Large",
        415 => "Unsupported Media Type",
        480 => "Temporarily Unavailable",
        484 => "Address Incomplete",
        485 => "Ambiguous",
        486 => "Busy Here",
        487 => "Request Terminated",
        488 => "Not Acceptable Here",
        503 => "Service Unavailable",
        504 => "Server Time-out",
        603 => "Decline",
        _ => "Error",
    }
}
