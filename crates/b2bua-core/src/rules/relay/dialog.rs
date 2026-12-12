//! Reading the `call` crate's text-typed dialog state back into typed values.
//! `call` keeps dialog identity, targets and route sets as text (it has no
//! sip-message dependency by design, ADR-0008); these are the bridges back.
//! Decision-supplied address *refusal* does NOT live here — see
//! [`super::address`] (dialog text was already admitted by the inbound parser).

use call::{Dialog, Leg, RequestRecord};
use sip_message::generators;
use sip_message::header::{HeaderValue, HostPort, To, Uri};
use sip_message::{SipRequest, SipStr};

/// The generators' `StackDialog` input for dialog `d` of `leg`: the Call-ID
/// and the two addresses are the leg's, the rest the dialog's.
pub fn to_gen_dialog(leg: &Leg, d: &Dialog) -> generators::StackDialog {
    generators::StackDialog {
        call_id: leg.call_id.clone(),
        local_tag: d.our_tag.clone(),
        remote_tag: d.peer_tag.clone(),
        local_uri: leg.local_uri.clone().unwrap_or_default(),
        remote_uri: leg.remote_uri.clone().unwrap_or_default(),
        remote_target: d.remote_target.clone(),
        local_cseq: wire_cseq(d.our_cseq),
        route_set: d.route_set.clone(),
    }
}

/// The dialog a received request rides: its To-tag is ours, its From-tag
/// the peer's (RFC 3261 §12). `None` for a request with no From tag.
pub fn received_on(req: &SipRequest) -> Option<call::DialogId> {
    Some(call::DialogId {
        our_tag: req.to().tag().unwrap_or_default().to_string(),
        peer_tag: req.from().tag()?.to_string(),
    })
}

/// The tag this stack showed the originator of `pending` — its own on the
/// dialog the response is relayed into, read off the originator's `To` (RFC
/// 3261 §12.2.1.1), which the relayed response echoes verbatim and the
/// originator's PRACK names again. `None` when that `To` names no tag.
pub(crate) fn shown_tag_of(pending: &RequestRecord) -> Option<String> {
    To::parse(&SipStr::owned(&pending.source_to)).ok().and_then(|to| to.tag().map(str::to_string))
}

/// A dialog sequence number `call` keeps as an `i64`, as a CSeq header
/// carries it (RFC 3261 §8.1.1.5 keeps a CSeq below 2³¹, which a `u32`
/// holds): a negative number reads as `0`, one past `u32::MAX` as `u32::MAX`.
pub fn wire_cseq(seq: i64) -> u32 {
    u32::try_from(seq.max(0)).unwrap_or(u32::MAX)
}

/// The local and remote address of the UAS dialog `invite` creates: its To and
/// its From (RFC 3261 §12.1.1), each written whole but for the tag, so the
/// requests the dialog later carries keep the display names the INVITE stated.
pub fn uas_addresses(invite: &SipRequest) -> (String, String) {
    (invite.to().clone().without_tag().to_wire(), invite.from().clone().without_tag().to_wire())
}

/// The transport destination the URI `target` names: a dialog's remote target
/// or a Request-URI, read whole as a URI (RFC 3261 §12.1), so a `;` in its user
/// part stays in the user part, its `maddr` where it has one ([`Uri::next_hop`]).
/// The `call` crate keeps dialog targets and route
/// sets as text (it has no sip-message dependency by design, ADR-0008), so
/// reading one back is a parse; a URI no reader accepts, or whose scheme names
/// no host (`tel` included: its number is no host name, RFC 3966), falls back
/// to its own text on the default port, and says so. A `tel` target's text is
/// no IP literal, so a request toward it does not leave the worker: one
/// opening a client transaction reports its timeout at once (`b2bua`
/// `cannot_leave`).
pub fn target_dest(target: &str) -> (String, u16) {
    let read = Uri::parse(&SipStr::owned(target)).map_err(|e| e.reason).and_then(|uri| {
        match uri.is_sip_or_sips() {
            true => Ok(uri),
            false => Err(format!("a {} URI names no host", uri.scheme())),
        }
    });
    match read {
        Ok(uri) => {
            let (host, port) = uri.next_hop();
            (host.to_string(), port)
        }
        Err(err) => {
            if !target.trim().is_empty() {
                tracing::warn!(%target, error = %err, "dialog target does not read; resolving it as a host name");
            }
            (target.trim().to_string(), HostPort::DEFAULT_PORT)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::target_dest;

    #[test]
    fn a_target_names_its_host_and_port() {
        assert_eq!(target_dest("sip:bob@192.0.2.4:5070"), ("192.0.2.4".to_string(), 5070));
    }

    /// A user part may carry `;`, `=` and escapes (RFC 3261 §25.1
    /// `user-unreserved`): the host and port are the ones after the `@`, and
    /// a URI parameter or header after the host changes neither.
    #[test]
    fn a_target_whose_user_part_holds_a_parameter_names_its_host_and_port() {
        for target in [
            "sip:+33612345678;foo=bar@192.0.2.10:5070",
            "sip:+33612345678;foo=bar@192.0.2.10:5070;transport=udp",
            "sip:alice%3Bx=y;isub=12@192.0.2.10:5070",
            "sip:bob@192.0.2.10:5070;transport=udp?Subject=hi",
        ] {
            assert_eq!(target_dest(target), ("192.0.2.10".to_string(), 5070), "{target}");
        }
    }

    /// RFC 3263 §4: `maddr` is the target, at the URI's own port or the default.
    #[test]
    fn a_targets_maddr_is_its_destination() {
        assert_eq!(
            target_dest("sip:bob@name.example:5070;maddr=192.0.2.9"),
            ("192.0.2.9".to_string(), 5070)
        );
        assert_eq!(
            target_dest("sip:bob@name.example;maddr=[2001:db8::9]"),
            ("2001:db8::9".to_string(), 5060)
        );
    }

    /// A target whose scheme names no host resolves to no part of its text: a
    /// `tel` number, even one spelled as dotted digits (RFC 3966), is no host.
    #[test]
    fn a_target_of_a_scheme_naming_no_host_names_no_host() {
        for target in [
            "urn:service:sos",
            "http://example.com/a:b",
            "tel:+15555550100",
            "tel:10.0.0.1;phone-context=example.com",
        ] {
            assert_eq!(target_dest(target), (target.to_string(), 5060));
        }
    }
}
