//! Locally-authored response builders: the OPTIONS health reply, the
//! call-layer-stateless store-fault 500, the 481 and 405 a request naming
//! no call draws, the 200 and 487 an ending dialog answers, the 420 a request
//! requiring an option tag this stack does not understand draws, the
//! out-of-order 500, the retry-later 500 and the merged-request 482. The 503
//! refusing a new INVITE is the admission ladder's
//! ([`crate::admission::Refusals`]). A request whose lines no response can
//! echo draws none: each builder returns why.

use sip_ids::TurnIds;
use sip_message::generators::{
    generate_response, CapabilitySet, GenerateError, GenerateResponseOpts,
};
use sip_message::header::{HeaderName, HeaderValue, Unsupported};
use sip_message::types::SipHeader;
use sip_message::worker_report::{
    incarnation_value, Readiness as WorkerReadiness, X_INCARNATION, X_OVERLOAD, X_READINESS,
};
use sip_message::{PastDescription, SipRequest, SipResponse};
use sip_txn::StatelessTagger;

use crate::overload::OverloadSignal;
use crate::repl::{OptionsReport, Readiness};

/// Build a plain extension header.
fn hdr(name: &str, value: impl Into<String>) -> SipHeader {
    SipHeader { name: name.to_string().into(), value: value.into().into() }
}

/// `200 OK` to `req`, a request in a dialog, under the To-tag it carries.
pub(super) fn build_200(req: &SipRequest) -> Result<SipResponse, GenerateError> {
    generate_response(req, 200, "OK", &GenerateResponseOpts::default())
}

/// `200 OK` to `req`, a PRACK, carrying `answer`, the answer to the offer it
/// makes, where it makes one (RFC 3262 §5).
pub(super) fn build_prack_200(
    req: &SipRequest,
    answer: Option<Vec<u8>>,
) -> Result<SipResponse, GenerateError> {
    let opts = GenerateResponseOpts {
        content_type: answer.is_some().then(b2bua_core::rules::relay::sdp),
        body: answer.unwrap_or_default(),
        ..Default::default()
    };
    generate_response(req, 200, "OK", &opts)
}

/// `200 OK` to `req`, a request in a dialog, stating `advertisement` (RFC
/// 3261 §11.2: an OPTIONS answer names what this stack supports).
pub(super) fn build_200_advertising(
    req: &SipRequest,
    advertisement: &CapabilitySet,
) -> Result<SipResponse, GenerateError> {
    let opts = GenerateResponseOpts {
        extra_headers: minted_final_lines(advertisement),
        ..Default::default()
    };
    generate_response(req, 200, "OK", &opts)
}

/// `400 Bad Request` to `req`, a REFER stating zero or several Refer-To
/// values (RFC 3515 §2.4.2).
pub(super) fn build_400(req: &SipRequest) -> Result<SipResponse, GenerateError> {
    generate_response(req, 400, "Bad Request", &GenerateResponseOpts::default())
}

/// `487 Request Terminated` to `req`, a request in a dialog this stack is
/// ending by a BYE or a CANCEL (RFC 3261 §21.4.25).
pub(super) fn build_487(req: &SipRequest) -> Result<SipResponse, GenerateError> {
    generate_response(req, 487, "Request Terminated", &GenerateResponseOpts::default())
}

/// `420 Bad Extension` to `req`, a request requiring the option tags
/// `unsupported` that this stack does not understand: its `Unsupported` lists
/// exactly those (RFC 3261 §8.2.2.3). `to_tag` is the tag minted for a request
/// whose To has none (§8.2.6.2); a tagged To is echoed as it came.
pub(super) fn build_420(
    req: &SipRequest,
    unsupported: &Unsupported,
    to_tag: Option<String>,
) -> Result<SipResponse, GenerateError> {
    let opts = GenerateResponseOpts {
        to_tag,
        extra_headers: vec![hdr(HeaderName::Unsupported.as_wire_str(), unsupported.to_wire())],
        ..Default::default()
    };
    generate_response(req, 420, "Bad Extension", &opts)
}

/// `422 Session Interval Too Small` to `req`, a session refresh supporting
/// the timer that asks an interval below `floor`: its `Min-SE` states that
/// floor (RFC 4028 §6, §8.1). `req`'s To is tagged, and echoed as it came.
pub(super) fn build_422(req: &SipRequest, floor: u32) -> Result<SipResponse, GenerateError> {
    let opts = GenerateResponseOpts {
        extra_headers: vec![hdr(HeaderName::MinSe.as_wire_str(), floor.to_string())],
        ..Default::default()
    };
    generate_response(req, 422, "Session Interval Too Small", &opts)
}

/// `488 Not Acceptable Here` to `req`, a re-INVITE or UPDATE whose description
/// passes `past` of its bound: its `Warning` names it (RFC 3261 §21.4.26).
pub(super) fn build_488(
    req: &SipRequest,
    past: PastDescription,
) -> Result<SipResponse, GenerateError> {
    let warning = b2bua_core::initial_invite::description_warning(past);
    let opts = GenerateResponseOpts {
        extra_headers: vec![hdr(HeaderName::Warning.as_wire_str(), warning)],
        ..Default::default()
    };
    generate_response(req, 488, "Not Acceptable Here", &opts)
}

/// `481 Call/Transaction Does Not Exist` to `req`: an in-dialog request naming
/// no dialog this node holds (RFC 3261 §12.2.2), or a CANCEL matching no INVITE
/// transaction here (§9.2). `to_tag` is the tag this node's final to the
/// INVITE carried, when a call resolves and `req`'s To has none (§9.2: the
/// CANCEL's response shares that tag); a tagged To is echoed as it came.
pub(super) fn build_481(
    req: &SipRequest,
    to_tag: Option<&str>,
) -> Result<SipResponse, GenerateError> {
    let opts = GenerateResponseOpts { to_tag: to_tag.map(str::to_owned), ..Default::default() };
    generate_response(req, 481, "Call/Transaction Does Not Exist", &opts)
}

/// The bare `500 Server Internal Error` to `req`, an in-dialog request whose
/// CSeq is below the last one its dialog took (out of order, RFC 3261
/// §12.2.2), or whose turn crossed a per-call cap and was discarded
/// (ADR-0057 §4): nothing says why.
pub(super) fn build_bare_500(req: &SipRequest) -> Result<SipResponse, GenerateError> {
    generate_response(req, 500, "Server Internal Error", &GenerateResponseOpts::default())
}

/// `500 Server Internal Error` to `req`, an in-dialog INVITE, with
/// `Retry-After: retry_after_sec` floored at 1 s: a request this node took
/// but could not process now, which the UAC may retry (RFC 3261 §14.2).
pub(super) fn build_retry_later_500(
    req: &SipRequest,
    retry_after_sec: u32,
) -> Result<SipResponse, GenerateError> {
    let opts = GenerateResponseOpts {
        extra_headers: vec![hdr(
            "Retry-After",
            load_shed::retry_after::floored(retry_after_sec).to_string(),
        )],
        ..Default::default()
    };
    generate_response(req, 500, "Server Internal Error", &opts)
}

/// `482 Loop Detected` to `req`, an initial INVITE merged with one already
/// here: same Call-ID, From-tag and CSeq on another branch (RFC 3261
/// §8.2.2.2), under a fresh To-tag (§8.2.6.2), carrying the deployment's
/// `advertisement` for a minted final.
pub(super) fn build_merged_482(
    ids: &mut TurnIds,
    req: &SipRequest,
    advertisement: &CapabilitySet,
) -> Result<SipResponse, GenerateError> {
    let opts = GenerateResponseOpts {
        to_tag: Some(ids.new_tag()),
        extra_headers: minted_final_lines(advertisement),
        ..Default::default()
    };
    generate_response(req, 482, "Loop Detected", &opts)
}

/// The deployment's minted-final advertisement as header lines.
pub(crate) fn minted_final_lines(advertisement: &CapabilitySet) -> Vec<SipHeader> {
    advertisement.lines().into_iter().map(|(name, value)| hdr(name.as_wire_str(), value)).collect()
}

/// `501 Not Implemented` to `req`, a request of a method this stack does not
/// recognise (RFC 3261 §21.5.2), under `to_tag` when `req`'s To has none
/// (§8.2.6.2).
pub(super) fn build_501(
    req: &SipRequest,
    to_tag: Option<&str>,
) -> Result<SipResponse, GenerateError> {
    let opts = GenerateResponseOpts { to_tag: to_tag.map(str::to_owned), ..Default::default() };
    generate_response(req, 501, "Not Implemented", &opts)
}

/// `405 Method Not Allowed` to `req`, a request of a method the node does not
/// serve (RFC 3261 §8.2.1), stating `allow` — the node's `Allow` — and under
/// `to_tag` when `req`'s To has none (§8.2.6.2).
pub(super) fn build_405(
    req: &SipRequest,
    to_tag: Option<&str>,
    allow: &str,
) -> Result<SipResponse, GenerateError> {
    let opts = GenerateResponseOpts {
        to_tag: to_tag.map(str::to_owned),
        extra_headers: vec![hdr("Allow", allow)],
        ..Default::default()
    };
    generate_response(req, 405, "Method Not Allowed", &opts)
}

/// Build the self-reported readiness reply to an out-of-dialog OPTIONS
/// keepalive, on the two axes of [`Readiness::options_report`] (ADR-0050 §2).
/// Every reply carries a To-tag derived from the request (RFC 3261 §8.2.7:
/// no transaction holds it, so every copy draws the same tag) and states the
/// process's boot generation (`X-Incarnation`), so a proxy tells a restart
/// at the same address from the process it last read:
///   - serving dialogs (Ready, Cordoned, Draining) → `200 OK` with the capabilities
///     (§11.2), `X-Overload: v=1; elu=…; gc=…; adm=…` and `X-Readiness:
///     new=accept`, or `new=refuse; cause=…` while it refuses new calls;
///   - NotReady → `503` and nothing more: it serves nothing yet.
///
/// `capabilities` is the node's advertised `Allow`/`Supported`/`Accept` set —
/// node-scoped, since an out-of-dialog OPTIONS names no call; `B2buaConfig`
/// declares it, defaulting to the stack set. The `X-Overload` payload rides
/// every `200`, a refusing node's included, so the proxy's stale-payload sweep
/// never floors a node that answers (ADR-0050 §6).
pub(crate) fn build_options_health_response(
    readiness: &Readiness,
    overload: &OverloadSignal,
    tagger: &StatelessTagger,
    req: &sip_message::SipRequest,
    capabilities: &CapabilitySet,
) -> Result<SipResponse, GenerateError> {
    let incarnation = hdr(X_INCARNATION, incarnation_value(readiness.incarnation()));
    let (status, reason, extra_headers): (u16, &str, Vec<SipHeader>) =
        match readiness.options_report() {
            OptionsReport::Serving(refusal) => {
                let report = match refusal {
                    None => WorkerReadiness::accept(),
                    Some(refusal) => WorkerReadiness::refuse(refusal.cause()),
                };
                (
                    200,
                    "OK",
                    capabilities
                        .lines()
                        .into_iter()
                        .map(|(name, value)| hdr(name.as_wire_str(), value))
                        .chain([
                            hdr(X_OVERLOAD, overload.x_overload_header_value()),
                            hdr(X_READINESS, report.header_value()),
                            incarnation,
                        ])
                        .collect(),
                )
            }
            OptionsReport::NotReady => (503, "Service Unavailable", vec![incarnation]),
        };

    generate_response(
        req,
        status,
        reason,
        &GenerateResponseOpts {
            to_tag: Some(tagger.for_request(req)),
            extra_headers,
            ..Default::default()
        },
    )
}

/// Build the fail-closed **500 Server Internal Error** for an initial INVITE
/// no call is born for: one whose dialog-existence store lookup failed
/// (ADR-0023), whose snapshot does not rebuild it (ADR-0052 §11), or on the
/// identity of a call still live. Call-layer
/// stateless like an admission refusal: sent through the INVITE server txn (`send_response` supersedes the cached 100, retransmits the final
/// and absorbs the ACK) with **no** call/dialog/CDR/limiter state born. Fresh
/// To-tag — this codebase enforces a tag on every non-100 final (RFC 3261
/// §8.2.6.2). No Reason header: the bare canonical reject (ADR-0022 X3 shape).
/// The deployment's `advertisement` for a minted final rides.
pub(super) fn build_unborn_500(
    ids: &mut TurnIds,
    req: &sip_message::SipRequest,
    advertisement: &CapabilitySet,
) -> Result<SipResponse, GenerateError> {
    generate_response(
        req,
        500,
        "Server Internal Error",
        &GenerateResponseOpts {
            to_tag: Some(ids.new_tag()),
            extra_headers: minted_final_lines(advertisement),
            ..Default::default()
        },
    )
}

/// The bare **503 Service Unavailable** for an initial INVITE whose call is
/// gone before the final it was owed (ADR-0022 X2/X3), or refused on the
/// identity of a call a peer discharged (ADR-0057 §6): the failure an
/// upstream element reroutes on. Sent through the INVITE server transaction,
/// the To-tag `minted` (RFC 3261 §8.2.6.2), no Retry-After, no Reason; the
/// deployment's `advertisement` for a minted final rides.
pub(super) fn build_unborn_503(
    req: &sip_message::SipRequest,
    minted: String,
    advertisement: &CapabilitySet,
) -> Result<SipResponse, GenerateError> {
    generate_response(
        req,
        503,
        "Service Unavailable",
        &GenerateResponseOpts {
            to_tag: Some(minted),
            extra_headers: minted_final_lines(advertisement),
            ..Default::default()
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use sip_message::header::{AcceptRange, HeaderName};
    use sip_message::{CustomParser, SipMessage, SipParser};

    fn invite() -> SipRequest {
        let raw = "INVITE sip:bob@127.0.0.1:5060 SIP/2.0\r\nContact: <sip:fixture@192.0.2.99>\r\n\
Via: SIP/2.0/UDP 10.0.0.1:5555;branch=z9hG4bK-r\r\n\
Max-Forwards: 70\r\n\
From: <sip:alice@caller.test>;tag=a\r\n\
To: <sip:bob@b2bua.test>\r\n\
Call-ID: r@10.0.0.1\r\n\
CSeq: 1 INVITE\r\n\
Content-Length: 0\r\n\r\n";
        match CustomParser::new().parse(raw.as_bytes()).expect("fixture parses") {
            SipMessage::Request(r) => r,
            SipMessage::Response(_) => panic!("expected a request"),
        }
    }

    fn policy() -> CapabilitySet {
        CapabilitySet::stating(None, None, Some(vec![AcceptRange::new("application/sdp")]))
    }

    /// The merged-request 482 and the unborn call's 500 are finals minted in
    /// the worker's own name: each carries the deployment's advertisement.
    #[test]
    fn the_stateless_minted_finals_carry_the_advertisement() {
        let mut ids = TurnIds::new(&sip_ids::IdKey::new(&[1u8; 32]), 0);
        for resp in [
            build_merged_482(&mut ids, &invite(), &policy()).unwrap(),
            build_unborn_500(&mut ids, &invite(), &policy()).unwrap(),
        ] {
            let accept: Vec<&str> = resp.raw(HeaderName::Accept).collect();
            assert_eq!(accept, ["application/sdp"], "{}", resp.status());
        }
    }
}
