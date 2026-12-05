//! A liveness probe signed with a key the prober and the probed node share
//! (`sip_message::probe_signature`): the one request the keepalive lane takes
//! ([`TransactionConfig::keepalive_key`](crate::TransactionConfig)). A node
//! holding no key reads every out-of-dialog OPTIONS as a probe.

use sip_ids::SigningKey;
use sip_message::probe_signature::{header_value, probe_signature, signed_fields};
use sip_message::{Method, SipRequest};

/// Whether `req` is an out-of-dialog OPTIONS (no To-tag) whose first
/// `X-Probe-Signature` verifies under `key` over its Call-ID.
pub fn is_signed_probe(req: &SipRequest, key: &SigningKey) -> bool {
    *req.method() == Method::Options
        && req.to().tag().is_none()
        && probe_signature(req)
            .is_some_and(|signature| key.verify(&signed_fields(req.call_id().as_str()), &signature))
}

/// Whether `req` is a liveness probe to a node holding `key`: a probe signed
/// under it ([`is_signed_probe`]), or, to a node holding no key, any
/// out-of-dialog OPTIONS, none being signable for it.
pub fn is_probe(req: &SipRequest, key: Option<&SigningKey>) -> bool {
    match key {
        Some(key) => is_signed_probe(req, key),
        None => *req.method() == Method::Options && req.to().tag().is_none(),
    }
}

/// The `X-Probe-Signature` value `key` signs a probe whose Call-ID is
/// `call_id` with.
pub fn probe_signature_value(key: &SigningKey, call_id: &str) -> String {
    header_value(&key.sign(&signed_fields(call_id)))
}

#[cfg(test)]
mod tests {
    use sip_message::parser::custom::CustomParser;
    use sip_message::probe_signature::X_PROBE_SIGNATURE;
    use sip_message::{SipMessage, SipParser};

    use super::*;

    fn key(byte: u8) -> SigningKey {
        SigningKey::new(&[byte; 32]).expect("a 32-byte key")
    }

    fn request(method: &str, call_id: &str, to_tag: &str, signature: Option<&str>) -> SipRequest {
        let signed = signature.map(|s| format!("{X_PROBE_SIGNATURE}: {s}\r\n")).unwrap_or_default();
        let raw = format!(
            "{method} sip:10.0.0.2:5060 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-probe\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:probe@10.0.0.1>;tag=p1\r\n\
             To: <sip:probe@10.0.0.2>{to_tag}\r\n\
             Call-ID: {call_id}\r\n\
             CSeq: 1 {method}\r\n\
             {signed}\
             Content-Length: 0\r\n\r\n"
        );
        match CustomParser::new().parse(raw.as_bytes()).expect("fixture parses") {
            SipMessage::Request(r) => r,
            SipMessage::Response(_) => panic!("expected a request"),
        }
    }

    #[test]
    fn an_options_signed_over_its_call_id_with_the_key_is_a_probe() {
        let value = probe_signature_value(&key(1), "probe-1@10.0.0.1");
        assert!(is_signed_probe(
            &request("OPTIONS", "probe-1@10.0.0.1", "", Some(&value)),
            &key(1)
        ));
    }

    #[test]
    fn another_key_another_call_id_or_no_signature_is_no_probe() {
        let value = probe_signature_value(&key(1), "probe-1@10.0.0.1");
        let signed = request("OPTIONS", "probe-1@10.0.0.1", "", Some(&value));
        assert!(!is_signed_probe(&signed, &key(2)), "another key");
        let moved = request("OPTIONS", "probe-2@10.0.0.1", "", Some(&value));
        assert!(!is_signed_probe(&moved, &key(1)), "the signature of another Call-ID");
        assert!(!is_signed_probe(&request("OPTIONS", "probe-1@10.0.0.1", "", None), &key(1)));
    }

    #[test]
    fn an_in_dialog_options_or_another_method_is_no_probe_however_signed() {
        let value = probe_signature_value(&key(1), "probe-1@10.0.0.1");
        let in_dialog = request("OPTIONS", "probe-1@10.0.0.1", ";tag=w1", Some(&value));
        assert!(!is_signed_probe(&in_dialog, &key(1)));
        let message = request("MESSAGE", "probe-1@10.0.0.1", "", Some(&value));
        assert!(!is_signed_probe(&message, &key(1)));
    }

    /// A dead notice's signature, made under the same key over the same
    /// bytes, never verifies as a probe's: each statement signs its own
    /// domain first.
    #[test]
    fn a_signature_of_another_statement_is_no_probe() {
        let call_id = "probe-1@10.0.0.1";
        let notice =
            sip_message::dead_notice::DeadNotice { ordinal: call_id.to_string(), proxy: 1, seq: 1 };
        let fields = notice.signed_fields();
        let other = header_value(&key(1).sign(&fields.each_ref().map(Vec::as_slice)));
        assert!(!is_signed_probe(&request("OPTIONS", call_id, "", Some(&other)), &key(1)));
        let bare = header_value(&key(1).sign(&[call_id.as_bytes()]));
        assert!(!is_signed_probe(&request("OPTIONS", call_id, "", Some(&bare)), &key(1)));
    }
}
