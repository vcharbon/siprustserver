//! The enrichment pass: recompute every derived field of a flows document
//! from the message bytes it carries and from its own structure.
//!
//! One pass serves both producers. `sipflow --json` runs it over a freshly
//! built document; a tool that TRANSFORMS a document (anonymizing it,
//! restricting it to selected groups) runs it again afterwards, and the
//! enrichment is right by construction rather than by a second rewrite pass
//! kept in step by hand. Nothing here reads state the document does not carry.

use std::collections::BTreeMap;

use sip_message::header::HeaderName;
use sip_message::ToolReading;

use crate::callfacts;
use crate::doc::{FlowsDoc, Identities, EMIT_SCHEMA_VERSION};
use crate::msgfacts;

/// What the enrichment needs beyond the document itself.
#[derive(Debug, Clone)]
pub struct EnrichOptions {
    /// Headers `msgs[].headers` projects, by identity. Order is preserved into
    /// the document's `emit_headers`.
    pub headers: Vec<HeaderName>,
    /// How each message's bytes are read: the reading that extracted them.
    pub reading: ToolReading,
}

impl EnrichOptions {
    /// No header projected, the bytes read under `reading`.
    pub fn under(reading: ToolReading) -> Self {
        Self { headers: Vec::new(), reading }
    }

    /// Resolve an allow-list given as wire names — casing and compact forms
    /// collapse, so `r` and `Refer-To` name the same header once. The bytes
    /// are read under `reading`.
    pub fn with_headers<S: AsRef<str>>(names: &[S], reading: ToolReading) -> Self {
        let mut headers: Vec<HeaderName> = Vec::new();
        for name in names {
            let name = HeaderName::from(name.as_ref().trim());
            if !headers.iter().any(|h| h.same_header(&name)) {
                headers.push(name);
            }
        }
        Self { headers, reading }
    }
}

/// Recompute `doc`'s schema version and every derived field.
///
/// A message whose body alone does not read as its type says is derived from
/// its head, its body recorded unreadable with the reason
/// ([`MsgJson::body_unreadable`](crate::doc::MsgJson::body_unreadable)). Fails
/// loudly on a message whose head does not parse: a document that cannot be
/// re-derived must not be emitted with a stale enrichment.
pub fn enrich(doc: &mut FlowsDoc, opts: &EnrichOptions) -> Result<(), String> {
    doc.schema = EMIT_SCHEMA_VERSION;
    doc.emit_headers = opts.headers.iter().map(|h| h.as_wire_str().to_string()).collect();

    for (li, leg) in doc.legs.iter_mut().enumerate() {
        for (mi, msg) in leg.msgs.iter_mut().enumerate() {
            let raw = msg.payload.bytes().map_err(|e| at(li, mi, &e))?;
            let (parsed, unread) =
                opts.reading.parse_body_aside(&raw).map_err(|e| at(li, mi, &e.reason))?;
            msgfacts::apply(&parsed, &opts.headers, msg);
            msg.body_unreadable = unread.map(|refusal| refusal.reason);
        }
        callfacts::mark_repeats(leg);
    }

    let legs = std::mem::take(&mut doc.legs);
    for group in &mut doc.groups {
        callfacts::summarize(&legs, group);
    }
    doc.legs = legs;
    Ok(())
}

/// Drop every field [`enrich`] derives, leaving the document's core: a tool
/// that rewrites message bytes strips the projections of the old bytes
/// before anything reads the document, which then carries none until
/// [`enrich`] derives them from the new bytes.
pub fn strip(doc: &mut FlowsDoc) {
    for leg in &mut doc.legs {
        for msg in &mut leg.msgs {
            msg.repeat_of = None;
            msg.via = Vec::new();
            msg.headers = Vec::new();
            msg.identities = Identities::default();
            msg.rseq = None;
            msg.replaces = None;
            msg.refer_to = None;
            msg.body = None;
            msg.body_unreadable = None;
        }
    }
    for group in &mut doc.groups {
        group.t0_us = 0;
        group.initial_invite = None;
        group.final_us = None;
        group.final_status = None;
        group.methods = BTreeMap::new();
    }
}

/// Re-enrich a serialized document — the entry point for a tool that rewrote
/// one and must bring its derivations back in step with its bytes.
pub fn enrich_str(json: &str, opts: &EnrichOptions) -> Result<String, String> {
    let mut doc: FlowsDoc = serde_json::from_str(json).map_err(|e| format!("flows JSON: {e}"))?;
    enrich(&mut doc, opts)?;
    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())
}

fn at(leg: usize, msg: usize, reason: &str) -> String {
    format!("leg {leg} msg {msg}: {reason}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doc::Summary;
    use crate::flow::{build_flows, FlowConfig};
    use crate::{Datagram, DecodeStats};

    fn dg(ts_us: u64, src: &str, dst: &str, payload: &[u8]) -> Datagram {
        Datagram {
            ts_us,
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            payload: payload.to_vec(),
            probe: 0,
        }
    }

    const INVITE: &[u8] = b"INVITE sip:+1555123@h SIP/2.0\r\nContact: <sip:fixture@192.0.2.99>\r\n\
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK1\r\n\
Max-Forwards: 70\r\n\
From: <sip:001555900@h>;tag=f1\r\n\
To: <sip:+1555123@h>\r\n\
Call-ID: enrich-1\r\n\
CSeq: 1 INVITE\r\n\
X-Api-Call: call-9\r\n\
P-Asserted-Identity: <sip:+1555900@h>\r\n\
Replaces: other-1;to-tag=a;from-tag=b\r\n\
Refer-To: <sip:+1555124@h?Replaces=other-2%3Bto-tag%3Dc%3Bfrom-tag%3Dd>\r\n\
Content-Type: application/sdp\r\n\
Content-Length: 3\r\n\r\nv=0";

    const OK: &[u8] = b"SIP/2.0 200 OK\r\nContact: <sip:fixture@192.0.2.98>\r\n\
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK1\r\n\
From: <sip:001555900@h>;tag=f1\r\n\
To: <sip:+1555123@h>;tag=t1\r\n\
Call-ID: enrich-1\r\n\
CSeq: 1 INVITE\r\n\
Content-Length: 0\r\n\r\n";

    fn doc() -> FlowsDoc {
        let datagrams = vec![
            dg(1_000, "10.0.0.1:5060", "10.0.0.2:5060", INVITE),
            dg(9_000, "10.0.0.2:5060", "10.0.0.1:5060", OK),
        ];
        let flows =
            build_flows(&datagrams, &FlowConfig::standard(sip_message::ToolReading::plain_rfc()));
        crate::emit::flows_to_doc(
            &flows,
            &DecodeStats::default(),
            &EnrichOptions::with_headers(&["X-Api-Call"], ToolReading::plain_rfc()),
        )
        .expect("the model enriches")
    }

    /// The emitted document carries the schema version, the allow-list it was
    /// asked for, and the per-call summary every consumer needs.
    #[test]
    fn a_built_document_is_enriched_end_to_end() {
        let d = doc();
        assert_eq!(d.schema, EMIT_SCHEMA_VERSION);
        assert_eq!(d.emit_headers, vec!["X-Api-Call".to_string()]);
        let group = &d.groups[0];
        assert_eq!(group.t0_us, 1_000);
        assert_eq!(group.final_status, Some(200));
        assert_eq!(group.final_us, Some(9_000));
        let initial = group.initial_invite.expect("an INVITE opens the call");
        assert_eq!((initial.leg, initial.msg), (0, 0));
        assert_eq!(group.methods["INVITE"].requests, 1);
        assert_eq!(group.methods["INVITE"].content_types, vec!["application/sdp".to_string()]);
        let m = &d.legs[0].msgs[0];
        assert_eq!(m.headers.len(), 1);
        assert_eq!(m.identities.to.digits.as_deref(), Some("1555123"));
        assert_eq!(m.via[0].branch.as_deref(), Some("z9hG4bK1"));
    }

    /// Re-enriching a serialized document reproduces it: the pass is a pure
    /// function of the bytes, so a transformed document can always be brought
    /// back in step.
    #[test]
    fn re_enriching_a_serialized_document_is_idempotent() {
        let opts = EnrichOptions::with_headers(&["X-Api-Call"], ToolReading::plain_rfc());
        let once = serde_json::to_string_pretty(&doc()).unwrap();
        let twice = enrich_str(&once, &opts).unwrap();
        assert_eq!(once, twice);
    }

    /// A document whose enrichment was stripped (a schema-4 producer, or a
    /// rewrite) reads, and the pass puts the derivations back.
    #[test]
    fn a_document_without_enrichment_reads_and_is_re_derived() {
        let mut value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&doc()).unwrap()).unwrap();
        value["schema"] = serde_json::json!(4);
        for leg in value["legs"].as_array_mut().unwrap() {
            for m in leg["msgs"].as_array_mut().unwrap() {
                let m = m.as_object_mut().unwrap();
                for key in ["via", "headers", "identities", "body", "repeat_of"] {
                    m.remove(key);
                }
            }
        }
        let back: FlowsDoc = serde_json::from_str(
            &enrich_str(
                &value.to_string(),
                &EnrichOptions::under(sip_message::ToolReading::plain_rfc()),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(back.schema, EMIT_SCHEMA_VERSION);
        assert!(back.emit_headers.is_empty(), "no allow-list was asked for");
        assert_eq!(back.legs[0].msgs[0].identities.from.digits.as_deref(), Some("1555900"));
        assert!(matches!(back.legs[0].msgs[0].summary, Summary::Request { .. }));
        assert_eq!(back.groups[0].final_status, Some(200));
    }

    /// A stripped document carries no derived field — no projection of its
    /// bytes is left to read — and enrichment puts back the very document.
    #[test]
    fn a_stripped_document_carries_no_derivation_and_re_enriches_to_the_same() {
        let opts = EnrichOptions::with_headers(&["X-Api-Call"], ToolReading::plain_rfc());
        let whole = doc();
        let invite = serde_json::to_value(&whole.legs[0].msgs[0]).unwrap();
        for key in ["replaces", "refer_to"] {
            assert!(invite.get(key).is_some(), "the INVITE derives {key}: {invite}");
        }
        assert!(invite["identities"].get("pai").is_some(), "{invite}");
        let mut stripped = whole.clone();
        strip(&mut stripped);
        let value = serde_json::to_value(&stripped).unwrap();
        for m in value["legs"][0]["msgs"].as_array().unwrap() {
            for key in ["via", "headers", "body", "repeat_of", "rseq", "replaces", "refer_to"] {
                assert!(m.get(key).is_none(), "{key} is derived: {m}");
            }
            assert_eq!(m["identities"]["from"]["uri"], "", "{m}");
            assert!(m["identities"].get("pai").is_none(), "{m}");
        }
        let group = &value["groups"][0];
        for key in ["initial_invite", "final_us", "final_status", "methods"] {
            assert!(group.get(key).is_none(), "{key} is derived: {group}");
        }
        assert_eq!(group["t0_us"], 0);
        let again = enrich_str(&serde_json::to_string(&stripped).unwrap(), &opts).unwrap();
        assert_eq!(again, serde_json::to_string_pretty(&whole).unwrap());
    }

    #[test]
    fn a_rewritten_document_keeps_its_mark_through_re_enrichment() {
        let opts = EnrichOptions::with_headers(&["X-Api-Call"], ToolReading::plain_rfc());
        let mut marked = doc();
        assert_eq!(marked.rewritten, None, "a document as read carries no mark");
        marked.rewritten = Some("anonymised".to_string());
        let again = enrich_str(&serde_json::to_string(&marked).unwrap(), &opts).unwrap();
        let back: FlowsDoc = serde_json::from_str(&again).unwrap();
        assert_eq!(back.rewritten.as_deref(), Some("anonymised"));
    }

    /// The 200 of [`OK`] carrying a `multipart/mixed` body whose second part
    /// states `Content-Length: <stated>` over the two bytes it frames.
    fn ok_with_parts(stated: &str) -> String {
        let body = format!(
            "--b1\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n\
--b1\r\nContent-Type: application/isup\r\nContent-Length: {stated}\r\n\r\nab\r\n--b1--\r\n"
        );
        format!(
            "SIP/2.0 200 OK\r\nContact: <sip:fixture@192.0.2.98>\r\n\
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK1\r\n\
From: <sip:001555900@h>;tag=f1\r\n\
To: <sip:+1555123@h>;tag=t1\r\n\
Call-ID: enrich-1\r\n\
CSeq: 1 INVITE\r\n\
Content-Type: multipart/mixed;boundary=b1\r\n\
Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    /// [`doc`] serialized with its 200 replaced by `raw`, enriched again.
    fn enriched_with_ok(raw: &str) -> Result<serde_json::Value, String> {
        enriched_with_ok_under(raw, ToolReading::plain_rfc())
    }

    /// [`enriched_with_ok`] under `reading`.
    fn enriched_with_ok_under(
        raw: &str,
        reading: ToolReading,
    ) -> Result<serde_json::Value, String> {
        let opts = EnrichOptions::with_headers(&["X-Api-Call"], reading);
        let mut value = serde_json::to_value(doc()).unwrap();
        value["legs"][0]["msgs"][1]["raw"] = serde_json::json!(raw);
        let out = enrich_str(&value.to_string(), &opts)?;
        Ok(serde_json::from_str(&out).unwrap())
    }

    /// A body that does not read as its type says (RFC 2046 §5.1: a part
    /// field off its grammar) is recorded on its message with the reason; the
    /// message's head and every other message still enrich, and no part of
    /// that body is located. Stripping clears the record.
    #[test]
    fn a_body_that_does_not_read_is_recorded_on_its_message_and_the_rest_enriches() {
        let out = enriched_with_ok(&ok_with_parts("xx"))
            .expect("one unreadable body leaves the document enriched");
        let ok = &out["legs"][0]["msgs"][1];
        let reason = ok["body_unreadable"].as_str().expect("the unreadable body is recorded");
        assert!(reason.contains("Content-Length"), "{reason}");
        assert_eq!(ok["via"][0]["branch"], "z9hG4bK1", "the head enriches: {ok}");
        assert_eq!(ok["body"]["content_type"], "multipart/mixed", "{ok}");
        assert!(ok["body"].get("parts").is_none(), "no part is located: {ok}");
        assert_eq!(out["legs"][0]["msgs"][0]["identities"]["to"]["digits"], "1555123");
        assert!(out["legs"][0]["msgs"][0].get("body_unreadable").is_none());
        assert_eq!(out["groups"][0]["final_status"], 200);
        let mut stripped: FlowsDoc = serde_json::from_value(out).unwrap();
        strip(&mut stripped);
        let value = serde_json::to_value(&stripped).unwrap();
        assert!(value["legs"][0]["msgs"][1].get("body_unreadable").is_none(), "{value}");
    }

    /// A multipart body that reads is located part by part and carries no record.
    #[test]
    fn a_body_that_reads_is_located_and_carries_no_record() {
        let out = enriched_with_ok(&ok_with_parts("2")).expect("the document enriches");
        let ok = &out["legs"][0]["msgs"][1];
        assert!(ok.get("body_unreadable").is_none(), "{ok}");
        assert_eq!(ok["body"]["parts"].as_array().map(Vec::len), Some(2), "{ok}");
    }

    /// A message whose head does not read still fails the document: only a
    /// body is set aside.
    #[test]
    fn a_head_that_does_not_read_still_fails_the_document() {
        let raw = ok_with_parts("2").replace("CSeq: 1 INVITE", "CSeq: x INVITE");
        let refused = enriched_with_ok(&raw).expect_err("a head that does not read fails");
        assert!(refused.starts_with("leg 0 msg 1: "), "{refused}");
    }

    /// A body under a head that states no Content-Type breaks a rule of the
    /// head (RFC 3261 §20.15), not the body's own reading: it fails the
    /// document.
    #[test]
    fn an_untyped_body_fails_the_document() {
        let raw = ok_with_parts("2").replace("Content-Type: multipart/mixed;boundary=b1\r\n", "");
        let refused = enriched_with_ok(&raw).expect_err("an untyped body fails");
        assert!(refused.starts_with("leg 0 msg 1: "), "{refused}");
        assert!(refused.contains("no Content-Type"), "{refused}");
    }

    /// A `multipart/…` type that states no boundary is a Content-Type line
    /// that reads over a body that does not (RFC 2046 §5.1.1): the body is
    /// recorded unreadable and the document enriches.
    #[test]
    fn a_multipart_type_with_no_boundary_records_its_body_unreadable() {
        let raw = ok_with_parts("2").replace("multipart/mixed;boundary=b1", "multipart/mixed");
        let out = enriched_with_ok(&raw).expect("the document enriches");
        let ok = &out["legs"][0]["msgs"][1];
        let reason = ok["body_unreadable"].as_str().expect("the unreadable body is recorded");
        assert!(reason.contains("no boundary"), "{reason}");
    }

    /// A message past the reading's datagram bound fails the document, even
    /// when only its body does not read.
    #[test]
    fn a_message_past_the_datagram_bound_fails_the_document() {
        let padding = format!("Subject: {}\r\nCall-ID", "s".repeat(200));
        let raw = ok_with_parts("xx").replace("Call-ID", &padding);
        let bound = raw.len() - 1;
        assert!(INVITE.len() <= bound, "only the 200 is past the bound");
        let reading = ToolReading::stated(&format!("max-datagram = {bound}\n")).expect("reads");
        let refused = enriched_with_ok_under(&raw, reading).expect_err("past the bound fails");
        assert!(refused.starts_with("leg 0 msg 1: "), "{refused}");
        assert!(refused.contains("exceeds the reading's bound"), "{refused}");
    }
}
