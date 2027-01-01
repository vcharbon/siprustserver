//! One line of the **verbatim per-leg recording**:
//! the record kind `recording/<leg>.jsonl` holds, one JSON object per
//! line, in wire order.
//!
//! A recorded datagram is BYTES (ADR-0035). In memory it is the datagram that
//! crossed the socket; on disk it is written in exactly one of the extractor's
//! three arms ([`Payload`]: `raw` | `head` + `body_b64` | `raw_b64`), chosen by
//! the bytes alone, beside the body's layout so a reader locates a MIME part
//! by offset and never splits on a boundary.
//!
//! Attribution is best-effort by design — a datagram no step claimed carries no
//! `step`, and is recorded rather than dropped — but the datagram itself never
//! is. The handle that MAKES a recording is the interpreter's; this is the shape
//! it writes and every reader decodes.

use std::borrow::Cow;

use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Serialize};
use sip_message::payload::{BodyLayout, Payload};
use sip_message::SipParser;

use super::identities::Identities;

/// Which way a datagram crossed the leg's vantage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Dir {
    /// The leg's actor emitted it.
    Out,
    /// It arrived at the leg's actor.
    In,
}

/// One recorded datagram. Equality is byte equality of the datagram plus its
/// attribution: two lines carrying the same bytes in two arms are the same
/// recorded message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RecordedLine", into = "RecordedLine")]
pub struct RecordedMessage {
    /// Order within the leg, 1-based.
    pub seq: u64,
    /// Which way it crossed.
    pub dir: Dir,
    /// Microseconds from the start of the run.
    pub at_us: u64,
    /// The flow step the interpreter attributed it to, where one claimed it.
    pub step: Option<String>,
    /// The datagram, byte for byte.
    wire: Vec<u8>,
    /// The body's layout, present iff the datagram carries a body: media type,
    /// the parser's `Content-Length`-bounded length and the MIME parts located
    /// by offset into the body bytes. The arm keeps the WHOLE wire, a tail
    /// past the declared length included (RFC 3261 §18.3); the layout is the
    /// one bound every comparison of the body uses.
    pub body: Option<BodyLayout>,
    /// The user identities the datagram names, as the recording's reader read
    /// them; absent where it did not parse. Written by the recorder, never
    /// derived on decode: a line written without them states none.
    pub identities: Option<Identities>,
    /// The `seq` of the earliest datagram on this leg, in this direction, that
    /// this one repeats byte for byte. Set by the caller that
    /// KNOWS it is a repeat — the §17.2 seam for an arrival, the emitting step
    /// for a ladder it sent — never derived here.
    pub repeat_of: Option<u64>,
    /// Why the message is here when no step claimed it: a background policy's
    /// answer, an absorbed repeat, an unclaimed arrival.
    pub note: Option<String>,
}

impl RecordedMessage {
    /// A recorded line for `wire`, its body layout and user identities derived
    /// from the bytes as `reader` reads them: the reading the run's recording
    /// is made under.
    pub fn new(
        seq: u64,
        dir: Dir,
        at_us: u64,
        step: Option<String>,
        wire: Vec<u8>,
        reader: &dyn SipParser,
    ) -> Self {
        let parsed = reader.parse(&wire).ok();
        let body = parsed.as_ref().and_then(BodyLayout::of);
        let identities = parsed.as_ref().map(Identities::of);
        RecordedMessage {
            seq,
            dir,
            at_us,
            step,
            wire,
            body,
            identities,
            repeat_of: None,
            note: None,
        }
    }

    /// The datagram that crossed the socket, whichever arm the line wrote.
    pub fn wire(&self) -> &[u8] {
        &self.wire
    }

    /// The datagram's on-disk arm, chosen by its bytes alone.
    pub fn payload(&self) -> Payload {
        Payload::of_datagram(&self.wire)
    }
}

/// The line as written: the datagram in exactly one of three arms beside its
/// attribution. A line with two arms would be two datagrams, one with none no
/// datagram at all; both are refused, as is any field not listed here.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(description = "One recorded datagram, in wire order within its leg. The datagram is \
                          written in exactly one of three arms chosen by its bytes alone: `raw` \
                          when the whole datagram is UTF-8, `head` + `body_b64` when only the \
                          body is not, `raw_b64` when not even the head is.")]
struct RecordedLine {
    /// Order within the leg, 1-based.
    seq: u64,
    /// Which way it crossed: `out` sent by the leg's scripted party, `in`
    /// received from the system under test.
    dir: Dir,
    /// Microseconds from the start of the run, on the run's own clock. On a
    /// simulated lane that clock is virtual: compare instants with each other,
    /// never with wall time.
    at_us: u64,
    /// The flow step the interpreter attributed it to, where one claimed it;
    /// `note` says why a datagram of no step is here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    step: Option<String>,
    /// The whole datagram, when it is valid UTF-8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw: Option<String>,
    /// Start line, headers and the blank line as UTF-8, when the body is not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    head: Option<String>,
    /// The body in standard base64, beside `head`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    body_b64: Option<String>,
    /// The whole datagram in standard base64, when not even the head is UTF-8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw_b64: Option<String>,
    /// The body's layout, present iff the datagram carries a body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    body: Option<BodyLayout>,
    /// The user identities the datagram names, where the recorder read them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identities: Option<Identities>,
    /// The `seq` of the earliest datagram on this leg, in this direction, that
    /// this one repeats byte for byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repeat_of: Option<u64>,
    /// What the run did with the message, where that is not simply its step's.
    /// `background …`: a background policy's traffic. `absorbed …` and
    /// `retransmission …`: a repeat, or an answer owed that no step scripts.
    /// `the generic close …`: the run ending a call its script gave up on.
    /// `arrived …`: after the flow, or after that end.
    ///
    /// Others: `held …` is an arrival kept back for a better candidate;
    /// `moot …` and `withheld …` a message the script states and the run did
    /// not send; `tolerated …` another final to a late CANCEL; the rest state
    /// their reason whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    note: Option<String>,
}

impl TryFrom<RecordedLine> for RecordedMessage {
    type Error = String;

    fn try_from(line: RecordedLine) -> Result<Self, String> {
        let RecordedLine {
            seq,
            dir,
            at_us,
            step,
            raw,
            head,
            body_b64,
            raw_b64,
            body,
            identities,
            repeat_of,
            note,
        } = line;
        let payload = match (raw, head, body_b64, raw_b64) {
            (Some(raw), None, None, None) => Payload::Text { raw },
            (None, Some(head), Some(body_b64), None) => Payload::HeadBody { head, body_b64 },
            (None, None, None, Some(raw_b64)) => Payload::Opaque { raw_b64 },
            (None, None, None, None) => {
                return Err(format!("recorded line {seq} carries no datagram"))
            }
            _ => {
                return Err(format!(
                    "recorded line {seq} states its datagram in more than one of raw, head + body_b64, raw_b64"
                ))
            }
        };
        let wire = payload.bytes().map_err(|e| format!("recorded line {seq}: {e}"))?;
        // The layout is a pure function of the bytes: a line written without
        // one gets it derived, a line written with one keeps the writer's —
        // once it is checked against the bytes it claims to describe.
        if let Some(layout) = &body {
            let tail = sip_message::sniff::body(&wire).map_or(0, <[u8]>::len);
            if layout.len > tail {
                return Err(format!(
                    "recorded line {seq}: the body layout states {} bytes, the datagram carries {tail} after its head",
                    layout.len
                ));
            }
            if let Some(part) = layout.parts.iter().find(|p| p.offset + p.len > layout.len) {
                return Err(format!(
                    "recorded line {seq}: a {} part at {}+{} reaches past the body's {} bytes",
                    part.content_type, part.offset, part.len, layout.len
                ));
            }
        }
        // A line written with no layout has it derived from its bytes as a
        // stored image reads (ADR-0053 §6): the line names no reading of its
        // own, and the recording's is not known here.
        let body = body.or_else(|| {
            sip_message::read_stored(&wire).ok().and_then(|parsed| BodyLayout::of(&parsed))
        });
        Ok(RecordedMessage { seq, dir, at_us, step, wire, body, identities, repeat_of, note })
    }
}

impl From<RecordedMessage> for RecordedLine {
    fn from(message: RecordedMessage) -> Self {
        let (raw, head, body_b64, raw_b64) = match message.payload() {
            Payload::Text { raw } => (Some(raw), None, None, None),
            Payload::HeadBody { head, body_b64 } => (None, Some(head), Some(body_b64), None),
            Payload::Opaque { raw_b64 } => (None, None, None, Some(raw_b64)),
        };
        RecordedLine {
            seq: message.seq,
            dir: message.dir,
            at_us: message.at_us,
            step: message.step,
            raw,
            head,
            body_b64,
            raw_b64,
            body: message.body,
            identities: message.identities,
            repeat_of: message.repeat_of,
            note: message.note,
        }
    }
}

/// The exported schema is the line's: the arms as optional sibling keys, no
/// other key admitted.
impl JsonSchema for RecordedMessage {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("RecordedMessage")
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        RecordedLine::json_schema(generator)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_recorded_message_round_trips_through_its_one_line_form() {
        let mut claimed = RecordedMessage::new(
            1,
            Dir::Out,
            0,
            Some("s1".into()),
            b"INVITE sip:x SIP/2.0\r\nMax-Forwards: 70\r\nContact: <sip:fixture@192.0.2.99>\r\n\r\n".to_vec(), &sip_message::CustomParser::new(),
        );
        let text = serde_json::to_string(&claimed).unwrap();
        assert!(!text.contains('\n'), "one datagram is one JSON Lines line: {text}");
        assert_eq!(serde_json::from_str::<RecordedMessage>(&text).unwrap(), claimed);
        // A datagram no step claimed carries neither field rather than a null.
        claimed.step = None;
        let text = serde_json::to_string(&claimed).unwrap();
        assert!(!text.contains("step") && !text.contains("note"), "{text}");
    }

    #[test]
    fn an_unknown_recording_field_is_refused_rather_than_ignored() {
        let text = r#"{"seq":1,"dir":"out","at_us":0,"raw":"X","leg":"A"}"#;
        assert!(serde_json::from_str::<RecordedMessage>(text).is_err(), "the leg is the FILE");
    }

    #[test]
    fn the_exported_schema_admits_the_arms_and_no_other_key() {
        let schema = serde_json::to_value(schemars::schema_for!(RecordedMessage)).unwrap();
        assert_eq!(schema["additionalProperties"], serde_json::json!(false));
        for key in ["raw", "head", "body_b64", "raw_b64", "body"] {
            assert!(schema["properties"].get(key).is_some(), "{key}: {schema}");
        }
    }
}
