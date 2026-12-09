//! A part as a caller states it, before it is checked: what pivot documents,
//! the routing payload and the SDK carry, serialized. Nothing frames a draft;
//! a writer checks it into a [`Part`] first.

use serde::{Deserialize, Serialize};

use super::{Part, SingleField};

/// One entity part as stated: its media type, any further entity headers it
/// states, and its content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartPart {
    /// The part's `Content-Type`, parameters included.
    pub content_type: String,
    /// Further entity headers, `(name, value)`, in the order they are emitted —
    /// `Content-ID`, `Content-Disposition`, `Content-Transfer-Encoding`.
    pub headers: Vec<(String, String)>,
    /// The part's content, exactly as it goes on the wire; base64 in a
    /// serialized form.
    #[serde(with = "payload_base64")]
    pub payload: Vec<u8>,
}

/// A part's bytes as standard base64 text in a serialized form.
mod payload_base64 {
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::base64_text::{base64, unbase64};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        unbase64(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

impl MultipartPart {
    /// A part of `content_type` carrying `payload` and no further headers.
    pub fn new(content_type: impl Into<String>, payload: Vec<u8>) -> Self {
        MultipartPart { content_type: content_type.into(), headers: Vec::new(), payload }
    }

    /// The same part with one more entity header.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

/// A part as a draft: its type as written (its container's default when it
/// states none), every other field of its head in wire order, its content.
impl From<&Part> for MultipartPart {
    fn from(part: &Part) -> Self {
        let headers = part.head().fields_but(&[SingleField::ContentType]);
        MultipartPart {
            content_type: part.content_type().to_string(),
            headers: headers.map(|f| (f.name().to_string(), f.value().to_string())).collect(),
            payload: part.content().to_vec(),
        }
    }
}
