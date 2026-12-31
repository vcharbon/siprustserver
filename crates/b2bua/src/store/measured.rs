//! A turn's record measured for the record-size cap (ADR-0057) before its
//! write: its index keys, and its body as the codec encodes it. The body is
//! built when the call has a backup, for the write to carry, so the record is
//! encoded once; counted alone when the write replicates nothing.

use std::sync::Arc;

use call::Call;

use super::CallState;

/// The size of a record, its body as the codec encodes it and its index keys,
/// with the body itself when the record's write carries one.
#[derive(Debug)]
pub struct Measured {
    bytes: u64,
    body: Option<Vec<u8>>,
}

impl Measured {
    /// The length in bytes of the body and the index keys; past the limit it
    /// was measured under, some length past it.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl CallState {
    /// `call`, a turn's record of a resident call, measured as its write
    /// encodes it, and no further than `limit` bytes. A record the codec
    /// refuses is counted without its depth bound, and its write's flush meets
    /// the refusal; one the serializer refuses outright reads its index keys
    /// alone.
    pub fn measure(&self, call: &Call, limit: u64) -> Measured {
        let keys = call::index_keys_len_within(call, limit);
        let Some(left) = limit.checked_sub(keys) else {
            return Measured { bytes: keys, body: None };
        };
        if self.backup_of(&call.call_ref).is_some() {
            match self.codec.encode_within(call, left) {
                Ok(Some(body)) => {
                    let bytes = u64::try_from(body.len()).unwrap_or(u64::MAX).saturating_add(keys);
                    return Measured { bytes, body: Some(body) };
                }
                Ok(None) => return Measured { bytes: limit.saturating_add(1), body: None },
                Err(_) => {}
            }
        }
        let body = self.codec.encoded_len_within(call, left).unwrap_or(0);
        Measured { bytes: body.saturating_add(keys), body: None }
    }

    /// [`write`](Self::write) `call`, the record `measured` measured: a flush
    /// carries the body the measure built.
    pub fn write_measured(&self, call: impl Into<Arc<Call>>, measured: Measured) -> bool {
        let call = call.into();
        self.update(Arc::clone(&call));
        let backed = self.backup_of(&call.call_ref).is_some();
        if backed {
            self.flush_carrying(&call, self.replicated_ttl_ms, measured.body);
        }
        backed
    }
}
