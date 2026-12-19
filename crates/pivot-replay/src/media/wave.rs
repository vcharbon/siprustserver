//! A WAV file of 16-bit PCM, mono, at the media clock's 8 kHz: the
//! 44-byte RIFF header (a `fmt ` chunk of 16 bytes, then the `data`
//! chunk) and the samples little-endian. Pure.

/// The samples a second of the files holds.
pub const RATE: u32 = 8_000;

/// The bytes of the header before the samples.
pub const HEADER_BYTES: u64 = 44;

/// The bytes one sample takes.
const SAMPLE_BYTES: u16 = 2;

/// The bytes of the file of `samples` samples.
pub fn file_bytes(samples: u64) -> u64 {
    samples.saturating_mul(u64::from(SAMPLE_BYTES)).saturating_add(HEADER_BYTES)
}

/// The WAV file of `samples`; `None` where its data passes the 4 GiB its
/// header's sizes count.
pub fn wav(samples: &[i16]) -> Option<Vec<u8>> {
    let data = u32::try_from(samples.len()).ok()?.checked_mul(u32::from(SAMPLE_BYTES))?;
    let riff = data.checked_add(36)?;
    let mut bytes = Vec::with_capacity(usize::try_from(riff).ok()?.saturating_add(8));
    bytes.extend_from_slice(b"RIFF");
    bytes.extend_from_slice(&riff.to_le_bytes());
    bytes.extend_from_slice(b"WAVE");
    bytes.extend_from_slice(b"fmt ");
    bytes.extend_from_slice(&16u32.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&RATE.to_le_bytes());
    bytes.extend_from_slice(&RATE.saturating_mul(u32::from(SAMPLE_BYTES)).to_le_bytes());
    bytes.extend_from_slice(&SAMPLE_BYTES.to_le_bytes());
    bytes.extend_from_slice(&16u16.to_le_bytes());
    bytes.extend_from_slice(b"data");
    bytes.extend_from_slice(&data.to_le_bytes());
    for sample in samples {
        bytes.extend_from_slice(&sample.to_le_bytes());
    }
    Some(bytes)
}

#[cfg(test)]
#[path = "wave_tests.rs"]
mod tests;
