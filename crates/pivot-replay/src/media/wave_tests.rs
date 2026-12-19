use super::*;

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

#[test]
fn the_header_states_16_bit_pcm_mono_at_8_khz_and_the_sizes_of_its_chunks() {
    let bytes = wav(&[0, 1, -1, i16::MAX, i16::MIN]).unwrap();
    assert_eq!(bytes.len(), 44 + 10);
    assert_eq!(&bytes[0..4], b"RIFF");
    assert_eq!(u32_at(&bytes, 4), 36 + 10, "the RIFF chunk's size: the file less 8");
    assert_eq!((&bytes[8..12], &bytes[12..16]), (&b"WAVE"[..], &b"fmt "[..]));
    assert_eq!(u32_at(&bytes, 16), 16, "the fmt chunk's size");
    assert_eq!((u16_at(&bytes, 20), u16_at(&bytes, 22)), (1, 1), "PCM, one channel");
    assert_eq!((u32_at(&bytes, 24), u32_at(&bytes, 28)), (8000, 16_000), "rate, bytes a second");
    assert_eq!((u16_at(&bytes, 32), u16_at(&bytes, 34)), (2, 16), "block align, bits a sample");
    assert_eq!((&bytes[36..40], u32_at(&bytes, 40)), (&b"data"[..], 10));
    let samples: Vec<i16> =
        bytes[44..].chunks(2).map(|pair| i16::from_le_bytes([pair[0], pair[1]])).collect();
    assert_eq!(samples, [0, 1, -1, i16::MAX, i16::MIN]);
    assert_eq!(file_bytes(5), 54);
}

#[test]
fn a_file_of_no_samples_is_its_header_alone() {
    let bytes = wav(&[]).unwrap();
    assert_eq!((bytes.len(), u32_at(&bytes, 4), u32_at(&bytes, 40)), (44, 36, 0));
}
