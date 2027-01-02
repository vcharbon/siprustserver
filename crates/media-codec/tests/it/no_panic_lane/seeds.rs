//! Inputs of [`super::case`] that hold a whole stream: each codec's own
//! payloads, with holes, noise, a request and a reset between them.

use media_codec::Params;

use super::case::CODECS;

const PACKETS: i32 = 6;

fn count(n: usize) -> [u8; 2] {
    u16::try_from(n).unwrap_or(u16::MAX).to_le_bytes()
}

/// One stream a codec: packets of 20 ms, the last two quiet, each encoded
/// again from its samples and, after a hole as long, decoded.
pub fn streams() -> Vec<Vec<u8>> {
    let mut streams = Vec::new();
    for ((codec, rate, _), number) in CODECS.iter().zip(0u8..) {
        let Ok(mut encoder) = codec.encoder(&Params::default(), *rate) else { continue };
        let samples = 20 * rate.per_ms();
        let mut input = vec![number];
        for packet in 0..PACKETS {
            let level = if packet < PACKETS - 2 { 1_000 * (packet + 1) } else { 40 };
            let wave = (0..samples).map(|n| if n / 20 % 2 == 0 { level } else { -level });
            let pcm: Vec<i16> = wave.map(|sample| sample as i16).collect();
            let frames = samples / encoder.frame().max(40);
            input.extend([5, 0xff, frames as u8, 0]);
            input.extend(pcm.iter().flat_map(|sample| sample.to_le_bytes()));

            let mut payload = vec![0; samples];
            let octets = encoder.encode(&pcm, &mut payload).unwrap_or(0);
            input.extend([3, 0xff]);
            input.extend(count(samples));
            input.push(u8::try_from(octets).unwrap_or(u8::MAX));
            input.extend([0, 0xff]);
            input.extend(count(octets));
            input.extend(&payload[..octets]);
            input.extend([4, 0xff]);
            input.extend(count(samples));
        }
        input.extend([6, 0, 0x80, 7, 0]);
        streams.push(input);
    }
    streams
}
