//! Sound made in integers alone, so the same on every machine: what a
//! reference coder was given outside this tree is made here again.

/// Two seconds at 16 kHz.
pub const SAMPLES: u32 = 32_000;

/// The next value of a linear congruential generator.
fn draw(state: &mut u32) -> u32 {
    *state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
    *state >> 16
}

/// A wave of amplitude 32767 made of parabolas, near a sine, at `phase` of
/// 2^32 a turn.
fn wave(phase: u32) -> i64 {
    let turn = i64::from((phase >> 16) as u16 as i16);
    (turn * (32_768 - turn.abs()) / 8_192).clamp(-32_767, 32_767)
}

/// The phase step of `hz` at 16 kHz.
fn step(hz: u32) -> u32 {
    (u64::from(hz) * (1 << 32) / 16_000) as u32
}

fn clipped(sample: i64) -> i16 {
    sample.clamp(-32_768, 32_767) as i16
}

/// Pulses at a pitch gliding between 90 and 220 Hz and breath, through
/// resonances at 500, 1500 and 2500 Hz, in syllables of 250 ms.
pub fn speech_like() -> Vec<i16> {
    const RESONANCES: [(i64, i64); 3] = [(31_174, 15_416), (26_428, 15_416), (17_659, 15_416)];
    let (mut noise, mut phase) = (7, 0u32);
    let mut held = [(0i64, 0i64); 3];
    let sample = |n: u32| {
        let glide = (n % 16_000).abs_diff(8_000);
        let (next, pulse) = phase.overflowing_add(step(90 + glide * 130 / 8_000));
        phase = next;
        let breath = i64::from(draw(&mut noise)) / 256 - 128;
        let mut x = if pulse { 9_000 } else { breath };
        for ((a, b), (one, two)) in RESONANCES.iter().zip(held.iter_mut()) {
            let y = x + ((a * *one - b * *two) >> 14);
            (*one, *two) = (y, *one);
            x = y / 2;
        }
        let syllable = i64::from(2_000 - (n % 4_000).abs_diff(2_000));
        clipped(x * syllable / 2_000)
    };
    (0..SAMPLES).map(sample).collect()
}

/// A wave rising from 50 to 7950 Hz at the amplitude `peak`.
pub fn sweep(peak: i64) -> Vec<i16> {
    let mut phase = 0u32;
    let sample = |n: u32| {
        phase = phase.wrapping_add(step(50 + n * 7_900 / SAMPLES));
        clipped(wave(phase) * peak / 32_767)
    };
    (0..SAMPLES).map(sample).collect()
}

/// The two ends of the 16-bit range in turn, at ever shorter intervals.
pub fn full_scale() -> Vec<i16> {
    let mut phase = 0u32;
    let sample = |n: u32| {
        phase = phase.wrapping_add(step(20 + n * 7_980 / SAMPLES));
        if phase >> 31 == 0 {
            32_767
        } else {
            -32_768
        }
    };
    (0..SAMPLES).map(sample).collect()
}

/// White noise below `peak`, both signs.
pub fn noise(peak: i64) -> Vec<i16> {
    let mut state = 255;
    (0..SAMPLES).map(|_| clipped((i64::from(draw(&mut state)) - 32_768) * peak / 32_768)).collect()
}

/// Octets of no coder: every value, in no order.
pub fn random_octets() -> Vec<u8> {
    let mut state = 722;
    (0..SAMPLES / 2).map(|_| (draw(&mut state) >> 4) as u8).collect()
}

/// Octets of no coder that drive the sub-bands to every bound they have: two
/// in turn, then a third held.
pub fn hostile_octets() -> Vec<u8> {
    const RUNS: [([u8; 3], usize); 6] = [
        ([0xe2, 0xdf, 0xa0], 46),
        ([0x1e, 0xac, 0xa1], 23),
        ([0xca, 0xf7, 0x62], 53),
        ([0x35, 0x8b, 0x20], 58),
        ([0xc5, 0x6c, 0x90], 37),
        ([0x88, 0x25, 0x09], 33),
    ];
    let octet = |[one, other, held]: [u8; 3], run: usize, n: usize| match (n / run % 2, n % 2) {
        (0, 0) => one,
        (0, _) => other,
        _ => held,
    };
    RUNS.iter().flat_map(|(octets, run)| (0..1_600).map(move |n| octet(*octets, *run, n))).collect()
}

/// The FNV-1a hash of `octets`.
pub fn hash(octets: impl IntoIterator<Item = u8>) -> u64 {
    octets
        .into_iter()
        .fold(0xcbf2_9ce4_8422_2325, |h, o| (h ^ u64::from(o)).wrapping_mul(0x100_0000_01b3))
}

/// The hash of samples in little-endian octets.
pub fn hash_pcm(pcm: &[i16]) -> u64 {
    hash(pcm.iter().flat_map(|s| s.to_le_bytes()))
}
