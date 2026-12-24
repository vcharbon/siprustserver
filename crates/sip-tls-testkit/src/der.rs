//! Certificates and lists no sound authority writes, made of sound ones.

/// One DER element, `content` under `tag`.
pub fn element(tag: u8, content: &[u8]) -> Vec<u8> {
    let [high, low] = u16::try_from(content.len()).expect("a short one").to_be_bytes();
    let length = match content.len() {
        0..128 => vec![low],
        128..256 => vec![0x81, low],
        _ => vec![0x82, high, low],
    };
    [&[tag], &length[..], content].concat()
}

/// Where the content of the element `der` starts with begins, and where it ends.
fn bounds(der: &[u8]) -> (usize, usize) {
    let first = usize::from(der[1]);
    if first < 0x80 {
        return (2, 2 + first);
    }
    let digits = 2 + (first & 0x7f);
    let length = der[2..digits].iter().fold(0, |sum, byte| (sum << 8) | usize::from(*byte));
    (digits, digits + length)
}

/// The elements `der`, one element, holds.
pub fn parts(der: &[u8]) -> Vec<Vec<u8>> {
    let (start, end) = bounds(der);
    let (mut left, mut read) = (&der[start..end], Vec::new());
    while !left.is_empty() {
        let (one, rest) = left.split_at(bounds(left).1);
        read.push(one.to_vec());
        left = rest;
    }
    read
}
