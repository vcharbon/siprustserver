//! Reading a relayed session description apart from its `o=` line, which
//! names the session of the dialog it crosses (RFC 3264 §8) rather than its
//! author's: `sdp_session_continuity` pins that line, the other scenarios pin
//! the rest.

/// `sdp` without its `o=` line.
pub fn apart_from_origin(sdp: &str) -> String {
    sdp.split_inclusive('\n').filter(|l| !l.starts_with("o=")).collect()
}

/// Whether `sdp` lists media, every stream of it at port 0 (RFC 3264 §6).
pub fn rejects_every_stream(sdp: &str) -> bool {
    let ports: Vec<&str> = sdp
        .lines()
        .filter_map(|l| l.strip_prefix("m="))
        .map(|m| m.split(' ').nth(1).unwrap_or_default())
        .collect();
    !ports.is_empty() && ports.iter().all(|p| *p == "0")
}
