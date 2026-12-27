//! What a call's audio takes from its seed alone: the numbers its parties send
//! and the packets its path takes, whatever ports the call is given and
//! however long it rings.

use std::time::Duration;

use callfuzz::Dim;
use sip_clock::testkit::advance_settled;
use sip_net_testkit::SimulatedSignalingNetwork;

use super::system_tests::Call;
use super::tests::drawn;
use super::*;

/// The RTP a call `drawn` sends, talking for three seconds after `ringing_ms`,
/// its ports from `rtp_base`: each socket by its place from there, then SSRC,
/// sequence number and timestamp.
async fn sent(drawn: Drawn, rtp_base: u16, ringing_ms: u64) -> Vec<(u16, u32, u16, u32)> {
    let fabric = Arc::new(SimulatedSignalingNetwork::new(1));
    let mut call = Call::on(&fabric, 0, (drawn, rtp_base, JudgedBy::Packets)).await;
    advance_settled(Duration::from_millis(ringing_ms)).await;
    call.is_answered();
    call.goes_on_for(3000).await;
    call.hangs_up();
    let sending = |at: SocketAddr| at.ip() != IpAddr::from([192, 0, 2, 9]);
    let trace = call.binder.media_trace();
    let own = trace.records().iter().filter(|record| sending(record.from));
    let mut numbers: Vec<_> = own
        .filter_map(|record| {
            let rtp = record.seen.rtp()?;
            let (ssrc, seq, timestamp) = (rtp.ssrc.get(), rtp.seq.get(), rtp.timestamp.get());
            Some((record.from.port() - rtp_base, ssrc, seq, timestamp))
        })
        .collect();
    numbers.sort_unstable();
    numbers
}

/// The first seed from `from` whose draw at `rates` reads as `fits` says.
fn seed_of(from: u64, rates: &[(Dim, u64)], fits: impl Fn(&str) -> bool) -> u64 {
    (from..).find(|seed| fits(&drawn(*seed, rates).to_string())).unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_seed_sends_the_same_numbers_from_any_port_after_any_ringing() {
    let rates = [(Dim::Source, 100), (Dim::Stranger, 100), (Dim::Move, 100)];
    let seed = seed_of(1, &rates, |text| text.contains("source(new+0ms)"));
    let first = sent(drawn(seed, &rates), 40_000, 0).await;
    let sockets: std::collections::BTreeSet<u16> = first.iter().map(|sent| sent.0).collect();
    assert!(sockets.len() >= 4 && first.len() > 250, "{sockets:?} {}", first.len());
    for (rtp_base, ringing_ms) in [(40_100, 0), (40_000, 740)] {
        let again = sent(drawn(seed, &rates), rtp_base, ringing_ms).await;
        let other = first.iter().zip(&again).find(|(one, other)| one != other);
        assert_eq!((other, again.len()), (None, first.len()), "{rtp_base} {ringing_ms}");
    }
}

/// The places, counted from its first packet, of what the callers of `seed`
/// got through a path that loses.
async fn through(seed: u64, rates: &[(Dim, u64)]) -> Vec<u16> {
    let sent = sent(drawn(seed, rates), 40_000, 0).await;
    let caller = |sent: &&(u16, u32, u16, u32)| sent.0 == 0;
    let opening = drawn(seed, rates).parties[0].opening.seq;
    sent.iter().filter(caller).map(|(_, _, seq, _)| seq.wrapping_sub(opening)).collect()
}

#[tokio::test(start_paused = true)]
async fn two_calls_whose_paths_lose_alike_lose_other_packets() {
    let rates = [(Dim::Loss, 100)];
    let text = "audio alice:loss(10%,1 in a row)@0ms";
    let one = seed_of(1, &rates, |drawn| drawn.starts_with(text));
    let other = seed_of(one + 1, &rates, |drawn| drawn.starts_with(text));
    let (one, again) = (through(one, &rates).await, through(one, &rates).await);
    assert_eq!(one, again, "a seed loses the same");
    assert!(one.len() > 100 && one.len() < 150, "{}", one.len());
    assert_ne!(one, through(other, &rates).await);
}
