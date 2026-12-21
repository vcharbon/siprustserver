//! The player's tasks: a play sending its packets at their deadlines, the
//! reports sent at theirs, and a reader feeding the listener.

use std::sync::Arc;

use rtp_player_core::{Began, Flow, PlayId, RtcpStep, RtpStep};
use sip_net::UdpEndpoint;

use crate::shared::Shared;

/// What one play sent: the RTP datagrams the endpoint took and their bytes,
/// the packets it did not send (refused by the endpoint, or not written),
/// those due while the player withheld ([`Player::withhold`]), and where the
/// first packet of its script stands, sent or not.
///
/// [`Player::withhold`]: crate::Player::withhold
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Sent {
    pub packets: u64,
    pub bytes: u64,
    pub refused: u64,
    pub withheld: u64,
    pub began: Option<Began>,
}

/// Send the packets of `play` from `rtp` to the far RTP address, each at its
/// deadline, until the play is over. A wait ends at its deadline or at a
/// wake-up, a hold at a wake-up: a resume, a later play or a stop is seen at
/// once.
pub(crate) async fn play(shared: Arc<Shared>, rtp: Arc<dyn UdpEndpoint>, play: PlayId) -> Sent {
    let mut sent = Sent::default();
    let mut wakes = shared.wakes();
    loop {
        let now = shared.now();
        let step = {
            let mut stream = shared.stream();
            let step = stream.next_rtp(now, play);
            sent.began = sent.began.or(stream.began(play));
            step
        };
        match step {
            RtpStep::Send(packet) => {
                let length = u64::try_from(packet.bytes.len()).unwrap_or(u64::MAX);
                let delivered = match shared.far() {
                    Some(far) => rtp.send_to(&packet.bytes, far.rtp).await.is_ok(),
                    None => false,
                };
                if delivered {
                    sent.packets = sent.packets.saturating_add(1);
                    sent.bytes = sent.bytes.saturating_add(length);
                } else {
                    sent.refused = sent.refused.saturating_add(1);
                    shared.send_failed();
                }
            }
            RtpStep::Wait(at) => {
                tokio::select! {
                    () = tokio::time::sleep(at.saturating_sub(now)) => {}
                    woken = wakes.changed() => {
                        if woken.is_err() {
                            return sent;
                        }
                    }
                }
            }
            RtpStep::Held => {
                if wakes.changed().await.is_err() {
                    return sent;
                }
            }
            RtpStep::Done => return sent,
            RtpStep::Unwritable(_) => {
                sent.refused = sent.refused.saturating_add(1);
                shared.send_failed();
            }
            RtpStep::Withheld => sent.withheld = sent.withheld.saturating_add(1),
        }
    }
}

/// Send the stream's reports from `rtcp` to the far RTCP address, each at
/// its deadline, with the listener's report blocks, until the stream sends
/// no more. A report due while no far RTCP address is set is not sent.
pub(crate) async fn report(shared: Arc<Shared>, rtcp: Arc<dyn UdpEndpoint>) {
    loop {
        let now = shared.now();
        let Some(due) = shared.stream().report_due() else {
            return;
        };
        if due > now {
            tokio::time::sleep(due.saturating_sub(now)).await;
            continue;
        }
        let blocks = shared.listener().report_blocks(now);
        let step = shared.stream().next_rtcp(now, &blocks);
        match step {
            RtcpStep::Send(bytes) => {
                if send_rtcp(&shared, rtcp.as_ref(), &bytes).await {
                    shared.stream().report_sent();
                }
            }
            RtcpStep::Unwritable(_) => shared.send_failed(),
            RtcpStep::Wait(_) => {}
            RtcpStep::Off => return,
        }
    }
}

/// Send `bytes` from `rtcp` to the far RTCP address, a refusal counted;
/// nothing when no far RTCP address is set. Whether they were sent.
pub(crate) async fn send_rtcp(shared: &Shared, rtcp: &dyn UdpEndpoint, bytes: &[u8]) -> bool {
    let Some(to) = shared.far().and_then(|far| far.rtcp) else {
        return false;
    };
    if rtcp.send_to(bytes, to).await.is_err() {
        shared.send_failed();
        return false;
    }
    true
}

/// Feed the listener every datagram `endpoint` reads on `flow`, at the
/// instant it is read, until the endpoint closes.
pub(crate) async fn read(shared: Arc<Shared>, endpoint: Arc<dyn UdpEndpoint>, flow: Flow) {
    while let Some(datagram) = endpoint.recv().await {
        let now = shared.now();
        shared.listener().on_datagram(now, flow, datagram.src, &datagram.raw);
    }
}
