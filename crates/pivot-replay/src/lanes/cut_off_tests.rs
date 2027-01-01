use sip_net::UdpEndpoint;
use tokio::time::{sleep, Duration};

use super::*;
use crate::lanes::parties::tests::{at, party, system, PARTY, SYSTEM};

fn crossed(from: &str, line: &str) -> RecordedSipEntry {
    let to = if from == PARTY { SYSTEM } else { PARTY };
    RecordedSipEntry {
        seq: 1,
        to_lane: None,
        from: at(from),
        to: at(to),
        raw: wire(line),
        sent_ms: 2_000,
        received_ms: None,
        delivered: true,
        recv_note: None,
        reemit: None,
        from_lane: None,
    }
}

fn wire(line: &str) -> Vec<u8> {
    format!("{line}\r\n\r\n").into_bytes()
}

async fn sent(bound: &dyn UdpEndpoint, line: &str) {
    let _ = bound.send_to(&wire(line), at(SYSTEM)).await;
    sleep(Duration::from_secs(1)).await;
}

/// A cell is excused for its first message alone, and by nothing once the system sent it
/// anything: neither a copy of an answer that had left, nor a request that followed answers
/// the system repeated, lost on a connection that went away since, excuses what it did.
#[tokio::test(start_paused = true)]
async fn a_cell_the_system_saw_anything_of_is_the_system_s() {
    let (sim, parties, bound) = party().await;
    let up = system(&sim).await;
    sleep(Duration::from_secs(1)).await;
    let (invite, bye, ok) = ("INVITE sip:b@h SIP/2.0", "BYE sip:b@h SIP/2.0", "SIP/2.0 200 OK");
    sent(&*bound, ok).await;
    drop(up);
    sleep(Duration::from_secs(1)).await;
    for lost in [invite, bye] {
        sent(&*bound, lost).await;
    }
    let ours = |line| crossed(PARTY, line);
    let its = |line| crossed(SYSTEM, line);
    for (wire, is_excused, what) in [
        (vec![ours(invite)], true, "the call never left"),
        (vec![ours(ok), ours(bye)], false, "the first had left"),
        (vec![ours(ok), its(bye), ours(invite)], false, "the system sent something between"),
        (vec![its(ok), its(ok), ours(bye)], false, "the system repeated itself before"),
        (vec![ours(invite), its(bye)], false, "the system sent something after"),
        (vec![], false, "no message"),
    ] {
        let why = unseen(&parties, &wire, &BTreeSet::from([at(PARTY)]));
        assert_eq!(why.is_some(), is_excused, "{what}");
        let why = why.map(|why| why.to_string()).unwrap_or_default();
        let who = format!("{PARTY} had no connection to {SYSTEM} to send \"INVITE");
        assert_eq!(why.contains(&who), is_excused, "{why}");
    }
}
