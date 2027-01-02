//! Sessions spread over several owners on a multi-thread runtime, on the
//! real clock: each carries and counts its own media both ways and no other's, while
//! sessions beside it are released and opened again, and one panics.

use std::num::NonZeroUsize;
use std::time::Duration;

use media_relay_core::{Notice, PortPair, Release, SessionId, Side};

use crate::keyring::{on_both, Media};
use crate::plain::{at, Costs, Party, Plain};

on_both!(
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    sessions_over_several_owners_carry_their_own_media_whole
);

const SESSIONS: u32 = 16;
const DATAGRAMS: u32 = 100;
/// The session whose far party no send reaches without a panic.
const DOOMED: u32 = 5;
const CHURNED: SessionId = SessionId(1000);
const PAIRS: u16 = 40;

fn caller(session: u32) -> String {
    format!("192.0.2.{}:49170", 10 + session)
}

fn callee(session: u32) -> String {
    format!("198.51.100.{}:5004", 10 + session)
}

struct Talk {
    session: u32,
    ports: (PortPair, PortPair),
    parties: [Party; 2],
}

impl Talk {
    /// The numbers of the session's own datagrams toward its callee, or its
    /// caller.
    fn numbers(&self, toward_callee: bool) -> Vec<u32> {
        let from = (self.session * 2 + u32::from(toward_callee)) * DATAGRAMS;
        (from..from + DATAGRAMS).collect()
    }

    /// What each party hears is what the other sent; the order is not the
    /// fabric's to keep on several threads.
    fn heard_whole(&self) -> bool {
        [true, false].into_iter().zip([1, 0]).all(|(toward_callee, party)| {
            let mut heard = self.parties[party].heard();
            heard.sort_unstable();
            heard == self.numbers(toward_callee)
        })
    }
}

async fn sessions_over_several_owners_carry_their_own_media_whole(media: Media) {
    let panics_toward = Some(callee(DOOMED).parse().unwrap());
    let costs = Costs { media, panics_toward, ..Costs::default() };
    let mut scene = Plain::over(costs, PAIRS, NonZeroUsize::new(4).unwrap());
    let mut talks = Vec::new();
    for session in 0..SESSIONS {
        let (a, b) = (caller(session), callee(session));
        let parties = [scene.party(&a).await, scene.party(&b).await];
        let id = SessionId(u64::from(session));
        let ports = scene.call(id, &format!("call-{session}"), [&a, &b]).await;
        talks.push(Talk { session, ports, parties });
    }

    for n in 0..DATAGRAMS as usize {
        for talk in &talks {
            let [caller, callee] = &talk.parties;
            caller.send(talk.numbers(true)[n], at(talk.ports.0.rtp)).await;
            callee.send(talk.numbers(false)[n], at(talk.ports.1.rtp)).await;
        }
        scene.relay.allocate(CHURNED, Side::A).await.unwrap();
        assert!(matches!(scene.relay.release(CHURNED).await.unwrap(), Release::Released(_)));
    }

    let (doomed, whole): (Vec<Talk>, Vec<Talk>) =
        talks.into_iter().partition(|talk| talk.session == DOOMED);
    let all_whole = async {
        while !whole.iter().all(Talk::heard_whole) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    let waited = tokio::time::timeout(Duration::from_secs(10), all_whole).await;
    let short: Vec<u32> = whole.iter().filter(|t| !t.heard_whole()).map(|t| t.session).collect();
    assert!(waited.is_ok(), "sessions {short:?} lost media");

    let gone = scene.notices.recv().await.unwrap().notice;
    assert_eq!(gone, Notice::Gone { session: SessionId(u64::from(DOOMED)) });
    let (a, b) = doomed[0].ports;
    assert!(scene.is_free(a.rtp).await && scene.is_free(b.rtp).await);
    let status = scene.relay.status().await.unwrap();
    assert_eq!((status.panics, status.send_errors, status.overflowed), (1, 0, 0));
    for talk in &whole {
        let id = SessionId(u64::from(talk.session));
        let Release::Released(report) = scene.relay.release(id).await.unwrap() else {
            panic!("{id:?} is held");
        };
        for side in [Side::A, Side::B] {
            let report = report.side(side).unwrap();
            let (counters, rtp) = (report.counters, report.statistics.rtp());
            let carried = (counters.received.packets, counters.sent.packets);
            assert_eq!(carried, (u64::from(DATAGRAMS), u64::from(DATAGRAMS)), "{id:?} {side:?}");
            let heard = (rtp.packets, rtp.numbers.expected, rtp.numbers.lost);
            assert_eq!(heard, (u64::from(DATAGRAMS), u64::from(DATAGRAMS), 0), "{id:?} {side:?}");
        }
    }
    let counters = scene.relay.status().await.unwrap().counters;
    assert_eq!((counters.sessions, counters.free_pairs), (0, usize::from(PAIRS)));
    scene.relay.close().await.unwrap();
}
