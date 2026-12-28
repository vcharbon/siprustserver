//! The network a fuzzed call crosses: an unreliable transport (RFC 3261 §18)
//! that loses datagrams and delays copies of them in the network (holds),
//! each party's transaction layer riding it out (§17). The faults stay inside
//! what SIP recovers from and the judges read right: a hold of 2 s at most
//! (under 64·T1), only on a datagram [`holdable`] allows, the B2BUA's being
//! the system under test's. A loss is recoverable: only a message's first
//! copy may be lost, never a retransmission, so one retransmission recovers
//! each loss, and never a provisional response its sender does not
//! retransmit; an exchange meets [`EXCHANGE_FAULTS_MAX`] faults at most at
//! its sender.
//! Each datagram's fate is drawn from the call's seed and the datagram's place
//! in its sender's flow, never from the order of sends across parties, so a
//! call replays with its faults.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua_harness::{ALICE_PORT, B2BUA_PORT, BOB_PORT};
use callfuzz::{stable_hash, Rng};
use sip_message::exchange::{ExchangeId, EXCHANGE_FAULTS_MAX};
use sip_message::sniff::{identity, Identity};
use sip_net_testkit::{holdable, Fate, NamedLoss, NamedLossWatch, SendFate};

use super::shape::THIRD_PORT;

/// The longest a held datagram waits past the transit, in ms.
const LATE_MAX_MS: u64 = 2_000;

/// The percent of datagrams lost and held back.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Faults {
    pub(super) drop: u64,
    pub(super) late: u64,
}

impl Faults {
    pub(super) fn any(&self) -> bool {
        self.drop + self.late > 0
    }
}

/// How many datagrams met each fault in one call.
#[derive(Debug, Default)]
pub(super) struct Tally {
    lost: AtomicU32,
    held: AtomicU32,
}

impl Tally {
    /// The tally as a draw note, empty when no datagram met a fault.
    pub(super) fn note(&self) -> String {
        let [lost, held] = [&self.lost, &self.held].map(|n| n.load(Ordering::Relaxed));
        if lost + held == 0 {
            return String::new();
        }
        format!(" net(lost {lost}, held {held})")
    }
}

/// Whether a retransmission recovers the loss of the datagram of identity
/// `id`: any message but a provisional response its sender does not
/// retransmit, which is every 1xx but one requiring `100rel` and numbered by
/// an RSeq (RFC 3262 §3), the 100 included: its sender sends it again only on
/// a retransmission of its request (RFC 3261 §17.2.1), and an INVITE's client
/// sends none past its first provisional (§17.1.1.2).
fn losable(id: &Identity<'_>) -> bool {
    id.status.is_none_or(|status| status >= 200 || (id.reliable && id.rseq.is_some()))
}

/// What makes a datagram a copy of one sent before: a request other than an
/// ACK is retransmitted on its transaction, its top Via branch and method (a
/// CANCEL shares its INVITE's branch, RFC 3261 §9.1); a response, an ACK, or
/// a request naming no branch is retransmitted as the same bytes (§17).
#[derive(Debug, PartialEq, Eq, Hash)]
enum CopyKey {
    Transaction { branch: String, method: String },
    Bytes(Vec<u8>),
}

fn copy_key(raw: &[u8]) -> CopyKey {
    let method = sip_message::sniff::req_method(raw).filter(|m| m != "ACK");
    match (method, sip_message::sniff::via_branch(raw)) {
        (Some(method), Some(branch)) => CopyKey::Transaction { branch, method },
        _ => CopyKey::Bytes(raw.to_vec()),
    }
}

/// A datagram's place in its sender's flow, free of the tokens a party mints
/// at random (tags, branches, Call-ID suffixes): its path, its start line's
/// method or status, its CSeq, and how many datagrams of that same place were
/// sent before it.
fn place_of(
    src: SocketAddr,
    dst: SocketAddr,
    raw: &[u8],
    seen: &mut HashMap<String, u32>,
) -> String {
    let kind = sip_message::sniff::resp_status(raw)
        .map(|s| s.to_string())
        .or_else(|| sip_message::sniff::req_method(raw))
        .unwrap_or_default();
    let cseq = sip_message::sniff::cseq_number(raw).unwrap_or_default();
    let cseq_method = sip_message::sniff::cseq_method_token(raw).unwrap_or_default();
    let place = format!("{src}>{dst} {kind} {cseq} {cseq_method}");
    let nth = seen.entry(place.clone()).or_default();
    *nth += 1;
    format!("{place} #{nth}")
}

/// The copies of each exchange on each hop that a fault met, both ways
/// together, held under [`EXCHANGE_FAULTS_MAX`].
#[derive(Default)]
struct ExchangeFaults(Mutex<HashMap<String, u8>>);

impl ExchangeFaults {
    /// Whether one more copy of `id`'s exchange on the hop between `src` and
    /// `dst` may meet a fault, a request and its responses counted together
    /// whichever way each goes; counts it if so. A datagram naming no exchange
    /// (no Call-ID or CSeq) is not counted.
    fn admits(&self, src: SocketAddr, dst: SocketAddr, id: &Identity<'_>) -> bool {
        let Some(exchange) = ExchangeId::of(id) else { return true };
        let key = format!("{}-{} {exchange:?}", src.min(dst), src.max(dst));
        let mut faulted = self.0.lock().expect("faulted exchanges");
        let n = faulted.entry(key).or_default();
        let admitted = *n < EXCHANGE_FAULTS_MAX;
        *n += u8::from(admitted);
        admitted
    }
}

/// The callee legs a message may be lost on by name, with the port of each
/// leg's party; `None`: the caller's.
const LEG_PORTS: [(Option<&str>, u16); 3] =
    [(None, ALICE_PORT), (Some("bob"), BOB_PORT), (Some("bob2"), THIRD_PORT)];

/// The fate of each datagram of the call of `seed`, counted in `tally`: the
/// first copy of the message `named` is lost on its leg, [`losable`] or not;
/// the first copy of any other losable message draws its loss; a later copy
/// is never lost; and no exchange has more than [`EXCHANGE_FAULTS_MAX`] copies
/// lost or held on its hop, either way. A datagram sent from port
/// [`B2BUA_PORT`] is the system under test's.
pub(super) fn fate_of(
    faults: Faults,
    named: Option<NamedLoss>,
    seed: u64,
    tally: Arc<Tally>,
) -> SendFate {
    let named = named.map(|lost| {
        let port = LEG_PORTS.iter().find(|(leg, _)| *leg == lost.leg).map(|(_, port)| *port);
        (port.expect("a leg of the lane"), NamedLossWatch::new(lost.message))
    });
    let sent = Mutex::new(HashSet::new());
    let places = Mutex::new(HashMap::new());
    let capped = ExchangeFaults::default();
    Arc::new(move |src, dst, raw| {
        let place = place_of(src, dst, raw, &mut places.lock().expect("places"));
        let mut rng = Rng::new(seed ^ stable_hash(&place)).fork("net");
        let first_copy = sent.lock().expect("sent copies").insert(copy_key(raw));
        let id = identity(raw);
        let on_leg = |port: u16| src.port() == port || dst.port() == port;
        let named = named.as_ref().is_some_and(|(port, watch)| on_leg(*port) && watch.takes(&id));
        let drawn = first_copy && rng.chance(faults.drop) && losable(&id);
        if (named || drawn) && capped.admits(src, dst, &id) {
            tally.lost.fetch_add(1, Ordering::Relaxed);
            return Fate::Lose;
        }
        let hold = holdable(&id, src.port() == B2BUA_PORT) && rng.chance(faults.late);
        if hold && capped.admits(src, dst, &id) {
            tally.held.fetch_add(1, Ordering::Relaxed);
            return Fate::Late(Duration::from_millis(1 + rng.below(LATE_MAX_MS)));
        }
        Fate::Deliver
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const INVITE: &[u8] = b"INVITE sip:bob@192.0.2.2 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nCSeq: 1 INVITE\r\n\r\n";
    const RETRY: &[u8] = b"INVITE sip:bob@192.0.2.2 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1;rport\r\nCSeq: 1 INVITE\r\n\r\n";
    const CANCEL: &[u8] = b"CANCEL sip:bob@192.0.2.2 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nCSeq: 1 CANCEL\r\n\r\n";
    const TRYING: &[u8] = b"SIP/2.0 100 Trying\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nCSeq: 1 INVITE\r\n\r\n";
    const RINGING: &[u8] = b"SIP/2.0 180 Ringing\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nCSeq: 1 INVITE\r\n\r\n";
    const PROGRESS: &[u8] = b"SIP/2.0 183 Session Progress\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nCSeq: 1 INVITE\r\nRequire: 100rel\r\nRSeq: 1\r\n\r\n";
    const OK: &[u8] =
        b"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nCSeq: 1 INVITE\r\n\r\n";

    /// The fates of `sent`, in order, from 192.0.2.1 to 192.0.2.2 on a fabric
    /// that loses every datagram it may, and its tally's note.
    fn fates_losing_all(sent: &[&[u8]]) -> (Vec<Fate>, String) {
        let tally = Arc::new(Tally::default());
        let fate = fate_of(Faults { drop: 100, late: 0 }, None, 1, tally.clone());
        let (a, b) = ("192.0.2.1:5060".parse().unwrap(), "192.0.2.2:5060".parse().unwrap());
        (sent.iter().map(|raw| fate(a, b, raw)).collect(), tally.note())
    }

    /// The first copy of each message is lost and every later copy of it
    /// delivered: a request retransmitted on its transaction, a response
    /// sent again as the same bytes, a reliable provisional and a final among
    /// them. A CANCEL on its INVITE's branch is a message of its own.
    #[test]
    fn only_the_first_copy_of_a_message_is_lost() {
        let sent = [INVITE, RETRY, CANCEL, CANCEL, PROGRESS, PROGRESS, OK, OK];
        use Fate::{Deliver, Lose};
        let lost_once = [Lose, Deliver, Lose, Deliver, Lose, Deliver, Lose, Deliver];
        assert_eq!(fates_losing_all(&sent), (lost_once.into(), " net(lost 4, held 0)".into()));
    }

    /// A provisional response its sender does not retransmit, the 100 or
    /// another 1xx lacking `Require: 100rel` or an RSeq, is never lost, its
    /// first copy included.
    #[test]
    fn a_provisional_its_sender_does_not_retransmit_is_never_lost() {
        const RSEQ_ALONE: &[u8] = b"SIP/2.0 183 Session Progress\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nCSeq: 1 INVITE\r\nRSeq: 1\r\n\r\n";
        const REQUIRE_ALONE: &[u8] = b"SIP/2.0 183 Session Progress\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nCSeq: 1 INVITE\r\nRequire: 100rel\r\n\r\n";
        let delivered = vec![Fate::Deliver; 6];
        let sent = [TRYING, RINGING, RSEQ_ALONE, REQUIRE_ALONE, TRYING, RINGING];
        assert_eq!(fates_losing_all(&sent), (delivered, String::new()));
    }

    /// On a fabric that holds every datagram it may, the B2BUA's 2xx to an
    /// INVITE arrives in turn and a UA's is held; from either, a reliable
    /// provisional arrives in turn, and a 2xx to a CANCEL, a non-2xx final,
    /// an unreliable provisional and an ACK are held.
    #[test]
    fn a_2xx_to_an_invite_is_held_from_a_ua_never_from_the_b2bua() {
        const CANCEL_OK: &[u8] = b"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nCSeq: 1 CANCEL\r\n\r\n";
        const BUSY: &[u8] = b"SIP/2.0 486 Busy Here\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nCSeq: 1 INVITE\r\n\r\n";
        const ACK: &[u8] = b"ACK sip:bob@192.0.2.2 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nCSeq: 1 ACK\r\n\r\n";
        let fate = fate_of(Faults { drop: 0, late: 100 }, None, 1, Arc::new(Tally::default()));
        let ua: SocketAddr = "192.0.2.1:5060".parse().unwrap();
        let b2bua = SocketAddr::from(([192, 0, 2, 2], B2BUA_PORT));
        let sent = [OK, PROGRESS, CANCEL_OK, BUSY, RINGING, ACK];
        let held_from = |src, dst| -> Vec<bool> {
            sent.iter().map(|raw| matches!(fate(src, dst, raw), Fate::Late(_))).collect()
        };
        assert_eq!(held_from(b2bua, ua), [false, false, true, true, true, true]);
        assert_eq!(held_from(ua, b2bua), [true, false, true, true, true, true]);
    }

    /// On a fabric that faults every datagram it may, a UA's 2xx to an INVITE
    /// is lost, then its re-send held, then each later re-send delivered: no
    /// exchange meets more than [`EXCHANGE_FAULTS_MAX`] faults at its sender.
    #[test]
    fn an_exchange_meets_two_faults_at_most() {
        const DIALOG_OK: &[u8] = b"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nCall-ID: c1@192.0.2.1\r\nFrom: <sip:alice@192.0.2.1>;tag=a1\r\nTo: <sip:bob@192.0.2.2>;tag=b1\r\nCSeq: 1 INVITE\r\n\r\n";
        let fate = fate_of(Faults { drop: 100, late: 100 }, None, 1, Arc::new(Tally::default()));
        let ua: SocketAddr = "192.0.2.1:5060".parse().unwrap();
        let b2bua = SocketAddr::from(([192, 0, 2, 2], B2BUA_PORT));
        let fates: Vec<Fate> = (0..4).map(|_| fate(ua, b2bua, DIALOG_OK)).collect();
        assert!(matches!(
            fates.as_slice(),
            [Fate::Lose, Fate::Late(_), Fate::Deliver, Fate::Deliver]
        ));
    }

    /// An INVITE lost and its 100 held spend their exchange's count: the first
    /// copy of the reliable provisional, named to be lost, is delivered.
    #[test]
    fn a_named_loss_past_the_cap_loses_nothing() {
        let message = |start: &str| {
            format!(
                "{start}\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-5\r\n\
                 Call-ID: c5@192.0.2.1\r\nFrom: <sip:alice@192.0.2.1>;tag=a1\r\n\
                 To: <sip:bob@192.0.2.2>\r\nCSeq: 1 INVITE\r\nRequire: 100rel\r\nRSeq: 1\r\n\r\n"
            )
            .into_bytes()
        };
        let invite = message("INVITE sip:bob@192.0.2.2 SIP/2.0");
        let trying = message("SIP/2.0 100 Trying");
        let progress = message("SIP/2.0 183 Session Progress");
        let named = NamedLoss { message: sip_net_testkit::Named::Reliable18x, leg: Some("bob") };
        let ua = SocketAddr::from(([192, 0, 2, 2], BOB_PORT));
        let b2bua = SocketAddr::from(([192, 0, 2, 1], B2BUA_PORT));
        let fates = |percent| {
            let faults = Faults { drop: percent, late: percent };
            let fate = fate_of(faults, Some(named), 1, Arc::new(Tally::default()));
            [fate(b2bua, ua, &invite), fate(ua, b2bua, &trying), fate(ua, b2bua, &progress)]
        };
        assert!(matches!(fates(100), [Fate::Lose, Fate::Late(_), Fate::Deliver]));
        assert!(matches!(fates(0), [Fate::Deliver, Fate::Deliver, Fate::Lose]));
    }

    /// A UA's BYE and the SUT's 200 to it are one exchange on one hop: on a
    /// fabric that faults every datagram it may, two of their copies at most
    /// meet a fault.
    #[test]
    fn a_request_and_its_response_share_the_cap() {
        const BYE: &[u8] = b"BYE sip:bob@192.0.2.2 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-9\r\nCall-ID: c9@192.0.2.1\r\nFrom: <sip:alice@192.0.2.1>;tag=a1\r\nTo: <sip:bob@192.0.2.2>;tag=b1\r\nCSeq: 2 BYE\r\n\r\n";
        const BYE_OK: &[u8] = b"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-9\r\nCall-ID: c9@192.0.2.1\r\nFrom: <sip:alice@192.0.2.1>;tag=a1\r\nTo: <sip:bob@192.0.2.2>;tag=b1\r\nCSeq: 2 BYE\r\n\r\n";
        let fate = fate_of(Faults { drop: 100, late: 100 }, None, 1, Arc::new(Tally::default()));
        let ua: SocketAddr = "192.0.2.1:5060".parse().unwrap();
        let b2bua = SocketAddr::from(([192, 0, 2, 2], B2BUA_PORT));
        let fates = [
            fate(ua, b2bua, BYE),
            fate(ua, b2bua, BYE),
            fate(b2bua, ua, BYE_OK),
            fate(ua, b2bua, BYE),
            fate(b2bua, ua, BYE_OK),
        ];
        let faulted = fates.iter().filter(|f| !matches!(f, Fate::Deliver)).count();
        assert!(faulted <= usize::from(EXCHANGE_FAULTS_MAX), "{fates:?}");
    }

    /// The `n`th request of a flow from 192.0.2.1, on a transaction of its own.
    fn request(n: u32) -> Vec<u8> {
        format!("OPTIONS sip:bob@192.0.2.2 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-r{n}\r\nCSeq: {n} OPTIONS\r\n\r\n").into_bytes()
    }

    /// The `n`th final of a flow from 192.0.2.2, on a transaction of its own.
    fn final_response(n: u32) -> Vec<u8> {
        format!("SIP/2.0 486 Busy Here\r\nVia: SIP/2.0/UDP 192.0.2.2;branch=z9hG4bK-f{n}\r\nCSeq: {n} INVITE\r\n\r\n").into_bytes()
    }

    /// The fates of two flows of the call of `seed`, 192.0.2.1's requests and
    /// 192.0.2.2's finals, sent one after the other or interleaved across the
    /// two senders, each flow in its own order: `(requests' fates, finals'
    /// fates)`.
    fn fates_of_two_flows(seed: u64, interleaved: bool) -> (Vec<Fate>, Vec<Fate>) {
        let fate = fate_of(Faults { drop: 30, late: 30 }, None, seed, Arc::new(Tally::default()));
        let (a, b) = ("192.0.2.1:5060".parse().unwrap(), "192.0.2.2:5060".parse().unwrap());
        let (mut requests, mut finals) = (Vec::new(), Vec::new());
        if interleaved {
            for n in 1..=16 {
                requests.push(fate(a, b, &request(n)));
                finals.push(fate(b, a, &final_response(n)));
            }
        } else {
            finals.extend((1..=16).map(|n| fate(b, a, &final_response(n))));
            requests.extend((1..=16).map(|n| fate(a, b, &request(n))));
        }
        (requests, finals)
    }

    /// A datagram's fate follows from the call's seed and its place in its
    /// sender's flow alone: on each of several calls, two flows sent
    /// interleaved draw the same fates, each loss and each hold's length, as
    /// the same flows sent one after the other.
    #[test]
    fn a_fate_is_the_same_whatever_the_order_of_sends_across_senders() {
        let mut fates = Vec::new();
        for seed in 1..=8 {
            let (requests, finals) = fates_of_two_flows(seed, true);
            assert_eq!((requests.clone(), finals.clone()), fates_of_two_flows(seed, false));
            fates.extend(requests.into_iter().chain(finals));
        }
        assert!(fates.contains(&Fate::Lose), "some datagram lost: {fates:?}");
        assert!(fates.iter().any(|f| matches!(f, Fate::Late(_))), "some held: {fates:?}");
    }
}
