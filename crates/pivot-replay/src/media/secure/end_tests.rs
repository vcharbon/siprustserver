//! One end of a lane whose media is SRTP, alone against a system this file
//! writes: it holds the other side of the keys, states them in its own
//! descriptions and answers what the end stated, so what it does wrong is
//! chosen here.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::sync::Arc;
use std::time::Duration;

use layer_harness::TransportKind;
use media_harness::player::Codec;
use pivot_interpreter::{Carrier, Dir};
use pivot_schema::bundle::Failure;
use rtp_player_core::Opening;
use rtp_trace::MediaTrace;
use scenario_harness::{AgentBinder, Describes, Turn};
use sip_clock::Clock;
use sip_message::sdp_doc::{extract_cryptos, parse_sdp_body};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use srtp::{MasterKey, Protector, Suite, Unprotector};

use super::*;
use crate::media::director::{Director, LegRun};
use crate::media::figures::tests::document;
use crate::media::fold::tests::{answer, bye, fold, invite, sdp};
use crate::media::plan::Played;
use crate::media::report;
use crate::spec::{MediaJudging, MediaReplay, SrtpSuite};

pub(super) const PARTY: &str = "192.0.2.10:40000";
pub(super) const SYSTEM: &str = "192.0.2.1:30000";
/// The packets of 20 ms the party says, and those the system does.
const SAID: usize = 30;

pub(super) fn at(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// The key the system draws under `suite`, its bytes all `byte`.
pub(super) fn key(suite: Suite, byte: u8) -> MasterKey {
    MasterKey::new(suite, &vec![byte; suite.key_len()], &vec![byte; suite.salt_len()]).unwrap()
}

pub(super) fn places() -> NonZeroU16 {
    NonZeroU16::new(8).unwrap()
}

/// The `crypto` line of `key` under `tag`.
pub(super) fn crypto(tag: &str, key: &MasterKey) -> String {
    format!("a=crypto:{tag} {} {}\r\n", key.suite().name(), srtp::sdes::write(key).as_str())
}

/// The system's description: its audio at [`SYSTEM`], secured, `lines` its
/// attributes.
pub(super) fn stated(lines: &str) -> String {
    sdp(SYSTEM, "0", lines).replace("RTP/AVP", "RTP/SAVP")
}

/// The transport and the `crypto` lines of `description`'s only stream.
pub(super) fn read(description: &str) -> (String, Vec<(String, String, String)>) {
    let doc = parse_sdp_body(description.as_bytes()).expect("a description");
    let [media] = &doc.media[..] else { panic!("one stream: {description}") };
    (media.transport.clone(), extract_cryptos(media))
}

/// The key `line` states.
pub(super) fn key_of(line: &(String, String, String)) -> MasterKey {
    srtp::sdes::read(Suite::from_name(&line.1).expect("a suite"), &line.2).expect("a key").key
}

/// The RTP packet number `seq` of the source `ssrc`, 20 ms of PCMU.
pub(super) fn packet(ssrc: u32, seq: u16) -> Vec<u8> {
    let mut packet = vec![0x80, 0];
    packet.extend(seq.to_be_bytes());
    packet.extend((u32::from(seq) * 160).to_be_bytes());
    packet.extend(ssrc.to_be_bytes());
    packet.extend([0xd5; 160]);
    packet
}

pub(super) fn protected(by: &mut Protector, plain: &[u8]) -> Vec<u8> {
    let mut buffer = vec![0; plain.len() + by.rtp_overhead()];
    buffer[..plain.len()].copy_from_slice(plain);
    by.protect_rtp(&mut buffer, plain.len()).expect("protected").to_vec()
}

/// A party on leg A, and the system's sockets, bound on the bare fabric: no
/// record holds what they send.
pub(super) struct End {
    director: Director,
    describes: Option<Arc<dyn Describes>>,
    binder: AgentBinder,
    rtp: Box<dyn UdpEndpoint>,
    rtcp: Box<dyn UdpEndpoint>,
}

impl End {
    /// The party's SRTP under `suites`.
    pub(super) async fn under(suites: &[Suite]) -> Self {
        Self::of(Some(LegSrtp { suites: suites.to_vec(), nonce: "cell-1".into() })).await
    }

    /// The party, its media under `srtp`, RTP where absent.
    pub(super) async fn of(srtp: Option<LegSrtp>) -> Self {
        Self::opening(srtp, None).await
    }

    /// [`under`](Self::under), the first packet it says numbered `seq`.
    pub(super) async fn numbered_from(suites: &[Suite], seq: u16) -> Self {
        let srtp = LegSrtp { suites: suites.to_vec(), nonce: "cell-1".into() };
        Self::opening(Some(srtp), Some(Opening { seq, timestamp: 0 })).await
    }

    /// The party under `suites`, RTP where absent, its codec and packet time
    /// those `played`.
    pub(super) async fn playing(suites: Option<&[Suite]>, played: (Codec, u16)) -> Self {
        let srtp = suites.map(|suites| LegSrtp { suites: suites.to_vec(), nonce: "cell-1".into() });
        Self::bound(srtp, None, played).await
    }

    async fn opening(srtp: Option<LegSrtp>, opening: Option<Opening>) -> Self {
        Self::bound(srtp, opening, (Codec::Pcmu, 20)).await
    }

    async fn bound(
        srtp: Option<LegSrtp>,
        opening: Option<Opening>,
        (codec, ptime_ms): (Codec, u16),
    ) -> Self {
        let net = Arc::new(SimulatedSignalingNetwork::new(1));
        let clock = Clock::test_at(0);
        let (fake, wait) = (TransportKind::Fake, Duration::from_secs(1));
        let binder = AgentBinder::with_network(net.clone(), clock.clone(), fake, wait, true);
        let mut plan = fold(0).plan().clone();
        plan.srtp = srtp;
        plan.opening = opening;
        plan.plays[0] = Played { codec, ptime_ms, ..plan.plays[0].clone() };
        let ips = BTreeMap::from([("A".to_string(), at(PARTY).ip())]);
        let (base, none) = (at(PARTY).port(), BTreeMap::new());
        let director =
            Director::bind(&binder, vec![plan], &ips, base, &none, clock, false).await.unwrap();
        let describes = director.describes("A");
        let rtp = net.bind_udp(BindUdpOpts::new(at(SYSTEM), 256)).await.unwrap();
        let above = SocketAddr::new(at(SYSTEM).ip(), at(SYSTEM).port() + 1);
        let rtcp = net.bind_udp(BindUdpOpts::new(above, 256)).await.unwrap();
        Self { director, describes, binder, rtp, rtcp }
    }

    pub(super) fn crosses(&self, dir: Dir, wire: &[u8]) {
        self.director.tap().datagram("A", dir, wire);
    }

    /// The party's own description, `extra` its attributes, sent as `turn`.
    pub(super) fn writes(&self, extra: &str, turn: Turn<'_>) -> String {
        self.writes_at(PARTY, extra, turn)
    }

    /// [`writes`](Self::writes), its audio taken at `party`.
    pub(super) fn writes_at(&self, party: &str, extra: &str, turn: Turn<'_>) -> String {
        let describes = self.describes.as_ref().expect("its media is SRTP");
        describes.keyed(&sdp(party, "0", extra), turn)
    }

    /// The party's description `own` as a lane sends it in a `carrier`.
    pub(super) fn carried(&self, carrier: Carrier<'_>, own: &str) -> String {
        self.director.booking("192.0.2.9").described("A", carrier, own.to_string())
    }

    /// The party's case sends `own` as it is stored.
    pub(super) fn stores(&self, own: &str) {
        let stored = BTreeMap::from([("A".to_string(), vec![own.as_bytes().to_vec()])]);
        self.director.sent_as_stored(&stored);
    }

    /// The party's INVITE, and the offer in it.
    pub(super) fn offers(&self) -> String {
        let offer = self.writes("", Turn::Offer);
        self.crosses(Dir::Out, &invite(1, false, &offer));
        offer
    }

    /// The system's 200 to the INVITE of number `cseq`, with `answering`.
    pub(super) fn answered(&self, cseq: u32, answering: &str) {
        self.crosses(Dir::In, &answer(200, &format!("{cseq} INVITE"), answering));
    }

    /// The party says its [`SAID`] packets from now.
    pub(super) fn talks(&self) {
        self.director.tap().step("A", "s5");
    }

    /// The system sends `wire`, one packet each 20 ms.
    pub(super) async fn sent(&self, wire: impl IntoIterator<Item = Vec<u8>>) {
        for wire in wire {
            self.rtp.send_to(&wire, at(PARTY)).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// The system sends `wire` from its RTCP port to the party's.
    pub(super) async fn reports(&self, wire: &[u8]) {
        let party = SocketAddr::new(at(PARTY).ip(), at(PARTY).port() + 1);
        self.rtcp.send_to(wire, party).await.unwrap();
    }

    /// What reached the system's RTP port so far.
    pub(super) fn taken(&self) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| self.rtp.try_recv()).map(|packet| packet.raw.to_vec()).collect()
    }

    /// The call ended: the party's run and what was recorded.
    pub(super) async fn ended(self) -> (LegRun, MediaTrace) {
        tokio::time::sleep(Duration::from_millis(700)).await;
        self.crosses(Dir::Out, &bye());
        let run = self.director.finish().await.remove(0);
        (run, self.binder.media_trace())
    }
}

/// Each of `failed` by its kind, and the fault of a description refused.
pub(super) fn named(failed: &[Failure]) -> Vec<String> {
    let name = |failure: &Failure| {
        let stated = serde_json::to_value(failure).expect("a failure states itself");
        let word = |key: &str| stated[key].as_str().map(str::to_string);
        [word("failure"), word("fault")].into_iter().flatten().collect::<Vec<_>>().join(" ")
    };
    failed.iter().map(name).collect()
}

/// The RTP packets `trace` holds that were sent toward `to`.
pub(super) fn recorded_to(trace: &MediaTrace, to: &str) -> usize {
    trace.records().iter().filter(|r| r.to == at(to) && r.seen.rtp().is_some()).count()
}

pub(super) fn srtp_of(run: &LegRun) -> SrtpFigures {
    run.srtp.clone().expect("its SRTP")
}

pub(super) fn failures(run: &LegRun, trace: &MediaTrace) -> Vec<Failure> {
    failures_among(std::slice::from_ref(run), trace)
}

/// What fails of the media of `runs`.
pub(super) fn failures_among(runs: &[LegRun], trace: &MediaTrace) -> Vec<Failure> {
    let judging = MediaJudging::default();
    report::judge(MediaReplay::Shape, judging, trace, runs, None, &document()).1
}

fn count(reasons: &BTreeMap<String, u64>, reason: &str) -> u64 {
    reasons.get(reason).copied().unwrap_or(0)
}

/// Under each suite in turn taken of the party's offer: what it says is
/// protected under its own line's key, what it hears was under the
/// system's, and the record holds both plain.
#[tokio::test(start_paused = true)]
async fn an_offering_party_exchanges_srtp_under_the_line_its_peer_takes() {
    for (nth, suite) in SrtpSuite::ALL.map(SrtpSuite::suite).into_iter().enumerate() {
        let end = End::under(&SrtpSuite::ALL.map(SrtpSuite::suite)).await;
        let (transport, lines) = read(&end.offers());
        assert_eq!(transport, "RTP/SAVP");
        let named: Vec<_> = lines.iter().map(|l| (l.0.as_str(), l.1.as_str())).collect();
        let offered = [
            ("1", "AEAD_AES_256_GCM"),
            ("2", "AEAD_AES_128_GCM"),
            ("3", "AES_CM_128_HMAC_SHA1_80"),
        ];
        assert_eq!(named, offered, "a line per suite, in order");
        let theirs = key(suite, 7);
        end.answered(1, &stated(&crypto(&lines[nth].0, &theirs)));
        end.talks();
        let mut protector = Protector::new(theirs, places());
        end.sent((1..=30).map(|seq| protected(&mut protector, &packet(0xB, seq)))).await;
        let mut unprotector = Unprotector::new(key_of(&lines[nth]), places());
        let mut said = end.taken();
        assert_eq!(said.len(), SAID);
        for wire in &mut said {
            let plain = unprotector.unprotect_rtp(wire).expect("under the party's own key");
            assert_eq!(plain.len(), 172, "20 ms of PCMU and its header");
        }
        let (run, trace) = end.ended().await;
        assert_eq!((recorded_to(&trace, PARTY), recorded_to(&trace, SYSTEM)), (30, SAID));
        let hashed = |r: &&rtp_trace::MediaRecord| r.to == at(PARTY);
        let heard = trace.records().iter().find(hashed).unwrap().seen;
        assert_eq!(heard, rtp_trace::Seen::of(&packet(0xB, 1)), "recorded plain");
        let srtp = srtp_of(&run);
        assert_eq!(srtp.suite.as_deref(), Some(suite.name()));
        assert_eq!((srtp.protected, srtp.unprotected), (SAID as u64, 30), "{srtp:?}");
        assert!(srtp.refused.is_empty() && srtp.faults.is_empty(), "{srtp:?}");
    }
}

/// The party answers with one line, under the tag of the first offered line
/// whose suite it has, and its own key in it.
#[tokio::test(start_paused = true)]
async fn an_answering_party_takes_the_first_line_it_may_under_its_tag() {
    let end = End::under(&[Suite::AesCm128HmacSha1_80, Suite::AeadAes128Gcm]).await;
    let (refused, taken) = (key(Suite::AeadAes256Gcm, 1), key(Suite::AeadAes128Gcm, 2));
    let last = key(Suite::AesCm128HmacSha1_80, 3);
    let lines = [crypto("4", &refused), crypto("9", &taken), crypto("12", &last)].concat();
    let offer = stated(&lines);
    end.crosses(Dir::In, &invite(1, false, &offer));
    let answering = end.writes("", Turn::Answer(offer.as_bytes()));
    let (transport, own) = read(&answering);
    assert_eq!(transport, "RTP/SAVP");
    let [own] = &own[..] else { panic!("one line: {answering}") };
    assert_eq!((own.0.as_str(), own.1.as_str()), ("9", "AEAD_AES_128_GCM"));
    assert!(!taken.suite().name().is_empty() && !answering.contains(crypto("9", &taken).trim()));
    end.crosses(Dir::Out, &answer(200, "1 INVITE", &answering));
    end.talks();
    let mut protector = Protector::new(taken, places());
    end.sent((1..=30).map(|seq| protected(&mut protector, &packet(0xB, seq)))).await;
    let mut unprotector = Unprotector::new(key_of(own), places());
    let mut said = end.taken();
    assert_eq!(said.len(), SAID);
    assert!(said.iter_mut().all(|wire| unprotector.unprotect_rtp(wire).is_ok()));
    let (run, _) = end.ended().await;
    assert_eq!(srtp_of(&run).unprotected, 30);
}

/// The system answers with one key and sends under another: the party hears
/// nothing, and the cell fails with the count of what did not authenticate.
#[tokio::test(start_paused = true)]
async fn a_wrong_key_is_heard_as_silence_and_fails_with_its_count() {
    let end = End::under(&[Suite::AeadAes256Gcm]).await;
    end.offers();
    end.answered(1, &stated(&crypto("1", &key(Suite::AeadAes256Gcm, 7))));
    let mut protector = Protector::new(key(Suite::AeadAes256Gcm, 8), places());
    end.sent((1..=30).map(|seq| protected(&mut protector, &packet(0xB, seq)))).await;
    let (run, trace) = end.ended().await;
    assert_eq!(recorded_to(&trace, PARTY), 0, "nothing is heard");
    let refused = srtp_of(&run).refused;
    assert_eq!(count(&refused, "unauthenticated"), 30, "{refused:?}");
    let failed = failures(&run, &trace);
    let expected = Failure::MediaNotSecured {
        leg: "A".into(),
        plain: 0,
        plain_rtcp: 0,
        unauthenticated: 30,
        repeated: 0,
        fails_past_ms: 500,
    };
    assert!(failed.contains(&expected), "{failed:?}");
}

/// Plain RTP on a secured stream is never heard, and counted apart.
#[tokio::test(start_paused = true)]
async fn plain_rtp_on_a_secured_stream_is_counted_apart_and_never_heard() {
    for suite in Suite::ALL {
        let end = End::under(&[suite]).await;
        end.offers();
        end.answered(1, &stated(&crypto("1", &key(suite, 7))));
        end.sent((1..=30).map(|seq| packet(0xB, seq))).await;
        let (run, trace) = end.ended().await;
        assert_eq!(recorded_to(&trace, PARTY), 0, "nothing is heard");
        let refused = srtp_of(&run).refused;
        assert_eq!(refused, BTreeMap::from([("plain".to_string(), 30)]));
        let failed = failures(&run, &trace);
        let plain = |f: &Failure| matches!(f, Failure::MediaNotSecured { plain: 30, .. });
        assert!(failed.iter().any(plain), "{failed:?}");
    }
}

/// The RTCP of the system is unprotected on its own port, and recorded plain.
#[tokio::test(start_paused = true)]
async fn rtcp_is_unprotected_and_recorded_plain() {
    let end = End::under(&[Suite::AesCm128HmacSha1_80]).await;
    end.offers();
    end.answered(1, &stated(&crypto("1", &key(Suite::AesCm128HmacSha1_80, 7))));
    let mut protector = Protector::new(key(Suite::AesCm128HmacSha1_80, 7), places());
    let report = [0x80, 201, 0, 1, 0, 0, 0, 0xB];
    let mut buffer = vec![0; report.len() + protector.rtcp_overhead()];
    buffer[..report.len()].copy_from_slice(&report);
    let wire = protector.protect_rtcp(&mut buffer, report.len()).unwrap().to_vec();
    let port = SocketAddr::new(at(PARTY).ip(), at(PARTY).port() + 1);
    end.rtcp.send_to(&wire, port).await.unwrap();
    end.rtcp.send_to(&report, port).await.unwrap();
    let (run, trace) = end.ended().await;
    let taken: Vec<_> = trace.records().iter().filter(|r| r.to == port).collect();
    let [taken] = taken[..] else { panic!("the protected one alone: {taken:?}") };
    assert_eq!(taken.seen, rtp_trace::Seen::of(&report));
    assert_eq!(srtp_of(&run).refused_rtcp, BTreeMap::from([("plain".to_string(), 1)]));
}

/// An answer that is not one line under the tag of an offered line of its
/// suite is refused, and its kind said.
#[tokio::test(start_paused = true)]
async fn an_answer_no_key_may_be_taken_of_is_refused() {
    let (gcm, cm) = (key(Suite::AeadAes256Gcm, 7), key(Suite::AesCm128HmacSha1_80, 7));
    let (gcm, cm) = (|tag| crypto(tag, &gcm), |tag| crypto(tag, &cm));
    let unsecured = stated(&gcm("1")).replace("RTP/SAVP", "RTP/AVP");
    for (answering, kind) in [
        (stated(&gcm("7")), "changed-tag"),
        (stated(&gcm("2")), "changed-tag"),
        (stated(&gcm("1").replace("256", "192")), "suite-not-offered"),
        (stated(&[gcm("1"), cm("2")].concat()), "several-keys"),
        (stated(&gcm("1").replace("==|", "==").replace("inline:", "inline:!")), "unreadable-key"),
        (stated(""), "no-key"),
        (unsecured, "plain-profile"),
    ] {
        let end = End::under(&[Suite::AeadAes256Gcm, Suite::AesCm128HmacSha1_80]).await;
        end.offers();
        end.answered(1, &answering);
        end.talks();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(end.taken().is_empty(), "{kind}: nothing leaves under no key");
        let (run, trace) = end.ended().await;
        let failed = failures(&run, &trace);
        let refused = failed.iter().find_map(|failure| match failure {
            Failure::MediaKeyRefused { leg, fault, .. } if leg == "A" => Some(fault.as_str()),
            _ => None,
        });
        assert_eq!(refused, Some(kind), "{failed:?}");
    }
}

/// The system changes its key in a re-INVITE: what it protects under the new
/// one is heard, and what was still on its way under the old one too.
#[tokio::test(start_paused = true)]
async fn a_key_changed_in_mid_call_loses_no_packet() {
    let suite = Suite::AeadAes128Gcm;
    let end = End::under(&[suite]).await;
    let first = read(&end.offers()).1;
    end.answered(1, &stated(&crypto("1", &key(suite, 7))));
    let mut before = Protector::new(key(suite, 7), places());
    end.sent((1..=10).map(|seq| protected(&mut before, &packet(0xB, seq)))).await;
    let offer = stated(&crypto("1", &key(suite, 8)));
    end.crosses(Dir::In, &invite(2, true, &offer));
    let answering = end.writes("", Turn::Answer(offer.as_bytes()));
    assert_eq!(read(&answering).1, first, "the same description keeps its key");
    end.crosses(Dir::Out, &answer(200, "2 INVITE", &answering));
    let mut after = before.rekeyed(key(suite, 8)).unwrap();
    let late: Vec<_> = (11..=13).map(|seq| protected(&mut before, &packet(0xB, seq))).collect();
    let new: Vec<_> = (14..=30).map(|seq| protected(&mut after, &packet(0xB, seq))).collect();
    end.sent([new[0].clone()].into_iter().chain(late).chain(new[1..].to_vec())).await;
    let (run, trace) = end.ended().await;
    assert_eq!(recorded_to(&trace, PARTY), 30, "{:?}", run.srtp);
    let srtp = srtp_of(&run);
    assert_eq!((srtp.own_keys, srtp.far_keys), (1, 2), "{srtp:?}");
    assert!(srtp.refused.is_empty(), "{srtp:?}");
}

/// The party that changes its description in a re-INVITE draws a new key,
/// its packets under it from the answer on; refused, it keeps the old one.
#[tokio::test(start_paused = true)]
async fn a_party_that_changes_its_description_draws_a_new_key() {
    let suite = Suite::AesCm128HmacSha1_80;
    for status in [200, 488] {
        let end = End::under(&[suite]).await;
        let first = read(&end.offers()).1;
        let theirs = stated(&crypto("1", &key(suite, 7)));
        end.answered(1, &theirs);
        end.talks();
        tokio::time::sleep(Duration::from_millis(190)).await;
        let offer = end.writes("a=ptime:20\r\n", Turn::Offer);
        let second = read(&offer).1;
        assert_ne!(second[0].2, first[0].2, "a new draw");
        end.crosses(Dir::Out, &invite(2, true, &offer));
        let mut unprotector = Unprotector::new(key_of(&first[0]), places());
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut said = end.taken();
        assert!(said.len() >= 10, "{} packets", said.len());
        assert!(said.iter_mut().all(|wire| unprotector.unprotect_rtp(wire).is_ok()), "until then");
        let answering = if status == 200 { theirs.as_str() } else { "" };
        end.crosses(Dir::In, &answer(status, "2 INVITE", answering));
        if status == 200 {
            unprotector = unprotector.rekeyed(key_of(&second[0])).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        let mut said = end.taken();
        assert!(said.len() >= 10, "{} packets", said.len());
        assert!(said.iter_mut().all(|wire| unprotector.unprotect_rtp(wire).is_ok()), "{status}");
        let (run, _) = end.ended().await;
        assert_eq!(srtp_of(&run).own_keys, if status == 200 { 2 } else { 1 });
    }
}

/// A system that goes on under the key it gave up is not followed for good.
#[tokio::test(start_paused = true)]
async fn a_key_given_up_serves_what_was_on_its_way_and_no_more() {
    let suite = Suite::AeadAes256Gcm;
    let end = End::under(&[suite]).await;
    end.offers();
    end.answered(1, &stated(&crypto("1", &key(suite, 7))));
    let offer = stated(&crypto("1", &key(suite, 8)));
    end.crosses(Dir::In, &invite(2, true, &offer));
    let answering = end.writes("", Turn::Answer(offer.as_bytes()));
    end.crosses(Dir::Out, &answer(200, "2 INVITE", &answering));
    let mut before = Protector::new(key(suite, 7), places());
    end.sent((1..=100).map(|seq| protected(&mut before, &packet(0xB, seq)))).await;
    let (run, trace) = end.ended().await;
    let refused = count(&srtp_of(&run).refused, "unauthenticated");
    assert!(refused > 50, "{refused}");
    assert_eq!(recorded_to(&trace, PARTY) as u64 + refused, 100);
}

/// No key is readable in what the run says of itself.
#[tokio::test(start_paused = true)]
async fn no_key_is_in_what_a_run_says_of_itself() {
    let end = End::under(&[Suite::AeadAes128Gcm]).await;
    let (own, theirs) = (read(&end.offers()).1, key(Suite::AeadAes128Gcm, 7));
    assert_eq!(own.len(), 1, "a key to look for");
    let line = crypto("5", &theirs);
    end.answered(1, &stated(&line));
    let (run, trace) = end.ended().await;
    let figures = serde_json::to_string(&run.srtp).unwrap();
    let said = format!("{run:?} {figures} {:?}", failures(&run, &trace));
    assert!(said.contains("changed-tag"), "{said}");
    for key in [own[0].2.as_str(), line.split_whitespace().last().unwrap()] {
        assert!(!said.contains(key.trim_start_matches("inline:")), "{said}");
    }
}
