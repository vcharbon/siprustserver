//! A load call's two providers of loss facts (ADR-0071 §4) state the same
//! copies of its lost messages. Each call is a sampled call on the
//! paused-clock rig, its mux endpoints dropping a share of their datagrams,
//! the retransmission engine on: a basic call, a reliable establishment with
//! its PRACK and UPDATE, a caller's CANCEL of a ringing call and a
//! re-INVITE. Once its traffic is over, its loss-fact store, fed by the mux,
//! and its recording, the UA lanes' recorded events, each state its loss
//! facts. Ranked by their place, the two lists are equal field by field, and
//! every `rfc_rules::loss` explanation, asked of every message those facts
//! hold, at every place between and on their copies, answers the same three
//! ways from both.
//!
//! The verdict depends on the runtime being the paused current-thread one:
//! the recording places a send where it is called, the store where the mux
//! endpoint hands it on, and only a single thread keeps the two in one order
//! (ADR-0071 §4: sends closer than one scheduling step are not ordered).

use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::settle_until;
use loadgen::{CallTuning, Driver, Reporter, ReporterCfg};
use rfc_rules::loss::{
    self, Datagram, DialogEnd, Explanation, Fate, Ident, LossFacts, Marks, Origin, Owed, Side,
};
use rfc_rules::Kind;

use crate::fake_rig::{cfg, mix, setup_fake};

/// The call shapes, each placing the requests and responses of its kind.
const SHAPES: [&str; 4] = ["basic_call", "prack_update", "abandon_ringing", "reinvite"];

/// The call seeds: each draws its own losses.
const SEEDS: [u64; 8] = [0x1055, 0x1056, 0x1057, 0x1058, 0x1059, 0x105A, 0x105B, 0x105C];

/// `facts` with each copy's place its rank's `2·(rank + 1)`, so the odd
/// places fall between two copies.
fn by_order(facts: &LossFacts) -> LossFacts {
    let mut datagrams = facts.datagrams.clone();
    datagrams.sort_by_key(|d| d.at);
    for (rank, d) in datagrams.iter_mut().enumerate() {
        d.at = 2 * (rank as u64 + 1);
    }
    LossFacts { datagrams, ..LossFacts::default() }
}

/// Every field of a copy.
fn fields(d: &Datagram) -> (Ident, Marks, Fate, Side, u64) {
    (d.ident.clone(), d.marks.clone(), d.fate, d.side, d.at)
}

/// Every explanation's answer over `facts`, asked of each message `of`
/// names, at each place up to `places`, of each `RSeq` in `rseqs`, and of a
/// step over each origin in `origins`.
fn answers(
    facts: &LossFacts,
    of: &[Ident],
    (rseqs, origins): (&[u64], &[Origin]),
    places: u64,
) -> Vec<(String, Explanation)> {
    let mut said = Vec::new();
    let mut say = |q: String, a: Explanation| said.push((q, a));
    for (i, m) in of.iter().enumerate() {
        for o in origins {
            let (prior, v) = (o.version.saturating_sub(1), o.version);
            let next = Origin { version: v.saturating_add(1), ..o.clone() };
            for at in 1..=places {
                let stepped =
                    loss::stepped_over_lost_descriptions(facts, m, &next, (at, places), prior);
                say(format!("stepped {i} {v} {at}"), stepped);
            }
        }
        say(format!("ack_missing {i}"), loss::ack_missing(facts, m));
        for &rseq in rseqs {
            say(format!("prack_missing {i} {rseq}"), loss::prack_missing(facts, m, rseq));
            let resent = loss::reliable_1xx_retransmitted_over_a_loss(facts, m, rseq);
            say(format!("reliable_1xx_resent {i} {rseq}"), resent);
        }
        for (status, owed) in [(405, Owed::Allow), (420, Owed::Unsupported)] {
            say(
                format!("owed_final_lost {i} {status}"),
                loss::owed_final_lost(facts, m, (status, owed)),
            );
        }
        let ends = (m.src.as_str(), m.dst.as_str());
        let tag = m.to_tag.as_deref().unwrap_or_default();
        let tag_lost = loss::final_tag_of_a_lost_provisional(facts, ends, &m.call_id, tag);
        say(format!("final_tag {i}"), tag_lost);
        for prior in m.cseq.saturating_sub(3)..m.cseq {
            let gap = loss::cseq_gap(facts, ends, &m.call_id, (prior, m.cseq));
            say(format!("cseq_gap {i} {prior}"), gap);
        }
        for at in 1..=places {
            say(format!("cseq_backwards {i} {at}"), loss::cseq_backwards(facts, m, at));
            say(format!("re_invite {i} {at}"), loss::re_invite_over_a_lost_ack(facts, m, at));
            say(format!("sent_before {i} {at}"), loss::sent_before_over_a_loss(facts, m, at));
            let released = loss::other_leg_released_over_a_loss(facts, m, at);
            say(format!("other_leg_released {i} {at}"), released);
            let unseen = loss::other_leg_answer_unseen_over_a_loss(facts, m, at);
            say(format!("other_leg_answer_unseen {i} {at}"), unseen);
            for end in [DialogEnd::AtSender(at), DialogEnd::AtTaker(at)] {
                let on_ended = loss::request_on_an_ended_dialog(facts, m, end);
                say(format!("on_ended {i} {end:?}"), on_ended);
            }
            for answered in at..=places {
                let refused = loss::refused_on_an_ended_dialog(facts, m, (at, answered));
                say(format!("refused_ended {i} {at} {answered}"), refused);
            }
            for (j, other) in of.iter().enumerate() {
                let at_481 = loss::owed_final_answered_481(facts, m, Some(&(other.clone(), at)));
                say(format!("answered_481 {i} {j} {at}"), at_481);
                let overtaken = loss::refused_out_of_order(facts, m, &[(other.clone(), at)]);
                say(format!("out_of_order {i} {j} {at}"), overtaken);
            }
        }
    }
    said
}

/// The messages `facts` holds, each once, in the order of its first copy.
fn messages(facts: &LossFacts) -> Vec<Ident> {
    let mut seen: Vec<Ident> = Vec::new();
    for d in &facts.datagrams {
        if !seen.contains(&d.ident) {
            seen.push(d.ident.clone());
        }
    }
    seen
}

/// The `RSeq` values `facts` holds, each once, and `1` where it holds none.
fn rseqs(facts: &LossFacts) -> Vec<u64> {
    let mut seen: Vec<u64> = facts.datagrams.iter().filter_map(|d| d.ident.rseq).collect();
    seen.push(1);
    seen.sort_unstable();
    seen.dedup();
    seen
}

/// The origin marks `facts` holds, each once.
fn origins(facts: &LossFacts) -> Vec<Origin> {
    let mut seen: Vec<Origin> = Vec::new();
    for o in facts.datagrams.iter().filter_map(|d| d.marks.origin.as_ref()) {
        if !seen.contains(o) {
            seen.push(o.clone());
        }
    }
    seen
}

/// What the compared copies held, over every call.
#[derive(Default)]
struct Seen {
    /// Lost copies, on send and on arrival.
    lost: [usize; 2],
    /// Answers that excuse a finding.
    excused: usize,
    /// Copies of a PRACK, with its RAck.
    racks: usize,
    /// Copies of a reliable provisional, with its RSeq.
    rseqs: usize,
    /// Copies carrying an `Allow` row.
    allows: usize,
    /// Copies of a session description, with its `o=` line.
    descriptions: usize,
    /// Copies of a CANCEL or its final.
    cancels: usize,
    /// Copies of a re-INVITE: an INVITE on a dialog its To-tag names.
    reinvites: usize,
}

impl Seen {
    /// Count what the copy `d` holds.
    fn count(&mut self, d: &Datagram) {
        if d.fate == Fate::Lost {
            self.lost[usize::from(d.side == Side::Taker)] += 1;
        }
        self.racks += usize::from(d.marks.rack.is_some());
        self.rseqs += usize::from(d.ident.rseq.is_some());
        self.allows += usize::from(d.marks.allow);
        self.descriptions += usize::from(d.marks.origin.is_some());
        self.cancels += usize::from(d.ident.cseq_method == "CANCEL");
        let invite = matches!(&d.ident.kind, Kind::Request { method } if method == "INVITE");
        self.reinvites += usize::from(invite && d.ident.to_tag.is_some());
    }
}

#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn the_store_and_the_recording_state_a_lossy_calls_copies_alike() {
    let (h, b2bua, core, transport) = setup_fake(7720).await;
    let mut seen = Seen::default();
    for (shape, seed) in SHAPES.iter().flat_map(|s| SEEDS.map(|seed| (*s, seed))) {
        let reporter =
            Arc::new(Reporter::new(ReporterCfg { sample_cap: 0, background_record_every: 1 }));
        let mut c = cfg(b2bua.addr, 1.0, 1, 4, seed);
        c.default_tuning = CallTuning { drop_rate: 0.2, retransmit: true, ..CallTuning::default() };
        let driver = Driver::new(c, vec![mix(shape, 1.0)], reporter, transport.clone());
        let views = driver.one_call().await.losses;
        let recorded = views.recording.expect("every call is sampled");
        let (store, recording) = (by_order(&views.store), by_order(&recorded));
        let copies: Vec<_> = recording.datagrams.iter().map(fields).collect();
        assert_eq!(
            store.datagrams.iter().map(fields).collect::<Vec<_>>(),
            copies,
            "{shape} seed {seed:#x}: the copies differ"
        );
        let (of, rseqs, origins) = (messages(&recording), rseqs(&recording), origins(&recording));
        let places = 2 * recording.datagrams.len() as u64 + 1;
        let asked = (rseqs.as_slice(), origins.as_slice());
        let (from_store, from_recording) =
            (answers(&store, &of, asked, places), answers(&recording, &of, asked, places));
        let differ: Vec<_> =
            from_store.iter().zip(&from_recording).filter(|(s, r)| s != r).collect();
        assert!(
            differ.is_empty(),
            "{shape} seed {seed:#x}: {} answers differ, first {:?}",
            differ.len(),
            differ.first(),
        );
        recording.datagrams.iter().for_each(|d| seen.count(d));
        seen.excused += from_recording.iter().filter(|(_, a)| a.excuses()).count();
    }
    let Seen { lost, excused, racks, rseqs, allows, descriptions, cancels, reinvites } = seen;
    assert!(lost[0] > 0 && lost[1] > 0, "copies lost on send and on arrival: {lost:?}");
    assert!(excused > 0, "some explanation excuses a finding");
    assert!(racks > 0 && allows > 0, "copies with a RAck ({racks}) and an Allow ({allows})");
    assert!(descriptions > 0, "copies of a session description ({descriptions})");
    assert!(rseqs > 0, "copies of a reliable provisional ({rseqs})");
    assert!(
        cancels > 0 && reinvites > 0,
        "copies of a CANCEL ({cancels}), a re-INVITE ({reinvites})"
    );

    settle_until(|| core.registry_size() == 0).await;
    h.advance(Duration::from_secs(40)).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
}
