//! The live surfacing of the retransmission family rules.
//!
//! `uas-2xx-retransmitted-until-ack` is judged at the UAS's own lane alone: a
//! taker times copies at arrival, where a lost copy reads as a missed rung. It
//! is advisory for a simulated party, whose script may not run a ladder.
//! `request-copy-after-final` is judged at the UAC's own lane alone, where its
//! receipt of the final is witnessed, with the copies its transaction layer
//! re-sent below the recording.

use super::*;

pub(super) const LIVE: &[Live] = &[
    // Gates on every role, no relay skip: a lane's rung is its own re-send whatever it forwarded
    // first.
    Live::emitter(RuleId::RungByteIdentical, rung_byte_identical),
    Live::emitter_only(RuleId::Uas2xxRetransmittedUntilAck, uas_2xx_retransmitted_until_ack)
        .skip(Skip::RelayLanes)
        .advisory()
        .gating_the_sut(),
    Live::emitter_only(RuleId::RequestCopyAfterFinal, request_copy_after_final)
        .with_resent_requests()
        .skip(Skip::RelayLanes),
];

fn request_copy_after_final(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::RequestCopiedAfterFinal(c)) = &f.decision else {
        return String::new();
    };
    let clause = if c.copied_method == "INVITE" {
        "RFC 3261 §17.1.1.2 and RFC 6026 §7.2 end an INVITE's retransmissions at its final"
    } else {
        "RFC 3261 §17.1.2.2 ends a request's retransmissions at its final"
    };
    format!(
        "Sent a copy of its {method} (callId {cid}, CSeq {cseq}) {since} ms after the \
         {status} to it reached it, once it had processed that final ({processed}) — \
         {clause}",
        method = c.copied_method,
        cseq = f.cseq,
        since = c.copied_since_final_us / 1_000,
        status = c.taken_final_status,
        processed = c.processed_by,
    )
}

fn uas_2xx_retransmitted_until_ack(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::TwoXxRungMissed(m)) = &f.decision else {
        return String::new();
    };
    let after_ms = |at: u64| at.saturating_sub(m.last_copy_ts_us) / 1_000;
    let next = match m.late_copy_ts_us {
        Some(at) => format!("the next left {} ms after it", after_ms(at)),
        None => "no other copy left".to_string(),
    };
    let ended = match m.ended_ts_us {
        Some(at) => format!(", and the ACK or BYE came {} ms after it", after_ms(at)),
        None => String::new(),
    };
    format!(
        "Sent the {status} to INVITE (callId {cid}, CSeq {cseq}, To-tag {tag}) {copies} time(s) \
         on time; the copy owed {interval} ms after the last of them never left in time ({next}\
         {ended}) — RFC 3261 §13.3.1.4 re-sends the 2xx at T1 doubling to T2 until the ACK",
        status = m.status,
        cseq = f.cseq,
        tag = m.to_tag,
        copies = m.copies_on_time,
        interval = m.interval_us / 1_000,
    )
}

fn rung_byte_identical(f: &rfc_rules::Finding, cid: &str) -> String {
    use rfc_rules::rules::retransmit::Class;
    let Decision::Violated(rfc_rules::Evidence::RungDiverged {
        rung,
        copies,
        divergent,
        class,
        method,
        status,
        rseq,
        branch,
        region,
        offset,
        first_line,
        rung_line,
        ..
    }) = &f.decision
    else {
        return String::new();
    };
    let what = match (status, rseq) {
        (Some(st), Some(rs)) => format!("{st} RSeq {rs} ({method})"),
        (Some(st), None) => format!("{st} ({method})"),
        (None, _) => format!("{method}, CSeq {}", f.cseq),
    };
    let line = |l: &Option<String>| match l {
        Some(l) => format!("`{l}`"),
        None => "<end of message>".to_string(),
    };
    let also = match divergent {
        0 | 1 => String::new(),
        n => format!(", and {} later copies diverge too", n - 1),
    };
    let clause = Class::from_label(class).map_or("RFC 3261 §17", Class::clause);
    format!(
        "Sent copy {rung} of {copies} of the {class} {what} (callId {cid}, branch {branch}) \
         with other bytes than the first: the two diverge in the {region} at byte {offset} \
         — first {}, this copy {}{also} — a retransmission is the same message, byte for \
         byte but for the order between header fields of different names ({clause}, RFC 3261 \
         §7.3.1)",
        line(first_line),
        line(rung_line),
    )
}
