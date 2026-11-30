//! Which datagrams a test lane's random fault model may hold: delay a copy
//! in the network (a hold) while SIP still recovers and the judges still read
//! the call right. Every random fault model asks [`holdable`]; a scripted
//! fault that holds what one node sends, a slow node, is outside this rule.

use sip_message::sniff::Identity;

/// Whether a random fault model may hold the datagram of identity `id`, sent
/// by the system under test when `from_sut`: a response other than a
/// reliable provisional or the SUT's 2xx to an INVITE, and an ACK. Never
/// another request: a later CSeq overtaking it draws a 500 (RFC 3261
/// §12.2.2). Never a reliable provisional (`Require: 100rel`): its PRACK is
/// owed only if it arrives before the final (RFC 3262 §4). A 2xx to an INVITE
/// crossing a CANCEL is recovered (RFC 3261 §9.2, §13.3.1.4, §13.2.2.4), so a
/// simulated UA's may be held, but never the SUT's: the caller's ending reads
/// arrival order as the SUT's send order, and a hold explains nothing
/// (ADR-0071 §3).
pub fn holdable(id: &Identity<'_>, from_sut: bool) -> bool {
    match id.status {
        Some(status) if status < 200 => !id.reliable,
        Some(status) if status < 300 => !(from_sut && id.cseq_method == Some("INVITE")),
        Some(_) => true,
        None => id.method == Some("ACK"),
    }
}

#[cfg(test)]
mod tests {
    use sip_message::sniff::identity;

    use super::holdable;

    /// Whether the datagram of `start` line, CSeq `cseq` and `extra` header
    /// rows may be held when a simulated UA sends it, and when the SUT does.
    fn held_from_ua_and_sut(start: &str, cseq: &str, extra: &str) -> (bool, bool) {
        let raw = format!(
            "{start}\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nCSeq: {cseq}\r\n{extra}\r\n"
        );
        let id = identity(raw.as_bytes());
        (holdable(&id, false), holdable(&id, true))
    }

    /// A 2xx to an INVITE is held from a UA, never from the SUT; every other
    /// response is held from both, but a provisional requiring `100rel`; of
    /// requests, only an ACK is held.
    #[test]
    fn the_sut_s_2xx_to_an_invite_a_reliable_provisional_and_a_request_are_never_held() {
        let reliable = "Require: 100rel\r\nRSeq: 1\r\n";
        let cases = [
            ("SIP/2.0 200 OK", "1 INVITE", "", (true, false)),
            ("SIP/2.0 202 Accepted", "1 INVITE", "", (true, false)),
            ("SIP/2.0 200 OK", "1 CANCEL", "", (true, true)),
            ("SIP/2.0 200 OK", "2 BYE", "", (true, true)),
            ("SIP/2.0 486 Busy Here", "1 INVITE", "", (true, true)),
            ("SIP/2.0 100 Trying", "1 INVITE", "", (true, true)),
            ("SIP/2.0 180 Ringing", "1 INVITE", "", (true, true)),
            ("SIP/2.0 183 Session Progress", "1 INVITE", "RSeq: 1\r\n", (true, true)),
            ("SIP/2.0 183 Session Progress", "1 INVITE", reliable, (false, false)),
            ("ACK sip:bob@192.0.2.2 SIP/2.0", "1 ACK", "", (true, true)),
            ("INVITE sip:bob@192.0.2.2 SIP/2.0", "1 INVITE", "", (false, false)),
            ("CANCEL sip:bob@192.0.2.2 SIP/2.0", "1 CANCEL", "", (false, false)),
        ];
        for (start, cseq, extra, held) in cases {
            assert_eq!(held_from_ua_and_sut(start, cseq, extra), held, "{start} ({cseq}) {extra}");
        }
    }
}
