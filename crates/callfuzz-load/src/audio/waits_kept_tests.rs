//! A packet kept back waits as long as it was kept, whatever was lost before it.

use super::*;

/// Packets sent at 0, 20 and 40 ms, their sender then silent for 3 s; the third
/// is kept until past the first of its next talk, the second lost or not.
#[test]
fn a_packet_kept_back_after_one_lost_begins_a_wait_of_its_own() {
    for second in [None, Some(21)] {
        let sent =
            [(0, Some(1)), (20, second), (40, Some(3040)), (3020, Some(3021)), (3040, Some(3041))];
        let packets = sent.map(|(sent_ms, heard_ms)| Packet { sent_ms, heard_ms, owed: true });
        let kept = Wait { ms: 2981, ended: true, begins: true };
        assert_eq!(waits(&packets, &[(0, 3060)])[2], Some(kept), "{second:?}");
    }
}
