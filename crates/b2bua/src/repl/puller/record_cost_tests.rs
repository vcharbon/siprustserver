//! What one record costs the stream it comes on: a call's write is taken in
//! the time its bytes are moved, not read, so a large one holds off no write
//! of the calls behind it.

use repl_net::frame::Op;

use super::tests::backup_puller;
use super::*;
use crate::store::envelope::placed_body;

/// The instructions a primary's next write of an answered call with `legs`
/// takes, and the bytes of its body.
fn write_of(legs: usize) -> (u64, usize) {
    let mut call = crate::router::test_support::answered("w0", "w1", "large");
    call.b_legs = vec![call.a_leg.clone(); legs];
    let body: Arc<[u8]> = placed_body(&call).unwrap().into();
    let ceilings = crate::capacity::BackupCeilings { calls: None, rss_bytes: None };
    let (puller, ..) = backup_puller(ceilings);
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let mut gen = 0;
    let mut write = || {
        gen += 1;
        let (partition, forward) = (Partition::Bak, ApplyMode::Forward);
        let (body, stated) = (Some(body.clone()), DeleteStated::default());
        let applied = puller.apply_to_store(
            Op::Put,
            partition,
            &call.call_ref,
            gen,
            0,
            0,
            0,
            &[],
            body,
            stated,
            None,
            forward,
        );
        assert_eq!(runtime.block_on(applied), ApplyOutcome::Applied);
    };
    write();
    let cost = insn_counter::least_of_three(write).expect("a user-space instruction counter");
    (cost, body.len())
}

#[test]
fn a_larger_record_takes_the_stream_no_longer_than_its_bytes_do() {
    let ((few, small), (many, large)) = (write_of(100), write_of(400));
    let (more, longer) = (many.saturating_sub(few), (large - small) as u64);
    assert!(more <= longer, "{more} more instructions for {longer} more bytes");
}
