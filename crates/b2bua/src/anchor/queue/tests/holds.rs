//! The order a secured side's statements leave in, and a name held while a
//! side's keys are renewed.

use super::*;
use crate::anchor::FarSecurity;

/// [`far`], the side secured and closed.
fn closed(name: &str, side: AnchorSideId, port: u16) -> AnchorCommand {
    let AnchorCommand::Far(far) = far(name, side, port) else { unreachable!("a far address") };
    AnchorCommand::Far(far.with_security(FarSecurity::Secured(None)))
}

/// A secured callee side stated first leaves first, though its send fails
/// once; stated behind the caller's, it leaves behind it.
#[tokio::test(start_paused = true)]
async fn a_secured_side_stated_first_leaves_first() {
    let (caller, callee) = (AnchorSideId::Caller, AnchorSideId::Callee);
    let first = closed("a", callee, 5004);
    for (stated, sent) in [
        ([first.clone(), far("a", caller, 49170)], vec![first.clone(), first.clone()]),
        ([far("a", caller, 49170), first.clone()], vec![far("a", caller, 49170); 2]),
    ] {
        let port = Arc::new(Scripted::default());
        port.failing.store(1, Ordering::SeqCst);
        let queue = idle(&port, RelayBounds::default());
        stated.iter().for_each(|command| queue.push(command.clone()));
        start(&queue);
        advance_settled(BACKOFF_INITIAL * 4).await;
        let last = stated[1].clone();
        assert_eq!(port.sent(), [sent, vec![last]].concat());
    }
}

/// A name held keeps its release and sends nothing until it is let go; a
/// statement whose send fails meanwhile is not queued again.
#[tokio::test(start_paused = true)]
async fn a_name_held_sends_nothing_until_it_is_let_go() {
    let port = Arc::new(Scripted::gated());
    port.failing.store(1, Ordering::SeqCst);
    let queue = idle(&port, RelayBounds::default());
    start(&queue);
    let first = far("a", AnchorSideId::Caller, 49170);
    queue.push(first.clone());
    settle().await;
    let hold = queue.hold("a");
    queue.push(release("a"));
    port.let_go(1);
    hold.quiet().await;
    queue.push(far("b", AnchorSideId::Caller, 49180));
    port.let_go(2);
    advance_settled(BACKOFF_INITIAL * 4).await;
    assert_eq!(port.sent(), [first.clone(), far("b", AnchorSideId::Caller, 49180)]);
    drop(hold);
    advance_settled(BACKOFF_INITIAL).await;
    assert_eq!(port.sent().last(), Some(&release("a")));
    assert_eq!(queue.commands(), 0);
}
