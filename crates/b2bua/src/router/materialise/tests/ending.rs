//! An ending body this node takes back: served while it owes a party a message
//! no turn composed, discharged off the wire otherwise.

use call::{Behind, Queued, QueuedRequest};

use super::*;

/// Makes an ending call owe a message.
type Owe<'a> = &'a dyn Fn(&mut Call);

/// A reclaimed ending body that owes a party a message no turn composed is
/// served until it leaves: its caller's final (ADR-0022), a BYE queued on a
/// dialog, whatever it waits behind, or that of a caller dialog held possibly
/// confirmed (RFC 3261 §15).
#[tokio::test(start_paused = true)]
async fn a_reclaimed_ending_body_that_owes_a_message_is_served() {
    let bye = || QueuedRequest::Bye {
        reason: None,
        headers: Vec::new(),
        body: Vec::new(),
        content_type: None,
        max_forwards: None,
        from_leg: None,
    };
    let answered = |call: &mut Call| {
        *call.a_leg.invite_final_sent_mut() = Some(200);
        call::testkit::stage_leg(&mut call.a_leg, LegState::Confirmed);
    };
    let queued = |call: &mut Call, behind: Behind| {
        answered(call);
        let id = call.a_leg.dialogs.confirmed().map(call::Dialog::id).expect("her dialog");
        call::helpers::update_dialog(call, "a", &id, |d| {
            d.queued.push(Queued { behind, request: bye() });
        });
    };
    let held = |call: &mut Call| {
        answered(call);
        call.timers.push(TimerEntry {
            key: TimerKey::call(TimerType::PossiblyConfirmed { tag: "held".into() }),
            generation: 2,
            fire_at: 60_000,
        });
    };
    let owing: [(&str, Owe<'_>); 4] = [
        ("cid-unanswered", &|_| {}),
        ("cid-behind-her-ack", &|call| queued(call, Behind::AnswerAck)),
        ("cid-behind-a-notify", &|call| queued(call, Behind::OwnNotify)),
        ("cid-held", &held),
    ];
    for (cid, owe) in owing {
        let n = node("w1").await;
        let ctx = n.core.router_ctx();
        let mut ending = call_in("w1", "w0", cid, CallModelState::Terminating, &n.clock);
        owe(&mut ending);
        put(&n.store, PRI, "w1", &ending).await;
        let _guard = ctx.state.lock(&ending.call_ref).await;
        let taken = materialise(ctx, &ending.call_ref, Origin::Reclaim).await;
        assert!(matches!(taken, Materialised::Served { .. }), "{cid} is served");
        assert!(n.cdr.snapshot().is_empty(), "{cid} is not over");
    }
}

/// A reclaimed ending body still owing answers — a request a service held on
/// the caller's dialog, a request relayed toward her — is discharged with
/// nothing on the wire: it sends only what this worker composed and may not have
/// sent (ADR-0022 X5), and no turn composed an answer to either.
#[tokio::test(start_paused = true)]
async fn a_reclaimed_ending_body_owing_answers_is_discharged_off_the_wire() {
    let net = SimulatedSignalingNetwork::new(1);
    let n = node_on(&net, "w1", |_| {}, Vec::new()).await;
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
    let ctx = n.core.router_ctx();
    let mut ending = call_in("w1", "w0", "cid-owing", CallModelState::Terminating, &n.clock);
    *ending.a_leg.invite_final_sent_mut() = Some(200);
    call::testkit::stage_leg(&mut ending.a_leg, LegState::Confirmed);
    let dialog = ending.a_leg.dialogs.confirmed().map(call::Dialog::id).expect("her dialog");
    ending.a_leg.own_tag = Some(dialog.our_tag.clone());
    // Each record rebuilds the answer its sender is owed, toward the caller.
    let received = RequestRecord {
        source_vias: vec![format!("SIP/2.0/UDP {};branch=z9hG4bK-owed", src())],
        source_call_id: ending.a_leg.call_id.clone(),
        source_from: "<sip:alice@example.com>;tag=alicetag".into(),
        source_to: format!("<sip:bob@example.com>;tag={}", dialog.our_tag),
        ..RequestRecord::relayed("INFO", 0, 2)
    };
    let held = RequestRecord { origin: RequestOrigin::Held, ..received.clone() };
    let relayed = RequestRecord { outbound_cseq: 3, inbound_cseq: 7, ..received };
    call::helpers::add_record(&mut ending, "a", &dialog, held);
    call::helpers::add_record(&mut ending, "a", &dialog, relayed);
    let r = ending.call_ref.clone();
    put(&n.store, PRI, "w1", &ending).await;

    let _guard = ctx.state.lock(&r).await;
    assert!(matches!(
        materialise(ctx, &r, Origin::Reclaim).await,
        Materialised::Refused(Reason::Terminated)
    ));
    let mut heard = Vec::new();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(200);
    while let Ok(Some(p)) = tokio::time::timeout_at(deadline, caller.recv()).await {
        heard.push(String::from_utf8_lossy(&p.raw).lines().next().unwrap_or_default().to_string());
    }
    assert!(heard.is_empty(), "nothing on the wire: {heard:?}");
    assert!(ctx.state.peek(&r).is_none(), "the discharged body is not live");
    assert_eq!(n.cdr.snapshot().len(), 1, "the ending body is billed once");
}
