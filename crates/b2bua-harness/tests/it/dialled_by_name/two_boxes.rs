//! A peer with two boxes under one name: a leg is with the one that wrote on it last,
//! though the other connected later.

use sip_net::stream::ByteStream;

use super::*;

const OTHER_BOX: &str = "198.51.100.7:49300";

/// The phone system's second box connects.
async fn other_box(s: &Scene) -> Caller {
    let (from, node) = (OTHER_BOX.parse().unwrap(), NODE.parse().unwrap());
    s.h.name_connection("pbx-2", from);
    let stream: ByteStream = s.net.streams().connect(from, node).await.expect("connects");
    s.h.advance(Duration::from_millis(200)).await;
    Caller(stream)
}

async fn alice_calls(s: &Scene) -> scenario_harness::ClientInvite {
    let to_node = s.h.agent("node", "192.0.2.20:5060").await;
    let node = NODE.parse().unwrap();
    s.alice.invite(&to_node).with_sdp(OFFER_SDP).through(node).send().await
}

#[tokio::test(start_paused = true)]
async fn the_box_that_rings_hears_the_cancel() {
    let mut s = Scene::new("two-boxes-cancel", &[PBX_NAME], |_| {}).await;
    let mut call = alice_calls(&s).await;
    let invite = s.pbx.heard().await.remove(0);
    let contact = "Contact: <sip:pbx@pbx.example.com>\r\nContent-Length";
    let ringing = answer(&invite, "180 Ringing").replace("Content-Length", contact);
    s.pbx.write(&ringing).await;
    call.expect(180).await;
    let mut other = other_box(&s).await;

    let mut cancelled = call.cancel().await;
    cancelled.expect(200).await;
    serves(&mut s.pbx, "CANCEL").await;
    s.pbx.write(&answer(&invite, "487 Request Terminated")).await;
    serves(&mut s.pbx, "ACK").await;
    call.expect(487).await;
    assert_eq!(other.heard().await, Vec::<String>::new());
    drop(other);
    s.finish().await;
}

/// The phone system's second box writes on the dialog `invite` opened.
fn options_of_other_box(invite: &str) -> String {
    let contact = header(invite, "Contact");
    let target = contact.trim_start_matches('<').split('>').next().unwrap();
    format!(
        "OPTIONS {target} SIP/2.0\r\nVia: SIP/2.0/TCP {OTHER_BOX};branch=z9hG4bK-moved\r\n\
         Max-Forwards: 70\r\nFrom: {};tag=pbx\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: 7 OPTIONS\r\n\
         Content-Length: 0\r\n\r\n",
        header(invite, "To"),
        header(invite, "From"),
        header(invite, "Call-ID"),
    )
}

/// The box that answered hears what follows; once the other writes on the dialog, that
/// one does. Its Contact, a name or an address of its own network, says neither.
#[tokio::test(start_paused = true)]
async fn a_dialog_follows_the_box_that_wrote_on_it_last() {
    let cases = [
        ("name", "pbx.example.com", false),
        ("name-moved", "pbx.example.com", true),
        ("private", "10.9.9.9:5060", false),
        ("private-moved", "10.9.9.9:5060", true),
    ];
    for (name, contact, is_moved) in cases {
        let mut s = Scene::new(&format!("two-boxes-dialog-{name}"), &[PBX_NAME], |_| {}).await;
        let mut call = alice_calls(&s).await;
        let invite = s.pbx.heard().await.remove(0);
        let mut other = other_box(&s).await;
        s.pbx.write(&answer(&invite, "200 OK").replace("pbx.example.com", contact)).await;
        call.expect(200).await;
        let mut hers = call.ack().await;
        serves(&mut s.pbx, "ACK").await;
        if is_moved {
            other.write(&options_of_other_box(&invite)).await;
            s.alice.receive("OPTIONS").await.respond(200, "OK").await;
            other.answered(200, "OPTIONS").await;
        }
        let mut bye = hers.bye().await;
        let (on_it, off_it) = match is_moved {
            true => (&mut other, &mut s.pbx),
            false => (&mut s.pbx, &mut other),
        };
        serves(on_it, "BYE").await;
        assert_eq!(off_it.heard().await, Vec::<String>::new(), "{name}");
        bye.expect(200).await;
        drop(other);
        s.finish().await;
    }
}
