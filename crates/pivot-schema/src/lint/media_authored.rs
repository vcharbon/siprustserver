//! What an authored case states of its media (§12.2): every socket it names
//! is declared, every numbering gone on in is an earlier stream's, and a
//! captured case states none of it.

use std::collections::{BTreeMap, BTreeSet};

use crate::body::Body;
use crate::lint::{at, Index, Report};
use crate::media::{CaseMedia, MediaStream, StreamPlay, OWN_SOCKET};
use crate::placement::Side;

/// Each leg's declared sockets, by name, and whether each is a stranger's.
type Sockets<'a> = BTreeMap<&'a str, BTreeMap<&'a str, bool>>;

pub(super) fn check(index: &Index<'_>, report: &mut Report) {
    let sockets = index.pivot.media.as_ref().map(|m| legs(index, m, report)).unwrap_or_default();
    bodies(index, &sockets, report);
    let Some(media) = &index.pivot.media else { return };
    for (at, stream) in media.streams.iter().enumerate() {
        let path = format!("media.streams[{at}]");
        if let Some(play) = &stream.play {
            let earlier = media.streams.get(..at).unwrap_or_default();
            streamed(&path, stream, play, earlier, &sockets, report);
        }
        let authored = stream.play.is_some()
            || stream.telephone_events.iter().any(|event| event.digit.is_some());
        if index.is_capture() && authored {
            refuse_captured(&path, report);
        }
    }
}

fn refuse_captured(path: &str, report: &mut Report) {
    report.error(
        "media/authored-only",
        path,
        "a captured case states how its media is played or heard, which no capture shows",
        "drop it, or author the case",
    );
}

/// The sockets of `media`'s legs, each entry checked.
fn legs<'a>(index: &Index<'_>, media: &'a CaseMedia, report: &mut Report) -> Sockets<'a> {
    let mut sockets = Sockets::new();
    let mut stated = BTreeSet::new();
    for (at, leg) in media.legs.iter().enumerate() {
        let path = format!("media.legs[{at}]");
        if index.is_capture() {
            refuse_captured(&path, report);
        }
        if !index.legs.contains(leg.leg.as_str()) {
            report.error(
                "media/leg-unknown",
                &path,
                format!("`leg` names {:?}, which is not declared", leg.leg),
                "name a leg of the document",
            );
        }
        if !stated.insert(leg.leg.as_str()) {
            report.error(
                "media/leg-twice",
                &path,
                format!("leg {:?} has an entry already", leg.leg),
                "state a leg's media in one entry",
            );
        }
        let named = sockets.entry(leg.leg.as_str()).or_default();
        for socket in &leg.sockets {
            let taken = named.insert(socket.name.as_str(), socket.stranger).is_some();
            if taken || socket.name == OWN_SOCKET {
                report.error(
                    "media/socket-twice",
                    &path,
                    format!("leg {:?} has another socket named {:?}", leg.leg, socket.name),
                    "give each socket of a leg its own name, `own` being the leg's own socket's",
                );
            }
        }
    }
    sockets
}

/// Every description that names a socket names one of its leg's, no
/// stranger's.
fn bodies(index: &Index<'_>, sockets: &Sockets<'_>, report: &mut Report) {
    for (_, step) in index.all_steps() {
        let Some(Body::Resource(body)) = &step.msg.body else { continue };
        let Some(name) = body.socket.as_deref() else { continue };
        match sockets.get(step.leg.as_str()).and_then(|named| named.get(name)) {
            None => unknown_socket(&at("flow", &step.id), &step.leg, name, report),
            Some(true) => report.error(
                "media/stranger-stated",
                at("flow", &step.id),
                format!("a description states {name:?}, a stranger's socket"),
                "state a socket of the party's own",
            ),
            Some(false) => {}
        }
    }
}

fn unknown_socket(path: &str, leg: &str, name: &str, report: &mut Report) {
    report.error(
        "media/socket-unknown",
        path,
        format!("leg {leg:?} has no socket named {name:?}"),
        "declare it in `media.legs[].sockets`",
    );
}

fn streamed(
    path: &str,
    stream: &MediaStream,
    play: &StreamPlay,
    earlier: &[MediaStream],
    sockets: &Sockets<'_>,
    report: &mut Report,
) {
    if stream.sender == Side::Sut {
        report.error(
            "media/play-of-the-system",
            path,
            "`play` on a stream the system sends",
            "state it on a stream a party sends (`sender: peer`)",
        );
    }
    let declared =
        |leg: &str, name: &str| sockets.get(leg).is_some_and(|named| named.contains_key(name));
    if let Some(name) = play.socket.as_deref().filter(|name| !declared(&stream.leg, name)) {
        unknown_socket(path, &stream.leg, name, report);
    }
    if let Some(on) = play.expect.as_ref().and_then(|expect| expect.on.as_deref()) {
        let heard_there =
            sockets.iter().any(|(leg, named)| *leg != stream.leg && named.contains_key(on));
        if !heard_there && on != OWN_SOCKET {
            report.error(
                "media/socket-unknown",
                path,
                format!("no leg across from {:?} has a socket named {on:?}", stream.leg),
                "declare it in `media.legs[].sockets` of the leg that hears the stream",
            );
        }
    }
    let goes_on = |before: &MediaStream| {
        before.leg == stream.leg && before.ssrc == stream.ssrc && before.sender == Side::Peer
    };
    if play.continues.is_some() && !earlier.iter().any(goes_on) {
        report.error(
            "media/continues-nothing",
            path,
            format!("no earlier stream of leg {:?} carries ssrc {}", stream.leg, stream.ssrc),
            "order the stream it goes on from before it, under the same `ssrc`",
        );
    }
}
