//! The remote target one agent holds on one dialog, advanced message by
//! message: RFC 3261 §12.1.1, §12.1.2, §12.2.1.2 and §12.2.2, as RFC 6141 §4.6
//! and §4.7 settle when a target refresh takes effect.

use sip_message::sniff;

use crate::wire::{Kind, Msg};

use super::message_facts::reproduces;
use super::reading::Dialog;

/// A dialog-creating INVITE or a target refresh the agent took: the Contact
/// URI the response it sends makes the remote target, `None` where this
/// vantage carried no header block.
#[derive(Debug, Clone)]
pub(super) struct PendingTarget {
    pub(super) cseq: u32,
    pub(super) method: String,
    pub(super) uri: Option<String>,
    /// The request is a dialog-creating INVITE, whose tagged provisional fixes
    /// a target none fixed yet (§12.1.1); a refresh's never does (RFC 6141).
    pub(super) establishing: bool,
}

impl PendingTarget {
    /// `msg` is the request itself, a copy of it, or a response to it.
    fn names(&self, msg: &Msg) -> bool {
        self.cseq == msg.cseq && self.method.eq_ignore_ascii_case(&msg.cseq_method)
    }
}

impl Dialog {
    /// The dialog is still early at this agent: as UAC it took no 2xx to the
    /// INVITE, as UAS it sent none.
    pub(super) fn early(&self) -> bool {
        if self.is_uac {
            self.invite_2xx_taken.is_empty()
        } else {
            !self.sent_invite_2xx
        }
    }

    /// `request_uri` reproduces a URI the agent may address: the remote
    /// target, a Contact a later copy of its 2xx named, or the Contact of a
    /// request it took and has not settled.
    pub(super) fn names_target(&self, request_uri: &str) -> bool {
        let named = |uri: &str| reproduces(request_uri, uri);
        self.remote_target.as_deref().is_some_and(named)
            || self.alternate_targets.iter().any(|uri| named(uri))
            || self.pending_targets.iter().filter_map(|p| p.uri.as_deref()).any(named)
    }

    /// Advance the remote target by one message the agent sent or took.
    ///
    /// The UAS's target is the Contact of the INVITE it answers with a
    /// dialog-creating response (§12.1.1), the UAC's that of the
    /// dialog-creating response it takes (§12.1.2), the first 2xx to an
    /// INVITE deciding and a later copy changing nothing (§13.2.2.4). A
    /// target refresh the agent took moves the target once it sends a
    /// reliable provisional, a 2xx, or a request to the refresh's Contact, and
    /// never on an error (RFC 6141 §4.6); a refresh it sent moves it on the
    /// reliable provisional or 2xx it takes (§4.7, §12.2.1.2). An ACK the
    /// agent sends for an INVITE whose final this vantage never carried shows
    /// a transaction it missed, whose 2xx may have moved the target: the
    /// target is unknown from there.
    pub(super) fn advance_target(&mut self, msg: &Msg, sent: bool, establishing: bool) {
        let contact = || msg.head.as_deref().map(|h| sniff::name_addr_uri(h, "Contact"));
        let reliable = || msg.head.as_deref().and_then(sniff::rseq_of).is_some();
        let tagged = msg.to_tag.as_deref().is_some_and(|t| !t.is_empty());
        let invite = msg.cseq_method.eq_ignore_ascii_case("INVITE");
        let refresh = msg.cseq_method.eq_ignore_ascii_case("UPDATE") || (invite && tagged);
        match (&msg.kind, sent) {
            (Kind::Request { .. }, true) => {
                let ack = msg.cseq_method.eq_ignore_ascii_case("ACK");
                if ack && !self.invite_finals_taken.contains(&msg.cseq) {
                    self.replace_target(None);
                } else {
                    self.adopt_addressed_refresh(msg);
                }
            }
            (Kind::Request { .. }, false) => {
                if !(establishing || refresh) || msg.repeat {
                    return;
                }
                let uri = match contact() {
                    Some(None) if !establishing => return,
                    read => read.flatten(),
                };
                self.pending_targets.retain(|p| !p.names(msg));
                self.pending_targets.push(PendingTarget {
                    cseq: msg.cseq,
                    method: msg.cseq_method.clone(),
                    uri,
                    establishing,
                });
            }
            (Kind::Response { status }, true) => {
                if (200..300).contains(status) && invite {
                    self.sent_invite_2xx = true;
                }
                let Some(at) = self.pending_targets.iter().position(|p| p.names(msg)) else {
                    return;
                };
                match *status {
                    101..=199 if tagged && reliable() => {
                        let settled = self.pending_targets.remove(at);
                        self.replace_target(settled.uri);
                    }
                    101..=199
                        if tagged
                            && self.pending_targets[at].establishing
                            && self.remote_target.is_none() =>
                    {
                        self.remote_target = self.pending_targets[at].uri.clone();
                    }
                    200..=299 => {
                        let settled = self.pending_targets.remove(at);
                        self.replace_target(settled.uri);
                    }
                    300.. => {
                        self.pending_targets.remove(at);
                    }
                    _ => {}
                }
            }
            (Kind::Response { status }, false) => {
                if tagged && invite && *status >= 200 {
                    self.invite_finals_taken.insert(msg.cseq);
                }
                if !tagged || msg.repeat {
                    return;
                }
                let ok = (200..300).contains(status);
                if ok && invite && !self.invite_2xx_taken.insert(msg.cseq) {
                    self.note_alternate(contact().flatten());
                    return;
                }
                let first_provisional = self.invite_2xx_taken.is_empty()
                    && self.remote_target.is_none()
                    && (101..200).contains(status);
                let moves = refresh && (ok || ((101..200).contains(status) && reliable()));
                if !(moves || (invite && first_provisional)) {
                    return;
                }
                match contact() {
                    Some(None) if !(invite && (ok || first_provisional)) => {}
                    read => self.replace_target(read.flatten()),
                }
            }
        }
    }

    fn replace_target(&mut self, uri: Option<String>) {
        self.remote_target = uri;
        self.alternate_targets.clear();
    }

    /// A later copy of the 2xx that fixed the target named `uri`.
    fn note_alternate(&mut self, uri: Option<String>) {
        let Some(uri) = uri else { return };
        if self.remote_target.as_deref() != Some(uri.as_str())
            && !self.alternate_targets.contains(&uri)
        {
            self.alternate_targets.push(uri);
        }
    }

    /// A request the agent sends to the Contact of a request it took and has
    /// not settled makes that Contact the target (RFC 6141 §4.6).
    fn adopt_addressed_refresh(&mut self, msg: &Msg) {
        let Some(request_uri) = msg.head.as_deref().and_then(sniff::request_uri) else { return };
        if self.remote_target.as_deref().is_some_and(|t| reproduces(&request_uri, t)) {
            return;
        }
        let addressed = self
            .pending_targets
            .iter()
            .position(|p| p.uri.as_deref().is_some_and(|u| reproduces(&request_uri, u)));
        if let Some(at) = addressed {
            let settled = self.pending_targets.remove(at);
            self.replace_target(settled.uri);
        }
    }
}
