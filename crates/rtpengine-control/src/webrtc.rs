//! A session of one WebRTC side and one plain RTP side, the WebRTC side in
//! either place of the session, by the sequences [`rtpengine_ng::webrtc`]
//! states.
//!
//! What a host writes to the WebRTC party comes from this session alone, and
//! in one order, so that the party cannot start DTLS before the relay knows its
//! certificate: the relay fails for good a handshake that comes first. The
//! answer to an offer is an [`Answering`], which
//! [`WebrtcSession::party_offered`] gives once the relay took the party's
//! description. An offer to the session's first party states no candidate:
//! [`WebrtcSession::party_answered`] gives the candidates once the relay took
//! its answer, and the host carries them to the party, which trickles
//! (RFC 8838). A later offer is for the party already stated: one that takes
//! its place offers.
//!
//! A later description of the party with the credentials it had changes its
//! direction. New ones in an offer are an ICE restart (RFC 8839 §4.4.1.1.1);
//! with another fingerprint or `tls-id`, another party takes the side, on a new
//! DTLS association (RFC 8842 §5.5). The plain side's port stays through both.
//!
//! The relay forwards each packet under the payload number it came by: both
//! parties are to use the same one for a format, telephone events among them.
//!
//! What the relay grants is held to: the port and the certificate of the WebRTC
//! side for the session's life, its ICE credentials but for a restart, and the
//! port of the plain side. A reply that describes another
//! ([`SessionError::Changed`]) leaves a session good for its release alone.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use rtpengine_ng::bencode::Dict;
use rtpengine_ng::description::of_stream;
use rtpengine_ng::reply::{
    self, granted_port, Outcome, ReplyError, Statistics, NOT_FOUND, UNKNOWN_CALL,
};
use rtpengine_ng::webrtc::{flowing, granted, of_nobody, of_party, Granted, Kind, Party};
use rtpengine_ng::{secured, Direction, Learning, Profile, Request, Side, Slot, Stream};
use sip_message::sdp_webrtc::{
    write_answer, write_offer, Candidate, Described, DtlsRole, Fingerprint, Format, IceCredentials,
    Setup, Transport, WebrtcStream,
};
use sip_message::SdpDirection;

use crate::channel::{NoReply, Patience};
use crate::control::{released_frame, Control};

/// What a session is opened with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opening {
    /// Its name on the relay, no other session's before or after: an `offer`
    /// of a name the relay holds is applied to the session held.
    pub session: String,
    /// The place of the WebRTC side.
    pub webrtc: Side,
    /// The relay interfaces of the caller side then the callee side; `None`:
    /// its default one for both.
    pub interfaces: Option<[String; 2]>,
    /// The media address of the plain side's interface.
    pub plain: IpAddr,
    /// The identity of the session in the origin lines the WebRTC party is
    /// given, drawn at random and under 2^63 (RFC 8829 §5.2.1).
    pub origin: u64,
}

/// Why a session's command was not done.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SessionError {
    /// The command may be given again: an equal one is its retry.
    #[error(transparent)]
    Unanswered(#[from] NoReply),
    /// The relay holds the session no more.
    #[error("rtpengine holds the session no more")]
    Gone,
    /// The relay refused the command; its reason.
    #[error("rtpengine refused: {0}")]
    Refused(String),
    #[error("rtpengine reply unreadable: {0}")]
    Unreadable(String),
    /// What the relay granted is not what it granted before.
    #[error("rtpengine changed {0}")]
    Changed(&'static str),
    /// The party's description is not served; nothing was sent of it.
    #[error("the WebRTC party's description is not served: {0}")]
    Unserved(Unserved),
    /// An ICE restart of the party is not finished: its offer is to be given
    /// again first.
    #[error("an ICE restart of the WebRTC party is not finished")]
    Restarting,
}

/// A party's description this session does not serve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unserved {
    /// A lite agent, which checks nothing of its own.
    #[error("a lite ICE agent")]
    Lite,
    /// New ICE credentials in an answer to an offer that asked for none.
    #[error("new ICE credentials in an answer")]
    RestartInAnswer,
    /// Another certificate, `tls-id` or DTLS role under the ICE credentials it
    /// had (RFC 8842 §6).
    #[error("a new DTLS association without new ICE credentials")]
    AssociationWithoutRestart,
}

/// How a session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    /// The relay released it; what it carried, where its reply states it.
    Released(Option<Statistics>),
    /// The relay held no session of that name.
    NotHeld,
}

/// The WebRTC party as last stated, or as its statement awaits an answer.
#[derive(Debug, Clone)]
struct Told {
    ice: IceCredentials,
    fingerprint: Fingerprint,
    /// The `tls-id` it states, if it does.
    own_tls_id: Option<String>,
    role: DtlsRole,
    direction: Direction,
    /// The number of its DTLS association in the session.
    association: u32,
}

/// What of a party's statement the relay did not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Awaiting {
    Nothing,
    Statement,
    Restart,
}

/// A session of one WebRTC side and one plain RTP side.
pub struct WebrtcSession {
    control: Arc<Control>,
    name: String,
    webrtc: Side,
    /// What the relay granted the WebRTC side: its credentials the last read,
    /// its `tls-id` the opening's.
    granted: Granted,
    plain_at: SocketAddr,
    party: Option<Told>,
    /// Whether the relay's grant was read again once a party was stated.
    is_confirmed: bool,
    awaiting: Awaiting,
    plain: Option<(Stream, Learning)>,
    changed: Option<&'static str>,
    mid: String,
    origin: u64,
    version: u64,
}

/// The one answer to an offer of the WebRTC party the relay took.
#[derive(Debug)]
#[must_use = "the WebRTC party awaits its answer"]
pub struct Answering {
    transport: Transport,
    offer: WebrtcStream,
    role: DtlsRole,
    origin: u64,
    version: u64,
}

impl Answering {
    /// The answer's description: of `formats`, the offer's own, and of
    /// `direction`, which answers the offer's.
    pub fn write(self, formats: &[Format], direction: SdpDirection) -> Vec<u8> {
        let Self { transport, offer, role, origin, version } = self;
        let transport = &transport;
        let described = Described { transport, formats, direction, session: origin, version };
        write_answer(&described, &offer, role)
    }
}

/// An offer to the WebRTC party.
#[derive(Debug)]
pub struct Offering {
    transport: Transport,
    mid: String,
    origin: u64,
    version: u64,
}

impl Offering {
    /// The offer's `mid`, which its answer is judged by and the candidates that
    /// follow it are of.
    pub fn mid(&self) -> &str {
        &self.mid
    }

    /// The offer's description.
    pub fn write(&self, formats: &[Format], direction: SdpDirection) -> Vec<u8> {
        let Self { transport, mid, origin, version } = self;
        let (session, version) = (*origin, *version);
        write_offer(&Described { transport, formats, direction, session, version }, mid)
    }
}

impl WebrtcSession {
    /// The session `opening` states, opened with no party known. Where it
    /// fails, the relay is asked to let the session go. Dropped before it
    /// answers, it may leave one on the relay until the relay's own timeouts.
    pub async fn open(control: Arc<Control>, opening: Opening) -> Result<Self, SessionError> {
        let name = opening.session.as_str();
        let opened = Self::opened(&control, &opening).await;
        let (granted, port) = match opened {
            Ok(opened) => opened,
            Err(error) => {
                let _ = control.exchange(&Request::delete(name), Patience::Bounded).await;
                return Err(error);
            }
        };
        Ok(Self {
            control,
            webrtc: opening.webrtc,
            granted,
            plain_at: SocketAddr::new(opening.plain, port),
            party: None,
            is_confirmed: false,
            awaiting: Awaiting::Nothing,
            plain: None,
            changed: None,
            mid: "0".to_owned(),
            origin: opening.origin,
            version: 0,
            name: opening.session,
        })
    }

    /// What the relay grants the WebRTC side, and the plain side's port.
    async fn opened(control: &Control, opening: &Opening) -> Result<(Granted, u16), SessionError> {
        let Opening { session, webrtc, interfaces, .. } = opening;
        let interfaces = interfaces.as_ref().map(|names| names.each_ref().map(String::as_str));
        let [caller, callee] = [Side::Caller, Side::Callee].map(|side| match side == *webrtc {
            true => of_nobody(),
            false => nobody_plain(),
        });
        let first = Request::offer(session, &caller, interfaces, true);
        let second = Request::offer_within(session, Side::Callee, &callee, true);
        let ask = |request: Request, toward: Side| {
            let request = request.facing(kind(toward, *webrtc));
            async move { control.exchange(&request, Patience::Bounded).await }
        };
        let to_callee = ask(first, Side::Callee).await?;
        read(&to_callee, |_| Ok(()))?;
        let to_caller = ask(second, Side::Caller).await?;
        let (to_webrtc, to_plain) = match webrtc {
            Side::Caller => (&to_caller, &to_callee),
            Side::Callee => (&to_callee, &to_caller),
        };
        Ok((read(to_webrtc, granted)?, read(to_plain, granted_port)?))
    }

    /// The session's name on the relay.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Where the relay receives the plain party's RTP, its RTCP at the port
    /// above.
    pub fn plain_at(&self) -> SocketAddr {
        self.plain_at
    }

    /// The WebRTC party offers `offer`: the relay is told of it, and the
    /// answer is given once it took it. An offer given again, unanswered
    /// before, is its retry.
    pub async fn party_offered(&mut self, offer: &WebrtcStream) -> Result<Answering, SessionError> {
        self.sound()?;
        let told = self.judged(offer)?;
        let role = told.role.other();
        let is_restart = match &self.party {
            None => false,
            Some(party) => party.ice != told.ice || self.awaiting == Awaiting::Restart,
        };
        if is_restart {
            self.restart(told).await?;
        } else {
            self.state_party(told).await?;
        }
        if let Some(mid) = &offer.mid {
            self.mid.clone_from(mid);
        }
        let (origin, version) = (self.origin, self.next_version());
        Ok(Answering { transport: self.transport(), offer: offer.clone(), role, origin, version })
    }

    /// An offer to the WebRTC party, of the ICE credentials and the DTLS
    /// association the side has; of its candidates too once the relay was told
    /// of a party, for whom alone the offer then is: another would start DTLS
    /// on a certificate the relay does not know, its answer refused
    /// ([`Unserved::RestartInAnswer`]), and is to offer. The answer goes to
    /// [`party_answered`](Self::party_answered).
    pub fn offering(&mut self) -> Result<Offering, SessionError> {
        self.sound()?;
        if self.awaiting == Awaiting::Restart {
            return Err(SessionError::Restarting);
        }
        let (origin, version) = (self.origin, self.next_version());
        let mut transport = self.transport();
        if !self.is_confirmed {
            transport.candidates.clear();
        }
        Ok(Offering { transport, mid: self.mid.clone(), origin, version })
    }

    /// The WebRTC party answers `answer` to an offer of this session: the
    /// relay is told of it. The side's candidates are given, for the party whose
    /// offer stated none; to another they say nothing new.
    pub async fn party_answered(
        &mut self,
        answer: &WebrtcStream,
    ) -> Result<Vec<Candidate>, SessionError> {
        self.sound()?;
        if self.awaiting == Awaiting::Restart {
            return Err(SessionError::Restarting);
        }
        if self.party.as_ref().is_some_and(|party| party.ice != answer.ice) {
            return Err(SessionError::Unserved(Unserved::RestartInAnswer));
        }
        let told = self.judged(answer)?;
        self.state_party(told).await?;
        Ok(self.granted.candidates.clone())
    }

    /// The plain party receives at `stream`, the relay learning its source as
    /// `learning` says; stated again for a hold, a resume or a new address.
    pub async fn state_plain(
        &mut self,
        stream: Stream,
        learning: Learning,
    ) -> Result<(), SessionError> {
        self.sound()?;
        if self.awaiting == Awaiting::Restart {
            return Err(SessionError::Restarting);
        }
        self.plain = Some((stream, learning));
        self.confirm().await
    }

    /// What the session carried so far.
    pub async fn query(&self) -> Result<Statistics, SessionError> {
        let raw = self.control.exchange(&Request::query(&self.name), Patience::Bounded).await?;
        read(&raw, reply::statistics)
    }

    /// The release of the session, whatever state it is in. Unanswered, it may
    /// be asked again.
    pub async fn release(&mut self) -> Result<Ended, SessionError> {
        let request = Request::delete(&self.name);
        let raw = self.control.command(&self.name, Slot::Release, &request).await?;
        let frame = released_frame(&raw).map_err(unreadable)?;
        let body = &frame.body;
        let ended = match reply::outcome(body).map_err(unreadable)? {
            Outcome::Ok { warning: Some(NOT_FOUND) } if !reply::has_statistics(body) => {
                Ended::NotHeld
            }
            Outcome::Ok { .. } if !reply::has_statistics(body) => Ended::Released(None),
            Outcome::Ok { .. } if reply::statistics_passed(body) => Ended::Released(None),
            Outcome::Ok { .. } => {
                Ended::Released(Some(reply::statistics(body).map_err(unreadable)?))
            }
            other => return Err(refusal(other)),
        };
        self.control.forget(&self.name);
        Ok(ended)
    }

    /// `stream` against what the relay was told of the party before.
    fn judged(&self, stream: &WebrtcStream) -> Result<Told, SessionError> {
        if stream.lite {
            return Err(SessionError::Unserved(Unserved::Lite));
        }
        let stated = Told {
            ice: stream.ice.clone(),
            fingerprint: stream.fingerprint.clone(),
            own_tls_id: stream.tls_id.clone(),
            role: stream.role(),
            direction: flowing(stream.direction),
            association: 1,
        };
        let Some(before) = &self.party else { return Ok(stated) };
        let is_open = stream.setup == Setup::ActPass;
        let is_renamed = before.own_tls_id.as_ref().zip(stream.tls_id.as_ref());
        let is_same = before.fingerprint == stream.fingerprint
            && is_renamed.is_none_or(|(before, now)| before == now)
            && (is_open || before.role == stated.role);
        if is_same {
            let (role, own_tls_id) = (before.role, before.own_tls_id.clone());
            return Ok(Told { role, own_tls_id, association: before.association, ..stated });
        }
        if before.ice == stated.ice {
            return Err(SessionError::Unserved(Unserved::AssociationWithoutRestart));
        }
        Ok(Told { association: before.association.saturating_add(1), ..stated })
    }

    /// The party `told` stated by an `answer`. After the session's first, the
    /// plain side is stated again too, under a new cookie: its reply, which the
    /// relay makes then, tells whether its grant to the WebRTC side outlived it.
    async fn state_party(&mut self, told: Told) -> Result<(), SessionError> {
        let sdp = self.description(&told, false);
        self.party = Some(told);
        self.awaiting = Awaiting::Statement;
        let request = Request::answer(&self.name, self.webrtc, &sdp, false).facing(Kind::Plain);
        self.stated(&request).await?;
        if !self.is_confirmed {
            self.control.forget(&self.name);
            self.confirm().await?;
            self.is_confirmed = true;
        }
        self.awaiting = Awaiting::Nothing;
        Ok(())
    }

    /// The plain side stated again, the WebRTC side's grant the one held.
    async fn confirm(&mut self) -> Result<(), SessionError> {
        if self.restate_plain().await?.ice != self.granted.ice {
            return self.change("the ICE credentials of the WebRTC side");
        }
        Ok(())
    }

    /// The party `told`, of new ICE credentials, stated by an `offer`, then
    /// the plain side again, whose reply holds the relay's new ones. The
    /// session is asked of first: an `offer` of one the relay lost makes
    /// another. Left unfinished, it is gone through again whole.
    async fn restart(&mut self, told: Told) -> Result<(), SessionError> {
        match self.query().await {
            Err(SessionError::Unreadable(_)) | Ok(_) => {}
            Err(error) => return Err(error),
        }
        let was_settled = self.awaiting == Awaiting::Nothing;
        let sdp = self.description(&told, true);
        self.party = Some(told);
        self.awaiting = Awaiting::Restart;
        let request = Request::offer_within(&self.name, self.webrtc, &sdp, false);
        self.stated(&request.facing(Kind::Plain)).await?;
        self.control.forget(&self.name);
        let grant = self.restate_plain().await?;
        if was_settled && grant.ice == self.granted.ice {
            return self.change("nothing of the WebRTC side at an ICE restart");
        }
        let tls_id = std::mem::take(&mut self.granted.tls_id);
        self.granted = Granted { tls_id, ..grant };
        self.is_confirmed = true;
        self.awaiting = Awaiting::Nothing;
        Ok(())
    }

    /// `request`, which states the WebRTC party; its reply describes the plain
    /// side.
    async fn stated(&mut self, request: &Request) -> Result<(), SessionError> {
        let slot = Slot::Far(self.webrtc);
        let raw = self.control.command(&self.name, slot, request).await?;
        if read(&raw, granted_port)? != self.plain_at.port() {
            return self.change("the port of the plain side");
        }
        Ok(())
    }

    /// The plain party stated, or none where it is not known: what the relay
    /// grants the WebRTC side, its port and its certificate those it had.
    async fn restate_plain(&mut self) -> Result<Granted, SessionError> {
        let side = self.webrtc.other();
        let request = match self.plain {
            Some((stream, learning)) => {
                Request::answer(&self.name, side, &of_stream(&stream), false).learning(learning)
            }
            None => Request::answer(&self.name, side, &nobody_plain(), true),
        };
        let request = request.facing(Kind::Webrtc);
        let raw = self.control.command(&self.name, Slot::Far(side), &request).await?;
        let grant = read(&raw, granted)?;
        if grant.at != self.granted.at {
            return self.change("the port of the WebRTC side");
        }
        if grant.fingerprint != self.granted.fingerprint {
            return self.change("the certificate of the WebRTC side");
        }
        Ok(grant)
    }

    /// The error of every command but a release once the relay changed what it
    /// granted.
    fn sound(&self) -> Result<(), SessionError> {
        self.changed.map_or(Ok(()), |what| Err(SessionError::Changed(what)))
    }

    fn change<T>(&mut self, what: &'static str) -> Result<T, SessionError> {
        self.changed = Some(what);
        Err(SessionError::Changed(what))
    }

    fn next_version(&mut self) -> u64 {
        self.version = self.version.saturating_add(1);
        self.version
    }

    fn description(&self, told: &Told, in_offer: bool) -> zeroize::Zeroizing<String> {
        let minted = format!("party-{}", self.tls_id(told.association));
        let party = Party {
            ice: &told.ice,
            role: told.role,
            fingerprint: &told.fingerprint,
            tls_id: told.own_tls_id.as_deref().unwrap_or(&minted),
            direction: told.direction,
        };
        of_party(&party, in_offer)
    }

    /// A `tls-id` of the session's `association`, made from the one the relay
    /// drew at the opening: the relay's own changes as its party is stated.
    fn tls_id(&self, association: u32) -> String {
        let drawn: String = self.granted.tls_id.chars().take(DRAWN_MAX).collect();
        format!("{drawn}-{association}")
    }

    fn transport(&self) -> Transport {
        let Granted { at, ice, candidates, fingerprint, .. } = self.granted.clone();
        let association = self.party.as_ref().map_or(1, |party| party.association);
        Transport { at, ice, candidates, fingerprint, tls_id: self.tls_id(association) }
    }
}

/// The characters a `tls-id` keeps of the one the relay drew.
const DRAWN_MAX: usize = 64;

/// The description of the plain side with no party yet.
fn nobody_plain() -> zeroize::Zeroizing<String> {
    secured::of_nobody(Profile::Avp, Direction::SendRecv)
}

fn kind(side: Side, webrtc: Side) -> Kind {
    match side == webrtc {
        true => Kind::Webrtc,
        false => Kind::Plain,
    }
}

/// What `take` takes of the reply `raw`, once the relay applied its request.
fn read<T>(
    raw: &[u8],
    take: impl Fn(&Dict<'_>) -> Result<T, ReplyError>,
) -> Result<T, SessionError> {
    let frame = reply::read_passing(raw, reply::NOT_READ).map_err(unreadable)?;
    match reply::outcome(&frame.body).map_err(unreadable)? {
        Outcome::Ok { .. } => take(&frame.body).map_err(unreadable),
        other => Err(refusal(other)),
    }
}

/// The error of an outcome other than `ok`.
fn refusal(outcome: Outcome<'_>) -> SessionError {
    match outcome {
        Outcome::Error(UNKNOWN_CALL) => SessionError::Gone,
        Outcome::Error(reason) | Outcome::LoadLimit(reason) => {
            SessionError::Refused(reason.to_owned())
        }
        Outcome::Ok { .. } | Outcome::Pong => SessionError::Unreadable("a pong".to_owned()),
    }
}

fn unreadable(error: impl std::fmt::Display) -> SessionError {
    SessionError::Unreadable(error.to_string())
}
