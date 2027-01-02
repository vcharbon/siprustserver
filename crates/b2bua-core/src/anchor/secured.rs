//! A side of an anchored call whose media is secured: the keys the relay
//! granted it, one a suite, the line of its party's in effect, and the lines
//! its party is given (RFC 4568). Every key is its handle (ADR-0095). A line
//! of the party's is taken only as the negotiation allows; where none is, its
//! side carries nothing, never media in the clear.

use std::borrow::Cow;
use std::net::SocketAddr;

use call::features::SrtpSuite;
use serde::{Deserialize, Serialize};
use sip_message::sdp_sealed::{CryptoLine, KeyHandle, KeyName};
use sip_message::sdp_secure::{
    accept_answer, accept_later_offer, accept_offer, accept_plain_offer, secure_description,
    stream_security, AnswerRefused, OfferRefused, StatedSecurity, StreamSecurity,
};

use super::{
    granted_in, AnchorSide, AnchorSideId, CallAnchor, EarlyKey, FarKeys, KeyRef, MediaProfile,
    SideMedia,
};
use crate::rules::relay::Part;

/// The names of former keys a side remembers, the newest: those of eight
/// renewals under every suite.
const FORMER_MAX: usize = 24;

/// The keys of a secured side.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecuredSide {
    /// The keys the relay protects under toward the side's party, one for
    /// each suite it may be spoken to in, the preferred first.
    pub ours: Vec<OurKey>,
    /// The line of the party's in effect; `None` before it stated one, and
    /// where its last description stated none that may be taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_use: Option<PartyKey>,
    /// The suite the last offer to the party stated alone; `None`: that
    /// offer stated every one of `ours`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offered: Option<SrtpSuite>,
    /// Where and how the relay last spoke under `ours`; `None` before it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spoken: Option<Spoken>,
    /// The legs dialled while the side held `ours`: their parties, and no
    /// other, may know them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub offered_on: Vec<String>,
    /// The keys the side's party was given before `ours`, which are none of
    /// its own either; `FORMER_MAX` at most.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub former: Vec<KeyName>,
}

/// Where the relay speaks to a secured party, and under which of its keys. A
/// side closed since stands at no party's address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spoken {
    pub at: SocketAddr,
    pub suite: SrtpSuite,
}

/// A key the relay granted a side.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OurKey {
    pub suite: SrtpSuite,
    pub handle: KeyHandle,
    /// The relay's own name for the key.
    pub relay_tag: u32,
}

/// The line of a party's description the negotiation takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartyKey {
    pub tag: u32,
    pub suite: SrtpSuite,
    pub handle: KeyHandle,
}

/// The keys the shell was told a secured side speaks under.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToldKeys {
    pub party: KeyHandle,
    pub ours: OurKey,
}

/// Why a description is refused for the keys it states, or lacks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeysRefused {
    Offer(OfferRefused),
    Answer(AnswerRefused),
    /// The answer states another address than its party is spoken to at:
    /// nothing answers an answer, so no new key of the relay's could reach
    /// it (`renewal`).
    MovedInAnswer,
    /// The answer of a fork that took another suite than the one the relay
    /// speaks to its callee under.
    ForkSuite,
}

impl KeysRefused {
    /// Every reason's name, each once.
    pub const LABELS: [&'static str; 9] = [
        "no-srtp",
        "no-suite",
        "srtp-not-allowed",
        "downgrade",
        "suite-changed",
        "own-key-returned",
        "bad-answer",
        "moved-in-answer",
        "fork-suite",
    ];

    /// The reason's name.
    pub fn label(self) -> &'static str {
        match self {
            Self::Offer(OfferRefused::NoSrtp) => "no-srtp",
            Self::Offer(OfferRefused::NoSuite) => "no-suite",
            Self::Offer(OfferRefused::SrtpNotAllowed) => "srtp-not-allowed",
            Self::Offer(OfferRefused::Downgrade) => "downgrade",
            Self::Offer(OfferRefused::SuiteChanged) => "suite-changed",
            Self::Offer(OfferRefused::OwnKeyReturned)
            | Self::Answer(AnswerRefused::OwnKeyReturned) => "own-key-returned",
            Self::Answer(AnswerRefused::BadAnswer) => "bad-answer",
            Self::MovedInAnswer => "moved-in-answer",
            Self::ForkSuite => "fork-suite",
        }
    }

    /// The reason phrase of the 488 an offer refused for it gets.
    pub fn reason(self) -> String {
        format!("Not Acceptable Here - {}", self.label())
    }
}

impl From<OfferRefused> for KeysRefused {
    fn from(why: OfferRefused) -> Self {
        Self::Offer(why)
    }
}

impl From<AnswerRefused> for KeysRefused {
    fn from(why: AnswerRefused) -> Self {
        Self::Answer(why)
    }
}

impl From<ToldKeys> for FarKeys {
    fn from(told: ToldKeys) -> Self {
        Self {
            suite: told.ours.suite,
            party: KeyRef::named(told.party),
            ours: KeyRef::named(told.ours.handle),
            relay_tag: told.ours.relay_tag,
        }
    }
}

impl OurKey {
    fn line(&self, tag: u32) -> CryptoLine {
        let suite = self.suite.name().to_string();
        CryptoLine { tag: tag.to_string(), suite, key: Ok(self.handle) }
    }
}

impl PartyKey {
    /// `line` as taken; `None` for one that states no key of a served suite.
    fn of(line: &CryptoLine) -> Option<Self> {
        let suite = SrtpSuite::from_name(&line.suite)?;
        Some(Self { tag: line.tag.parse().ok()?, suite, handle: line.key.ok()? })
    }
}

impl SecuredSide {
    /// A side granted `ours`, its party not heard yet.
    pub fn granted(ours: Vec<OurKey>) -> Self {
        Self {
            ours,
            in_use: None,
            offered: None,
            spoken: None,
            offered_on: Vec::new(),
            former: Vec::new(),
        }
    }

    /// The side under `ours`, its party given keys anew: not spoken to yet,
    /// those before remembered.
    pub(super) fn rekeyed(mut self, ours: Vec<OurKey>) -> Self {
        self.former.extend(self.ours.iter().map(|ours| ours.handle.name()));
        let over = self.former.len().saturating_sub(FORMER_MAX);
        let former = self.former.into_iter().skip(over).collect();
        Self { ours, spoken: None, former, ..self }
    }

    /// What the shell is told of a party that speaks under `party`.
    pub(super) fn told(&self, party: PartyKey) -> Option<ToldKeys> {
        Some(ToldKeys { party: party.handle, ours: *self.key_of(party.suite)? })
    }

    /// The side told `at` as its party's address: spoken to there under the
    /// key of `keys`, or, told none, closed there once it was spoken to.
    pub(super) fn speaks(&mut self, keys: Option<ToldKeys>, at: SocketAddr) {
        self.spoken = match keys {
            Some(keys) => Some(Spoken { at, suite: keys.ours.suite }),
            None => self.spoken.map(|spoken| Spoken { at, ..spoken }),
        };
    }

    /// Whether a party that speaks `suite` may be spoken to: the suite the
    /// side is spoken under, or any before it was.
    pub(super) fn serves(&self, suite: SrtpSuite) -> bool {
        self.spoken.is_none_or(|spoken| spoken.suite == suite)
    }

    fn key_of(&self, suite: SrtpSuite) -> Option<&OurKey> {
        self.ours.iter().find(|ours| ours.suite == suite)
    }

    /// The lines of an offer to the party: `alone`'s where one is stated,
    /// else every suite's, tagged from 1 in order.
    fn offer(&self, alone: Option<SrtpSuite>) -> Vec<CryptoLine> {
        let stated = self.ours.iter().filter(|ours| alone.is_none_or(|suite| ours.suite == suite));
        (1..).zip(stated).map(|(tag, ours)| ours.line(tag)).collect()
    }

    /// The line of an answer to the party's own line `asked`.
    fn answer(&self, asked: PartyKey) -> Option<CryptoLine> {
        Some(self.key_of(asked.suite)?.line(asked.tag))
    }

    /// The line taken of `offer`, the party's, the suite `in_use` staying.
    fn of_offer(
        &self,
        offer: &StreamSecurity,
        in_use: Option<SrtpSuite>,
    ) -> Result<Option<PartyKey>, KeysRefused> {
        let ours = self.given();
        let taken = match in_use {
            Some(suite) => accept_later_offer(offer, suite.name(), &ours),
            None => {
                let allowed: Vec<&str> = self.ours.iter().map(|ours| ours.suite.name()).collect();
                accept_offer(offer, &allowed, &ours)
            }
        };
        Ok(PartyKey::of(taken?))
    }

    /// The line taken of `answer`, the party's, to the lines `offered` it.
    pub(super) fn of_answer(
        &self,
        answer: &StreamSecurity,
        offered: &[CryptoLine],
    ) -> Result<Option<PartyKey>, KeysRefused> {
        Ok(PartyKey::of(accept_answer(answer, offered, &self.given())?))
    }

    /// The names of the keys the party was given, those before `ours` too.
    fn given(&self) -> Vec<KeyName> {
        let ours = self.ours.iter().map(|ours| ours.handle.name());
        ours.chain(self.former.iter().copied()).collect()
    }
}

/// `sdp`, a description the stack composes another from, in the terms it
/// composes in: on a call with a secured side, whose extension map is `ext`,
/// in the clear and without a key, since each side's own are stated as a
/// description leaves on it. Any other is as it stands.
pub(crate) fn in_the_clear<'a>(ext: Option<&call::ExtMap>, sdp: &'a [u8]) -> Cow<'a, [u8]> {
    match granted_in(ext) {
        Some(anchor) if anchor.is_secured() => {
            Cow::Owned(secure_description(sdp, StatedSecurity::Plain))
        }
        _ => Cow::Borrowed(sdp),
    }
}

impl AnchorSide {
    /// How the side's media stands.
    pub(super) fn media(&self) -> SideMedia {
        let direction = self.far.map(|_| self.direction);
        let plain = SideMedia { security: Some(MediaProfile::Rtp), suite: None, direction };
        let Some(secured) = &self.secured else { return plain };
        let spoken = secured.spoken.map(|spoken| spoken.suite);
        let suite = spoken.or_else(|| secured.in_use.map(|line| line.suite));
        SideMedia { security: Some(MediaProfile::Srtp), suite, direction }
    }
}

impl CallAnchor {
    /// Whether either side is secured.
    pub(super) fn is_secured(&self) -> bool {
        self.caller.secured.is_some() || self.callee.secured.is_some()
    }

    /// The line of `side`'s party in effect, inside the early dialog `early`
    /// where one is named before the answer.
    pub(super) fn line_in_effect(
        &self,
        side: AnchorSideId,
        early: Option<&EarlyKey>,
    ) -> Option<PartyKey> {
        match early.filter(|_| side == AnchorSideId::Callee && !self.answered) {
            Some(key) => self.early.iter().find(|d| d.dialog == *key)?.stated?.key,
            None => self.side(side).secured.as_ref()?.in_use,
        }
    }

    /// The suite an offer to `side`'s party states alone, inside the early
    /// dialog `early` where one is named: that of its line in effect. `None`:
    /// it states every one.
    fn suite_in_effect(&self, side: AnchorSideId, early: Option<&EarlyKey>) -> Option<SrtpSuite> {
        self.line_in_effect(side, early).map(|line| line.suite)
    }

    /// The line taken of `sdp`, a description by `side`'s party inside the
    /// early dialog `early` where one is named, which is `part` of its
    /// exchange; `None` where it states none that may be, and on a plain
    /// side.
    pub(super) fn line_taken(
        &self,
        side: AnchorSideId,
        early: Option<&EarlyKey>,
        part: Part<'_>,
        sdp: &[u8],
    ) -> Option<PartyKey> {
        self.judged(side, early, part, sdp).ok().flatten()
    }

    /// [`line_taken`](Self::line_taken), or why the description is refused:
    /// one of SRTP on a plain side too. A description with no stream to
    /// anchor states no line, and is not refused.
    pub(super) fn judged(
        &self,
        side: AnchorSideId,
        early: Option<&EarlyKey>,
        part: Part<'_>,
        sdp: &[u8],
    ) -> Result<Option<PartyKey>, KeysRefused> {
        let Some(stated) = stream_security(sdp) else { return Ok(None) };
        let Some(secured) = self.side(side).secured.as_ref() else {
            accept_plain_offer(&stated)?;
            return Ok(None);
        };
        match part {
            Part::Offer => secured.of_offer(&stated, self.suite_in_effect(side, early)),
            Part::Answer(_) => secured.of_answer(&stated, &secured.offer(secured.offered)),
            Part::Dialling => secured.of_answer(&stated, &secured.offer(None)),
        }
    }

    /// The lines a description to `side`'s party states, `part` of its
    /// exchange, inside the early dialog `early` where one is named: in an
    /// offer the suite in use there or, with none, every suite; in an answer
    /// the line taken of the party's offer. None on a plain side; an answer
    /// to an offer no line is taken of states no line, and is one the party
    /// refuses.
    pub(super) fn lines_toward(
        &mut self,
        side: AnchorSideId,
        early: Option<&EarlyKey>,
        part: Part<'_>,
    ) -> Option<Vec<CryptoLine>> {
        let secured = self.side(side).secured.as_ref()?;
        let alone = match part {
            Part::Answer(offer) => {
                let asked = self.line_asked(side, early, offer);
                return Some(asked.and_then(|asked| secured.answer(asked)).into_iter().collect());
            }
            Part::Offer => self.suite_in_effect(side, early),
            Part::Dialling => None,
        };
        let lines = secured.offer(alone);
        if let Some(secured) = &mut self.side_mut(side).secured {
            secured.offered = alone;
        }
        Some(lines)
    }

    /// The line taken of the offer of `side`'s party that is being answered:
    /// `offer` where its bytes are known, else the one held, else the line in
    /// effect, which an offer that crossed took.
    fn line_asked(
        &self,
        side: AnchorSideId,
        early: Option<&EarlyKey>,
        offer: Option<&[u8]>,
    ) -> Option<PartyKey> {
        if let Some(offer) = offer {
            return self.line_taken(side, early, Part::Offer, offer);
        }
        match self.offered.as_ref().filter(|held| held.side == side) {
            Some(held) => held.stated?.key,
            None => self.line_in_effect(side, early),
        }
    }
}
