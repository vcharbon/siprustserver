//! Canonical `FeatureActivations` — the closed union of decision-engine
//! feature activations.
//!
//! Embedded in the `call` crate: `Call.features` carries it, so the data model
//! needs the type to round-trip. Until a cross-layer cycle forces a shared
//! crate, keeping it here respects ADR-0002 ("no premature shared types
//! crate").
//!
//! `platform` is mandatory; every feature arm is optional, and **absence means
//! "explicitly disabled," not "default enabled"** (the policy guard keys on
//! presence).

use serde::{Deserialize, Serialize};

use crate::header_update::SipHeaderUpdates;
use crate::message_kind::{Face, MessageKind, SentMessage};

mod media_security;
mod session_timers;
mod written;

pub use media_security::{MediaSecurity, SideSecurity, SrtpSuite};
pub use session_timers::{SessionTimer, SessionTimers, LEAST_SESSION_INTERVAL_SEC};

/// Platform-mandatory keepalive activation, as the decision states it. The call
/// carries it and the runtime acts on neither field: the worker's
/// `B2buaConfig::keepalive_interval_sec` paces the in-dialog OPTIONS, and one
/// probe unanswered by its Timer F ends the call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepaliveActivation {
    /// The keepalive interval the decision asks for, in seconds.
    pub interval_sec: i64,
    /// The unanswered keepalives the decision would tolerate.
    pub max_missed: i64,
}

/// Where the overall call ceiling is anchored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MaxDurationAnchor {
    /// The cap bounds the whole call from its creation: armed at route time, it
    /// reaps a setup that never completes as well as the established call.
    #[default]
    Creation,
    /// The cap bounds the established call: it runs from the answer the caller
    /// receives. The setup is bounded by its own deadline (`SetupTimeout`); where
    /// none is configured the cap is armed at creation as under `Creation`, so
    /// no call is ever without a reaper.
    Answer,
}

/// Platform-mandatory cap + keepalive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformActivations {
    /// Overall call ceiling (ms). Adapter supplies; platform caps it.
    pub max_duration_ms: i64,
    pub max_duration_anchor: MaxDurationAnchor,
    pub keepalive: KeepaliveActivation,
}

impl PlatformActivations {
    /// Whether the cap is armed at route time, given the configured setup
    /// deadline (`setup_timeout_ms`, `<= 0` disabled).
    pub fn arms_cap_at_creation(&self, setup_timeout_ms: i64) -> bool {
        match self.max_duration_anchor {
            MaxDurationAnchor::Creation => true,
            MaxDurationAnchor::Answer => setup_timeout_ms <= 0,
        }
    }
}

/// Optional REFER feature arm. Its **presence** is the decision layer's
/// directive that this call's transfers are processed LOCALLY — the platform
/// terminates the REFER (202 + `/call/refer` authorization + the transfer
/// slice) instead of passing it on. Absent, a REFER is an ordinary in-dialog
/// request relayed to the peer leg like INFO, and the RFC 3515 exchange
/// (202 / NOTIFY) rides end to end between the two peers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferFeature {
    /// Caps REFER chain depth across attended transfers. `None` → unlimited.
    pub max_chain_depth: Option<i64>,
}

/// `relayFirst18xTo180` strategy — single-variant (mutually exclusive).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RelayFirst18xStrategy {
    DropSdp,
    KeepSdp,
    FakePrack,
    PromotePemTo200,
}

/// `relayFirst18xTo180` messages policy — WHICH 18x messages are relayed
/// toward the caller (each relayed one is downgraded per the machine's rules;
/// this only picks how many). Wire values `ALL` / `FIRST` / `ONE_PER_VALUE`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Relay18xMessages {
    /// Relay every 18x (each downgraded).
    All,
    /// Relay only the first 18x; suppress the rest (the historical behavior).
    #[default]
    First,
    /// Relay one 18x per distinct upstream status value (first 180, first 183,
    /// …); suppress repeats of an already-relayed value.
    OnePerValue,
}

/// Optional `relayFirst18xTo180` feature arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayFirst18xTo180Feature {
    pub strategy: RelayFirst18xStrategy,
    /// Which 18x messages are relayed.
    pub messages: Relay18xMessages,
}

/// One face's advertised capability set: the accepted methods (`Allow`, RFC
/// 3261 §20.5), the understood option tags (`Supported`, §20.37) and the
/// acceptable body types (`Accept`, §20.1), each as its list of entries. This
/// is the **replicated encoding** of the typed capability value the SIP layer
/// advertises — the data model holds text, not headers, because it takes no
/// `sip-message` dependency (ADR-0008).
///
/// The three halves are stated INDEPENDENTLY, so narrowing the methods never
/// forces a caller to restate (and freeze a copy of) the stack's option tags.
/// Per half: absent = advertise the stack's value for it; present and empty =
/// advertise the empty set, a value-less header line (§20.5 reads that as
/// "accepts no methods" — deliberately different from omitting the header); an
/// entry that is not an RFC 3261 §25.1 `token` (a media range for `Accept`) is
/// dropped at the SIP boundary and never reaches the wire.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvertisedCapabilities {
    /// Accepted methods, e.g. `["INVITE", "ACK", "CANCEL", "BYE"]`.
    pub allow: Option<Vec<String>>,
    /// Understood option tags, e.g. `["timer"]`.
    pub supported: Option<Vec<String>>,
    /// Acceptable body types (`Accept`, §20.1), each a media range, e.g.
    /// `["application/sdp"]`; an entry that is not a media range is dropped at
    /// the SIP boundary. Stated where the declaration's scope reaches
    /// ([`AdvertiseCapabilitiesFeature`]); every other message carries the
    /// peer's `Accept` as it came. The last field, left off the record when
    /// absent: a set that states no `Accept` encodes as its other halves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept: Option<Vec<String>>,
}

impl AdvertisedCapabilities {
    /// This set with every half `over` states put in place of its own.
    fn overlaid(mut self, over: &AdvertisedCapabilities) -> Self {
        let halves = [
            (&mut self.allow, &over.allow),
            (&mut self.supported, &over.supported),
            (&mut self.accept, &over.accept),
        ];
        for (mine, theirs) in halves {
            if theirs.is_some() {
                mine.clone_from(theirs);
            }
        }
        self
    }
}

/// A face's advertisement on the messages of one kind sent on it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KindAdvertisement {
    /// The messages the advertisement is stated on.
    pub kind: MessageKind,
    /// The face those messages are sent on.
    pub toward: Face,
    /// The halves stated for that kind; a half it leaves out is the face's.
    pub set: AdvertisedCapabilities,
}

/// Optional per-face capability-advertisement arm. The two faces of a
/// back-to-back UA are independent so an asymmetric bridge can advertise a
/// narrow set toward one domain and the full set toward the other; an absent
/// face advertises the stack default.
///
/// Scope of the declaration: the messages the stack MINTS — the INVITE it
/// originates, the INVITE 2xx it returns to the originator, and the re-INVITEs
/// it originates or relays. It does NOT rewrite the reliable-provisional
/// negotiation (`Require`/`Supported` on a relayed 1xx), which stays end-to-end
/// per RFC 3262. `toward_originated` covers EVERY originated leg —
/// the faces are two, not one per leg.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvertiseCapabilitiesFeature {
    /// Advertised on messages the stack sends toward the originator (a-leg).
    pub toward_originator: Option<AdvertisedCapabilities>,
    /// Advertised on messages the stack sends toward an originated leg (b-leg).
    pub toward_originated: Option<AdvertisedCapabilities>,
    /// Advertised on the messages of a kind sent on a face, in place of the
    /// face's halves for the halves it states; a later entry naming the same
    /// message outranks an earlier one. Read only where the face's
    /// declaration is stated: an INVITE the stack originates or relays and the
    /// 2xx to an INVITE. The call holds at most
    /// [`crate::message_kind::KINDS_MAX`] entries, each naming such a message:
    /// where a decision's features are folded into the call, the others are
    /// left out and reported. The last field, left off the record when empty:
    /// an arm that names no kind encodes as its faces.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub by_kind: Vec<KindAdvertisement>,
}

impl AdvertiseCapabilitiesFeature {
    /// The set declared for `sent` on `face`: the face's own, each half a
    /// kind naming `sent` states put in its place; `None` where neither
    /// declares anything.
    pub fn declared(&self, face: Face, sent: SentMessage<'_>) -> Option<AdvertisedCapabilities> {
        let own = match face {
            Face::Originator => self.toward_originator.as_ref(),
            Face::Originated => self.toward_originated.as_ref(),
        };
        let mut kinds =
            self.by_kind.iter().filter(|k| k.toward == face && k.kind.names(&sent)).peekable();
        if own.is_none() && kinds.peek().is_none() {
            return None;
        }
        let base = own.cloned().unwrap_or_default();
        Some(kinds.fold(base, |set, kind| set.overlaid(&kind.set)))
    }
}

/// Optional RFC 7315 §5.6 charging-correlation arm: the stack stamps a
/// `P-Charging-Vector` on every leg it ORIGINATES, so the records of the two
/// operators either side of it match on one identifier. A vector the originator
/// sent is relayed unchanged whether or not this arm is present — an identifier
/// re-minted mid-path breaks the correlation it exists for. A call whose
/// decision states the header for the leg's INVITE ([`StatedHeaders::states`])
/// mints none.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChargingVectorFeature {
    /// The element the identifier is generated at (`icid-generated-at`).
    /// Absent — the stack's own SIP address.
    pub generated_at: Option<String>,
    /// The re-INVITEs the stack sends on its own behalf carry the vector of the
    /// leg they travel: the one that leg's dialog-creating INVITE carried, none
    /// where it carried none. Off — they carry none.
    #[serde(default)]
    pub in_dialog_invites: bool,
}

/// Closed feature-activation union: mandatory `platform` + optional arms.
/// The media features and the session timers at its end are left off what it
/// writes while they and every one after them are absent, and written as nil
/// before a stated one: the record reads it by position (ADR-0008). A
/// human-readable format leaves every absent one out.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct FeatureActivations {
    pub platform: PlatformActivations,
    pub refer: Option<ReferFeature>,
    pub relay_first_18x_to_180: Option<RelayFirst18xTo180Feature>,
    pub no_answer_ms: Option<i64>,
    /// Per-face `Allow`/`Supported`/`Accept` advertisement, and by message
    /// kind. Absent — and absent for one face — means "advertise the stack
    /// default there".
    pub advertise_capabilities: Option<AdvertiseCapabilitiesFeature>,
    /// RFC 7315 §5.6 charging correlation on originated legs. Absent means the
    /// stack stamps none.
    pub charging_vector: Option<ChargingVectorFeature>,
    /// Option tags the B2BUA WITHHOLDS from every leg it originates: whatever
    /// `Supported` set would ride the originated INVITE is narrowed by these
    /// tags (an emptied set drops its line) and a relayed `Require` naming
    /// one is narrowed or dropped. Independent of the 18x-downgrade
    /// strategies, which withhold on their own beside it — a declaration that
    /// never offers `100rel` leaves 18x relay untouched. The declaration is a
    /// call-lifetime LATCH:
    /// every applied route's list unions into the standing one
    /// ([`FeatureActivations::latch_call_lifetime`], run by
    /// `apply_route` and `SetFeatures`), so a failover route whose decision
    /// does not restate it cannot restore a withheld tag.
    pub withhold_option_tags: Option<Vec<String>>,
    /// The header statements the call's decision makes on the messages the
    /// stack sends, by scope ([`StatedHeaders`]); `None` — it states none.
    /// Each decision's own: a later route's features replace it, `None`
    /// included.
    pub stated_headers: Option<StatedHeaders>,
    /// The deployment leaves media legs ([`crate::LegKind::Media`]) uncharged:
    /// a media leg's INVITE carries no `P-Charging-Vector`, neither minted nor
    /// relayed, unless the decision states one for it. `false` charges a media
    /// leg like any originated leg.
    #[serde(default)]
    pub uncharged_media_legs: bool,
    /// Header names left behind on every provisional response to the
    /// originator's INVITE that the stack relays toward the originator: the
    /// decision's narrowing of relay transparency for this call, beside the
    /// deployment's relay policy. It removes a relayed line
    /// only, never one a decision states. Each decision's own: a later route's
    /// features replace it. `None` — nothing is left behind.
    #[serde(default)]
    pub withhold_on_relayed_provisionals: Option<Vec<String>>,
    /// How a media relay that anchors the call knows each side's media
    /// source ([`MediaSources`]). Each decision's own: a later route's
    /// features replace it. `None`: both sides [`MediaSource::Stated`].
    #[serde(default)]
    pub media_sources: Option<MediaSources>,
    /// Which way media may cross before the answer through a media relay
    /// that anchors the call ([`MediaBeforeAnswer`]). Each decision's own: a
    /// later route's features replace it. `None`: both ways
    /// [`Crossing::Allowed`].
    #[serde(default)]
    pub media_before_answer: Option<MediaBeforeAnswer>,
    /// The relay interface each side of the call's relay session opens on
    /// ([`MediaInterfaces`]), read where the session opens. Each decision's
    /// own: a later route's features replace it, and the session keeps the
    /// interfaces it opened on. `None`: each side on the relay's choice.
    #[serde(default)]
    pub media_interfaces: Option<MediaInterfaces>,
    /// The session timers the stack runs on its own account, per side of the
    /// call ([`SessionTimers`]). Each decision's own: a later route's features
    /// replace it, and a leg keeps what it took ([`crate::Leg::session_timer`]).
    /// `None`: the stack runs none, and relays the parties' own (ADR-0094).
    #[serde(default)]
    pub session_timers: Option<SessionTimers>,
    /// How each side's media is secured ([`MediaSecurity`]). Each decision's
    /// own: a later route's features replace it. `None`: both sides
    /// [`SideSecurity::Plain`].
    #[serde(default)]
    pub media_security: Option<MediaSecurity>,
}

/// The relay interface each side of a call a relay anchors opens on: the
/// side facing the caller, and the side facing every leg the call dials.
/// `None` for a side: the relay's choice there.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaInterfaces {
    pub caller: Option<String>,
    pub callee: Option<String>,
}

/// Whether media crosses one way through a media relay.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Crossing {
    /// The relay forwards it, as the other operands that bound it let it.
    #[default]
    Allowed,
    /// The relay forwards none of it.
    Withheld,
}

/// Which way media crosses before the answer: the caller's toward the
/// callee, the callee's toward the caller. Each is narrowed further by the
/// early dialog's `P-Early-Media` (RFC 5009) and by the parties' own
/// directions (RFC 3264 §6.1); from the answer on it bounds nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaBeforeAnswer {
    pub from_caller: Crossing,
    pub from_callee: Crossing,
}

/// How a media relay knows where a party's media comes from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaSource {
    /// The relay hears the party only from the address its description
    /// states.
    #[default]
    Stated,
    /// The relay takes the source the party's media comes from, and holds
    /// to it: a party behind an address translator, whose description
    /// states an address it does not send from.
    Learned,
}

/// The media source of each side of a call a relay anchors: the side
/// facing the caller, and the side facing every leg the call dials.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaSources {
    pub caller: MediaSource,
    pub callee: MediaSource,
}

/// A decision's header statements, one set per scope, each applied to every
/// message of its scope the stack sends, the wider scope first and the
/// narrower resolved against its result ([`crate::header_update::HeaderUpdate`]).
/// No scope reaches a media leg ([`crate::LegKind::Media`]) or what the
/// transaction layer builds on its own: a `100 Trying`, a CANCEL's `200`, the
/// `487` answering the cancelled INVITE, the ACK of a non-2xx final; the BYE of
/// a late 2xx to a cancelled INVITE rebuilt from its record is the exception,
/// where no rewrite point is set (ADR-0078).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StatedHeaders {
    /// The initial INVITE of every leg the call originates.
    pub launched_invite: SipHeaderUpdates,
    /// Every final response to the originator's initial INVITE the stack
    /// sends; the transaction layer's own `487` is none of them.
    pub originator_finals: SipHeaderUpdates,
    /// Every message on the originator's leg and on every leg the call
    /// originates, requests and responses, in both directions. A scope above
    /// stating the same name is resolved against what this one left.
    pub every_message: SipHeaderUpdates,
    /// Statements on the messages of a kind, each resolved against what the
    /// scopes above left, in order. The call holds at most
    /// [`crate::message_kind::KINDS_MAX`], each able to change a message the
    /// stack sends: where a decision's features are folded into the call, the
    /// others are left out and reported. The record reads its fields by
    /// position, so an empty list keeps its place: one byte in each set.
    pub by_kind: Vec<KindStatement>,
    /// Legs with a set of their own, by leg id: every message of such a leg
    /// takes that set in place of the call's, for the call's whole life.
    pub legs: std::collections::BTreeMap<String, StatedHeaders>,
    /// The set this one tentatively replaced: when the call's termination
    /// begins while it is held, the call takes it back (keeping the per-leg
    /// sets), so the teardown carries it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reverts_to: Option<Box<StatedHeaders>>,
}

/// A decision's statements on the messages of one kind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KindStatement {
    /// The messages the statements reach.
    pub kind: MessageKind,
    /// The face the messages are sent on; `None` — either face.
    #[serde(default)]
    pub toward: Option<Face>,
    /// What is stated on each of those messages, by header name.
    pub headers: SipHeaderUpdates,
}

impl StatedHeaders {
    /// True iff no scope states anything.
    pub fn is_empty(&self) -> bool {
        self.launched_invite.is_empty()
            && self.originator_finals.is_empty()
            && self.every_message.is_empty()
            && self.by_kind.is_empty()
            && self.legs.is_empty()
            && self.reverts_to.is_none()
    }

    /// The set `leg_id` takes: its own, else the call's.
    pub fn of_leg(&self, leg_id: &str) -> &StatedHeaders {
        self.legs.get(leg_id).unwrap_or(self)
    }

    /// The statements of the kinds that name `sent` on `face`, in order.
    pub fn of_kind<'s>(
        &'s self,
        face: Face,
        sent: SentMessage<'s>,
    ) -> impl Iterator<Item = &'s SipHeaderUpdates> + 's {
        self.by_kind
            .iter()
            .filter(move |k| k.toward.is_none_or(|t| t == face) && k.kind.names(&sent))
            .map(|k| &k.headers)
    }

    /// True iff an originated leg's INVITE takes a statement of `name`.
    pub fn states(&self, name: &str) -> bool {
        let launched = SentMessage::request("INVITE", true);
        [&self.launched_invite, &self.every_message]
            .into_iter()
            .chain(self.of_kind(Face::Originated, launched))
            .any(|set| set.keys().any(|stated| stated.eq_ignore_ascii_case(name)))
    }
}

impl FeatureActivations {
    /// The call-lifetime latch, run where a route's features replace the
    /// standing ones: the withheld option tags union (a route can widen the
    /// withhold; none can restore a withheld tag). The property belongs to the
    /// call, not to the leg the declaring route dialled.
    pub fn latch_call_lifetime(&mut self, previous: Option<&FeatureActivations>) {
        self.latch_withheld_option_tags(previous);
    }

    fn latch_withheld_option_tags(&mut self, previous: Option<&FeatureActivations>) {
        let standing = previous.and_then(|f| f.withhold_option_tags.as_deref()).unwrap_or(&[]);
        if standing.is_empty() {
            return;
        }
        let mine = self.withhold_option_tags.get_or_insert_with(Vec::new);
        for tag in standing {
            if !mine.iter().any(|t| t.eq_ignore_ascii_case(tag)) {
                mine.push(tag.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn features(withheld: Option<&[&str]>) -> FeatureActivations {
        FeatureActivations {
            platform: PlatformActivations {
                max_duration_ms: 3_600_000,
                max_duration_anchor: Default::default(),
                keepalive: KeepaliveActivation { interval_sec: 30, max_missed: 2 },
            },
            refer: None,
            relay_first_18x_to_180: None,
            no_answer_ms: None,
            advertise_capabilities: None,
            charging_vector: None,
            withhold_option_tags: withheld.map(|w| w.iter().map(|t| t.to_string()).collect()),
            stated_headers: None,
            uncharged_media_legs: false,
            withhold_on_relayed_provisionals: None,
            media_sources: None,
            media_before_answer: None,
            media_interfaces: None,
            session_timers: None,
            media_security: None,
        }
    }

    /// The withhold latch: a route that does not restate the withheld tags
    /// inherits the standing list; one that widens it keeps both, deduplicated
    /// case-insensitively (option tags are case-insensitive, RFC 3261 §7.3.1);
    /// and with nothing standing, nothing is invented.
    #[test]
    fn the_withhold_latch_unions_and_never_narrows() {
        let mut inherited = features(None);
        inherited.latch_call_lifetime(Some(&features(Some(&["100rel"]))));
        assert_eq!(
            inherited.withhold_option_tags.as_deref(),
            Some(["100rel".to_string()].as_slice())
        );

        let mut widened = features(Some(&["timer", "100REL"]));
        widened.latch_call_lifetime(Some(&features(Some(&["100rel"]))));
        assert_eq!(
            widened.withhold_option_tags.as_deref(),
            Some(["timer".to_string(), "100REL".into()].as_slice()),
        );

        let mut untouched = features(None);
        untouched.latch_call_lifetime(Some(&features(None)));
        assert_eq!(untouched.withhold_option_tags, None);
        untouched.latch_call_lifetime(None);
        assert_eq!(untouched.withhold_option_tags, None);
    }

    /// A route's stated headers are its own: a later route stating none
    /// leaves the call with none.
    #[test]
    fn the_stated_headers_are_not_latched() {
        let mut standing = features(None);
        let mut set = StatedHeaders::default();
        set.every_message.insert("X-A".into(), crate::header_update::HeaderUpdate::line("1"));
        standing.stated_headers = Some(set);
        let mut later = features(None);
        later.latch_call_lifetime(Some(&standing));
        assert_eq!(later.stated_headers, None);
    }

    /// What may cross before the answer is each route's own, and a route
    /// stating none writes nothing of it, so its record is the one it was
    /// before the field existed.
    #[test]
    fn media_before_answer_is_each_routes_own_and_absent_when_unstated() {
        let unstated = serde_json::to_string(&features(None)).unwrap();
        assert!(!unstated.contains("media_before_answer"), "{unstated}");
        let mut standing = features(None);
        let policy =
            MediaBeforeAnswer { from_caller: Crossing::Withheld, from_callee: Crossing::Allowed };
        standing.media_before_answer = Some(policy);
        let stated = serde_json::to_string(&standing).unwrap();
        let wire = r#""media_before_answer":{"from_caller":"withheld","from_callee":"allowed"}"#;
        assert!(stated.contains(wire), "{stated}");
        let read: FeatureActivations = serde_json::from_str(&stated).unwrap();
        assert_eq!(read.media_before_answer, Some(policy));
        let mut later = features(None);
        later.latch_call_lifetime(Some(&standing));
        assert_eq!(later.media_before_answer, None);
    }

    #[test]
    fn states_reads_the_launched_invite_and_every_message_scopes() {
        use crate::header_update::HeaderUpdate;
        let mut set = StatedHeaders::default();
        assert!(set.is_empty());
        set.originator_finals.insert("X-Final".into(), HeaderUpdate::line("1"));
        assert!(!set.states("x-final"), "a final is no INVITE");
        set.every_message.insert("P-Charging-Vector".into(), HeaderUpdate::Remove);
        set.launched_invite.insert("X-Launch".into(), HeaderUpdate::Add(vec!["1".into()]));
        assert!(set.states("p-charging-vector") && set.states("X-LAUNCH"));
        assert!(!set.is_empty());
    }

    fn kind_statement(kind: MessageKind, toward: Option<Face>, name: &str) -> KindStatement {
        use crate::header_update::HeaderUpdate;
        KindStatement { kind, toward, headers: [(name.into(), HeaderUpdate::line("1"))].into() }
    }

    #[test]
    fn states_reads_a_kind_naming_the_originated_dialog_creating_invite() {
        use crate::message_kind::RequestKind;
        let mut set = StatedHeaders::default();
        set.by_kind.push(kind_statement(
            MessageKind::Request(RequestKind::ReInvite),
            None,
            "X-Reinvite",
        ));
        set.by_kind.push(kind_statement(
            MessageKind::Request(RequestKind::DialogCreatingInvite),
            Some(Face::Originator),
            "X-Toward-Caller",
        ));
        assert!(!set.is_empty());
        assert!(!set.states("x-reinvite") && !set.states("x-toward-caller"));
        set.by_kind.push(kind_statement(
            MessageKind::Request(RequestKind::DialogCreatingInvite),
            Some(Face::Originated),
            "X-Launch",
        ));
        assert!(set.states("x-launch"));
    }

    #[test]
    fn a_kinds_halves_outrank_the_faces_and_the_rest_stay_the_faces() {
        use crate::message_kind::{RequestKind, Statuses};
        let tokens = |v: &[&str]| Some(v.iter().map(|t| t.to_string()).collect::<Vec<_>>());
        let answers = MessageKind::Response {
            to: RequestKind::DialogCreatingInvite,
            statuses: Statuses::Class(2),
        };
        let arm = AdvertiseCapabilitiesFeature {
            toward_originator: Some(AdvertisedCapabilities {
                allow: tokens(&["INVITE", "BYE"]),
                supported: tokens(&["timer"]),
                accept: None,
            }),
            toward_originated: None,
            by_kind: vec![KindAdvertisement {
                kind: answers,
                toward: Face::Originator,
                set: AdvertisedCapabilities {
                    allow: None,
                    supported: tokens(&["path"]),
                    accept: tokens(&["application/sdp"]),
                },
            }],
        };
        let ok = SentMessage::response(200, "INVITE", true);
        let declared = arm.declared(Face::Originator, ok);
        assert_eq!(
            declared,
            Some(AdvertisedCapabilities {
                allow: tokens(&["INVITE", "BYE"]),
                supported: tokens(&["path"]),
                accept: tokens(&["application/sdp"]),
            })
        );
        let reinvite_ok = SentMessage::response(200, "INVITE", false);
        assert_eq!(arm.declared(Face::Originator, reinvite_ok), arm.toward_originator.clone());
        assert_eq!(arm.declared(Face::Originated, ok), None, "the kind is the originator face's");
    }

    /// A face's set as it encodes without `accept`.
    #[derive(Serialize)]
    struct TwoHalves {
        allow: Option<Vec<String>>,
        supported: Option<Vec<String>>,
    }

    /// The arm as it encodes without `by_kind`.
    #[derive(Serialize)]
    struct FacesOnly {
        toward_originator: Option<TwoHalves>,
        toward_originated: Option<TwoHalves>,
    }

    /// An arm that states no `accept` and no kind encodes to the bytes of the
    /// same faces without those fields, and those bytes decode back to it; an
    /// empty `accept` is a value and keeps its place.
    #[test]
    fn an_arm_stating_no_accept_and_no_kind_encodes_as_its_faces_alone() {
        let tokens = |v: &[&str]| Some(v.iter().map(|t| t.to_string()).collect::<Vec<_>>());
        let arm = AdvertiseCapabilitiesFeature {
            toward_originator: Some(AdvertisedCapabilities {
                allow: tokens(&["INVITE", "BYE"]),
                supported: None,
                accept: None,
            }),
            toward_originated: Some(AdvertisedCapabilities {
                allow: None,
                supported: tokens(&["timer"]),
                accept: None,
            }),
            by_kind: Vec::new(),
        };
        let faces_only = FacesOnly {
            toward_originator: Some(TwoHalves {
                allow: tokens(&["INVITE", "BYE"]),
                supported: None,
            }),
            toward_originated: Some(TwoHalves { allow: None, supported: tokens(&["timer"]) }),
        };
        let bytes = rmp_serde::to_vec(&faces_only).expect("encodes");
        assert_eq!(rmp_serde::to_vec(&arm).expect("encodes"), bytes);
        let decoded: AdvertiseCapabilitiesFeature = rmp_serde::from_slice(&bytes).expect("decodes");
        assert_eq!(decoded, arm);

        let mut accepting_nothing = arm;
        if let Some(set) = accepting_nothing.toward_originated.as_mut() {
            set.accept = Some(Vec::new());
        }
        let bytes = rmp_serde::to_vec(&accepting_nothing).expect("encodes");
        let decoded: AdvertiseCapabilitiesFeature = rmp_serde::from_slice(&bytes).expect("decodes");
        assert_eq!(decoded, accepting_nothing);
    }
}
