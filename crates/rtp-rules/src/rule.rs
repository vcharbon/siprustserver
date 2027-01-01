//! The media rules, the kinds of finding each states, and the level a kind
//! has in each use of the rules.

/// One media rule: a token a report and a waiver name it by, and the
/// reference it is read from. A rule that no RFC states is this project's,
/// and its reference says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Rule {
    /// Sequence numbers advance by one: loss, reordering and duplicates are
    /// counted.
    Sequence,
    /// The timestamp advances with the send instant at the payload type's
    /// clock rate.
    Timestamp,
    /// The marker is set on the first packet of a talkspurt and on no
    /// other.
    Marker,
    /// One source per path at a time (this project's rule for a two-party
    /// call); a new SSRC starts a numbering of its own.
    Ssrc,
    /// A telephone event's packets share one timestamp, the first carries
    /// the marker and no other does, the final one is sent three times.
    TelephoneEvent,
    /// An SR names a source that sends RTP on the paired flow; RTCP goes to
    /// the port above an RTP address, to the RTP address itself, or to the
    /// RTCP address a description stated.
    Rtcp,
    /// RTP carries a payload type the receiver's description lists.
    PayloadType,
    /// Media flows only between the addresses one session's two ends hold
    /// in force for its sender.
    Address,
    /// No RTP on a direction the parties' descriptions closed (a hold).
    Direction,
    /// No media before an exchange holds for its sender, nor after the
    /// session ended for it and a grace.
    Lifetime,
    /// Through an element that does not touch RTP, every packet out equals
    /// a packet that reached its port's pair, within the delay bound, and
    /// goes to that pair's party; every packet the signalling entitles is
    /// forwarded, and no live session shares a port with another.
    PassThrough,
}

impl Rule {
    /// Every rule.
    pub const ALL: [Rule; 11] = [
        Rule::Sequence,
        Rule::Timestamp,
        Rule::Marker,
        Rule::Ssrc,
        Rule::TelephoneEvent,
        Rule::Rtcp,
        Rule::PayloadType,
        Rule::Address,
        Rule::Direction,
        Rule::Lifetime,
        Rule::PassThrough,
    ];

    /// The rule's token: `media-` and a name no SIP rule's token shares.
    pub const fn token(self) -> &'static str {
        match self {
            Rule::Sequence => "media-sequence",
            Rule::Timestamp => "media-timestamp",
            Rule::Marker => "media-marker",
            Rule::Ssrc => "media-ssrc",
            Rule::TelephoneEvent => "media-telephone-event",
            Rule::Rtcp => "media-rtcp",
            Rule::PayloadType => "media-payload-type",
            Rule::Address => "media-address",
            Rule::Direction => "media-direction",
            Rule::Lifetime => "media-lifetime",
            Rule::PassThrough => "media-pass-through",
        }
    }

    /// Where the rule is read from.
    pub const fn reference(self) -> &'static str {
        match self {
            Rule::Sequence => "RFC 3550 §5.1, appendix A.1",
            Rule::Timestamp => "RFC 3550 §5.1; RFC 3551 §4.1, §6",
            Rule::Marker => "RFC 3551 §4.1",
            Rule::Ssrc => "RFC 3550 §5.1, §8; one source per path at a time is this project's rule",
            Rule::TelephoneEvent => "RFC 4733 §2.5.1",
            Rule::Rtcp => "RFC 3550 §6.4.1, §11; RFC 3605 §2.1; RFC 5761 §5.1",
            Rule::PayloadType => "RFC 3264 §5.1, §6.1",
            Rule::Address => {
                "this project's rule for a strict relay; RFC 3264 §8.3.1 for an address change"
            }
            Rule::Direction => {
                "this project's rule on the directions of RFC 3264 §5.1, §8.4; RTCP exempt (§5.1)"
            }
            Rule::Lifetime => "this project's rule",
            Rule::PassThrough => "this project's rule for an element that does not touch RTP",
        }
    }
}

/// What a trace is checked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// A capture's quality: whether it is fit to replay. A finding the
    /// network before the capture point can cause (loss, reordering, a
    /// copy) is a note.
    Screen,
    /// A test's verdict: a gating finding fails it.
    Assert,
    /// A test's verdict with its media's quality measured (ADR-0082 §11): as
    /// [`Assert`](Purpose::Assert), but a [measured](Kind::measured) kind is
    /// a note the measure counts, and a gap on an element's copies that the
    /// packets it owes and holds explain is a loss.
    Measure,
}

/// What a finding weighs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// A breach: it fails a test and makes a capture's stream unfit.
    Gate,
    /// A note: counted and reported, never failing.
    Advisory,
}

/// Declares [`Kind`] and [`Kind::ALL`] from the one list of its variants:
/// the list holds every kind, in the order of its declaration.
macro_rules! kinds {
    ($(#[$attr:meta])* pub enum Kind { $($(#[$doc:meta])* $variant:ident,)* }) => {
        $(#[$attr])*
        pub enum Kind {
            $($(#[$doc])* $variant,)*
        }

        impl Kind {
            /// Every kind, in the order of its declaration.
            pub const ALL: &'static [Kind] = &[$(Kind::$variant),*];
        }
    };
}

kinds! {
/// The kind of a finding: one fact one rule states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// Sequence numbers missing that the trace records no loss or refusal
    /// of.
    SequenceGap,
    /// Sequence numbers missing, each recorded lost or refused on a hop
    /// before.
    SequenceLoss,
    /// A number behind the highest sent.
    SequenceReordered,
    /// The highest number sent again.
    SequenceDuplicate,
    /// A number too far from the highest to be loss or reordering (RFC
    /// 3550 appendix A.1's limits), under the same SSRC.
    SequenceJump,
    /// A timestamp step away from the send interval at the clock rate by
    /// more than the tolerance.
    TimestampStep,
    /// The first packet of a talkspurt without the marker (a SHOULD).
    MarkerMissing,
    /// The marker inside a talkspurt.
    MarkerInTalkspurt,
    /// The path's source changed (a note in both uses: RFC 3550 §8 lets a
    /// source change its identifier).
    SsrcChange,
    /// A new SSRC continuing the previous one's sequence numbering, where
    /// §5.1 asks for a random first number.
    SsrcContinues,
    /// An earlier source of the path sending again after a later one: two
    /// sources interleaved on one path (this project's rule). The only sign
    /// that an element forwards a fork not in force: one forwarded while
    /// the fork in force is silent charges no one.
    SsrcInterleaved,
    /// An event's first packet without the marker (RFC 4733 §2.5.1.2 MUST).
    EventMarkerMissing,
    /// An event first seen on a packet without the marker where its first
    /// packet may be unseen: the flow starts with it, or numbers are
    /// missing just before it.
    EventStartUnseen,
    /// The marker on an event packet that does not begin an event, or on
    /// the first packet of a long event's next segment (§2.5.1.2, §2.5.1.3
    /// MUST NOT).
    EventMarkerRepeated,
    /// An event whose final packet is sent fewer than three times
    /// (§2.5.1.4 SHOULD).
    EventFinalNotRepeated,
    /// An SR naming a source that sent no RTP on the paired flow.
    RtcpSenderSilent,
    /// RTCP to an address that is neither the port above an RTP address,
    /// an RTP address, nor the RTCP address a description stated (a SHOULD
    /// of §11).
    RtcpPort,
    /// RTP of a payload type the taker's latest known description does not
    /// list.
    PayloadTypeOutside,
    /// A source or destination no description states.
    AddressUnstated,
    /// A source or destination its session states, out of force for the
    /// sender at the send: one a refused or unanswered offer stated, or one
    /// a later exchange replaced, past the grace (RFC 3264 §8.3.1).
    AddressNotInForce,
    /// A source and destination both stated, but by no one session's two
    /// parties.
    AddressUnpaired,
    /// RTP from a party whose description does not send, or to one whose
    /// description does not receive or states no address.
    DirectionClosed,
    /// Sent before any exchange held for its sender.
    BeforeDescription,
    /// Sent after its session ended for its sender, past the grace.
    AfterEnd,
    /// A packet out of an element equal to no packet in.
    PassThroughInvented,
    /// A packet out of an element numbered as a packet in that waits for
    /// its copy, but unlike it.
    PassThroughAltered,
    /// A packet out of an element past the delay bound after its copy in
    /// reached the element.
    PassThroughLate,
    /// A packet an element owed (it passed rules 8 to 10, and both of the
    /// element's legs were settled, not ended and open toward the far
    /// party at its arrival) that reached the element and never left it.
    PassThroughNotForwarded,
    /// A packet sent to an element and never forwarded that the element
    /// did not owe (an unstated source, a closed direction, a leg ended or
    /// with an exchange under way, no signalling known), or that the trace
    /// never saw reach it: the element may drop it by its own rules.
    PassThroughDropped,
    /// A copy out of an element toward the source of the packet it equals.
    PassThroughEchoed,
    /// A copy out of one port of an element equal to a packet that reached
    /// a port not paired with it at its arrival, or sent toward a party of
    /// another of the element's ports.
    PassThroughCrossed,
    /// A copy out of a port of an element whose pair is not stated, so
    /// where it came in cannot be judged.
    PassThroughUnpaired,
    /// A packet reaching an element's port that two live sessions state at
    /// once as their own end's: the element granted it twice.
    PassThroughShared,
}
}

impl Kind {
    /// The rule that states it.
    pub const fn rule(self) -> Rule {
        match self {
            Kind::SequenceGap
            | Kind::SequenceLoss
            | Kind::SequenceReordered
            | Kind::SequenceDuplicate
            | Kind::SequenceJump => Rule::Sequence,
            Kind::TimestampStep => Rule::Timestamp,
            Kind::MarkerMissing | Kind::MarkerInTalkspurt => Rule::Marker,
            Kind::SsrcChange | Kind::SsrcContinues | Kind::SsrcInterleaved => Rule::Ssrc,
            Kind::EventMarkerMissing
            | Kind::EventStartUnseen
            | Kind::EventMarkerRepeated
            | Kind::EventFinalNotRepeated => Rule::TelephoneEvent,
            Kind::RtcpSenderSilent | Kind::RtcpPort => Rule::Rtcp,
            Kind::PayloadTypeOutside => Rule::PayloadType,
            Kind::AddressUnstated | Kind::AddressUnpaired | Kind::AddressNotInForce => {
                Rule::Address
            }
            Kind::DirectionClosed => Rule::Direction,
            Kind::BeforeDescription | Kind::AfterEnd => Rule::Lifetime,
            Kind::PassThroughInvented
            | Kind::PassThroughAltered
            | Kind::PassThroughLate
            | Kind::PassThroughNotForwarded
            | Kind::PassThroughDropped
            | Kind::PassThroughEchoed
            | Kind::PassThroughCrossed
            | Kind::PassThroughUnpaired
            | Kind::PassThroughShared => Rule::PassThrough,
        }
    }

    /// Whether a finding of this kind holds the packet's taker, an
    /// element's port, responsible: what the element did with a packet it
    /// took, or a port it must not hold.
    pub const fn charges_the_taker(self) -> bool {
        matches!(
            self,
            Kind::PassThroughNotForwarded | Kind::PassThroughDropped | Kind::PassThroughShared
        )
    }

    /// The kind's name within its rule.
    pub const fn name(self) -> &'static str {
        match self {
            Kind::SequenceGap => "gap",
            Kind::SequenceLoss => "loss",
            Kind::SequenceReordered => "reordered",
            Kind::SequenceDuplicate => "duplicate",
            Kind::SequenceJump => "jump",
            Kind::TimestampStep => "step",
            Kind::MarkerMissing => "missing",
            Kind::MarkerInTalkspurt => "inside-talkspurt",
            Kind::SsrcChange => "change",
            Kind::SsrcContinues => "continues",
            Kind::SsrcInterleaved => "interleaved",
            Kind::EventMarkerMissing => "marker-missing",
            Kind::EventStartUnseen => "start-unseen",
            Kind::EventMarkerRepeated => "marker-repeated",
            Kind::EventFinalNotRepeated => "final-not-repeated",
            Kind::RtcpSenderSilent => "sender-silent",
            Kind::RtcpPort => "port",
            Kind::PayloadTypeOutside => "outside",
            Kind::AddressUnstated => "unstated",
            Kind::AddressUnpaired => "unpaired",
            Kind::AddressNotInForce => "not-in-force",
            Kind::DirectionClosed => "closed",
            Kind::BeforeDescription => "before",
            Kind::AfterEnd => "after-end",
            Kind::PassThroughInvented => "invented",
            Kind::PassThroughAltered => "altered",
            Kind::PassThroughLate => "late",
            Kind::PassThroughNotForwarded => "not-forwarded",
            Kind::PassThroughDropped => "dropped",
            Kind::PassThroughEchoed => "echoed",
            Kind::PassThroughCrossed => "crossed",
            Kind::PassThroughUnpaired => "unpaired",
            Kind::PassThroughShared => "shared",
        }
    }

    /// Whether a test that measures its media's quality counts it in the
    /// measure rather than gate on it: a packet an element owed and kept,
    /// and a sender's media before an exchange held for it. Each is a time
    /// of a stream its taker did not get, the kept packet's in the cut at
    /// the start or the loss in the middle of its flow, the early one's in
    /// the cut.
    pub const fn measured(self) -> bool {
        matches!(self, Kind::PassThroughNotForwarded | Kind::BeforeDescription)
    }

    /// The kind's level when checking for `purpose`. A kind the network
    /// before a capture point causes (loss, reordering, a copy, jitter
    /// moving an instant) is a note when screening; in a test, every hop is
    /// recorded, so it gates there. A test that measures its quality holds
    /// a [measured](Self::measured) kind to the measure: a note here.
    pub const fn level(self, purpose: Purpose) -> Level {
        let purpose = match purpose {
            Purpose::Measure if self.measured() => return Level::Advisory,
            Purpose::Measure | Purpose::Assert => Purpose::Assert,
            Purpose::Screen => Purpose::Screen,
        };
        match (self, purpose) {
            (
                Kind::SequenceGap
                | Kind::SequenceReordered
                | Kind::SequenceDuplicate
                | Kind::TimestampStep
                | Kind::SsrcInterleaved
                | Kind::PassThroughUnpaired
                | Kind::PassThroughNotForwarded
                | Kind::PassThroughShared
                | Kind::EventMarkerMissing,
                Purpose::Screen,
            )
            | (
                Kind::SequenceLoss
                | Kind::MarkerMissing
                | Kind::MarkerInTalkspurt
                | Kind::SsrcChange
                | Kind::SsrcContinues
                | Kind::EventFinalNotRepeated
                | Kind::EventStartUnseen
                | Kind::RtcpPort
                | Kind::PassThroughDropped,
                _,
            ) => Level::Advisory,
            (
                Kind::SequenceGap
                | Kind::SequenceReordered
                | Kind::SequenceDuplicate
                | Kind::SequenceJump
                | Kind::TimestampStep
                | Kind::EventMarkerMissing
                | Kind::EventMarkerRepeated
                | Kind::RtcpSenderSilent
                | Kind::PayloadTypeOutside
                | Kind::AddressUnstated
                | Kind::AddressUnpaired
                | Kind::AddressNotInForce
                | Kind::DirectionClosed
                | Kind::BeforeDescription
                | Kind::AfterEnd
                | Kind::PassThroughInvented
                | Kind::PassThroughAltered
                | Kind::PassThroughLate
                | Kind::PassThroughEchoed
                | Kind::PassThroughCrossed,
                _,
            )
            | (
                Kind::SsrcInterleaved
                | Kind::PassThroughUnpaired
                | Kind::PassThroughNotForwarded
                | Kind::PassThroughShared,
                Purpose::Assert | Purpose::Measure,
            ) => Level::Gate,
        }
    }
}
