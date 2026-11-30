//! The advertisement a call declares (`features.advertise_capabilities`) for
//! a message the stack sends, read as the set the SIP layer stamps.
//!
//! A declared set is read through the token and media-range grammars, so
//! nothing it states can reach the wire as anything but option tags, methods
//! and media ranges.

use call::features::{AdvertisedCapabilities, FeatureActivations};
use call::message_kind::{Face, SentMessage};
use sip_message::generators::CapabilitySet;
use sip_message::header::{AcceptRange, Allow, HeaderName, HeaderValue, Supported};
use sip_message::SipStr;

/// The advertisement `features` declare for `sent` on `face`, if any: the
/// face's own, each half a kind naming `sent` states put in its place
/// ([`call::features::AdvertiseCapabilitiesFeature::declared`]).
pub fn declared_face(
    features: Option<&FeatureActivations>,
    face: Face,
    sent: SentMessage<'_>,
) -> Option<AdvertisedCapabilities> {
    features?.advertise_capabilities.as_ref()?.declared(face, sent)
}

/// [`declared_face`] as the set the SIP layer stamps ([`typed`]).
pub fn declared_set(
    features: Option<&FeatureActivations>,
    face: Face,
    sent: SentMessage<'_>,
) -> Option<CapabilitySet> {
    Some(typed(&declared_face(features, face, sent)?))
}

/// The advertisement headers `set` states a line of, `Allow`, `Supported`,
/// `Accept` in that order.
pub fn halves(set: &CapabilitySet) -> Vec<HeaderName> {
    [
        (HeaderName::Allow, set.allow().is_some()),
        (HeaderName::Supported, set.supported().is_some()),
        (HeaderName::Accept, set.accept().is_some()),
    ]
    .into_iter()
    .filter_map(|(name, stated)| stated.then_some(name))
    .collect()
}

/// `declared`'s token lists as the typed set the SIP layer stamps. A half the
/// declaration omits is unstated; a half it states EMPTY advertises the empty
/// set. A token that is not an RFC 3261 §25.1 `token` is dropped by the typed
/// set; an `Accept` entry that is not a media range (§20.1) is dropped, and a
/// repeat is stated once.
pub fn typed(declared: &AdvertisedCapabilities) -> CapabilitySet {
    CapabilitySet::stating(
        declared.allow.as_ref().map(|tokens| Allow::of(tokens.iter().map(String::as_str))),
        declared.supported.as_ref().map(|tokens| Supported::of(tokens.iter().map(String::as_str))),
        declared.accept.as_ref().map(|ranges| media_ranges(ranges)),
    )
}

fn media_ranges(declared: &[String]) -> Vec<AcceptRange> {
    let mut ranges: Vec<AcceptRange> = Vec::new();
    for text in declared {
        let Ok(range) = AcceptRange::parse(&SipStr::owned(text)) else { continue };
        if !ranges.iter().any(|r| r.to_wire().eq_ignore_ascii_case(&range.to_wire())) {
            ranges.push(range);
        }
    }
    ranges
}
