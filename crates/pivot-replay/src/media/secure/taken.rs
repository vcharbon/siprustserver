//! The keys an exchange settles on (RFC 4568 §5.1): what each description
//! states of its first audio stream, the line an answer takes of an offer,
//! and why an answer or an offer gives none. Pure.

use std::net::SocketAddr;

use sip_message::sdp_doc::{extract_cryptos, parse_sdp_body, MediaLine};
use sip_message::sdp_stream::first_audio_stream;
use srtp::sdes::SdesError;
use srtp::{MasterKey, Suite};

use super::description::{plain, secured};
use super::KeyFault;

/// A `crypto` line. It has no `Debug`: `params` holds a key.
#[derive(Clone)]
pub(super) struct Line {
    pub(super) tag: String,
    pub(super) suite: String,
    pub(super) params: String,
}

impl Line {
    /// Each `crypto` line of `media`, in order.
    pub(super) fn of(media: &MediaLine) -> Vec<Self> {
        let lines = extract_cryptos(media).into_iter();
        lines.map(|(tag, suite, params)| Self { tag, suite, params }).collect()
    }

    /// The suite it names, where it is one of `suites`.
    pub(super) fn suite_of(&self, suites: &[Suite]) -> Option<Suite> {
        Suite::from_name(&self.suite).filter(|suite| suites.contains(suite))
    }

    /// The key it states under `suite`.
    pub(super) fn key(&self, suite: Suite) -> Result<MasterKey, SdesError> {
        srtp::sdes::read(suite, &self.params).map(|read| read.key)
    }
}

/// The first line of `lines` whose suite is one of `suites` and whose key
/// reads and is none the party `drew`: the one an answer takes.
pub(super) fn first_taken<'l>(
    lines: &'l [Line],
    suites: &[Suite],
    drew: impl Fn(&MasterKey) -> bool,
) -> Option<(&'l Line, Suite)> {
    let taken = |line: &'l Line| Some((line, line.suite_of(suites)?));
    let may_be = |(line, suite): &(&Line, Suite)| line.key(*suite).is_ok_and(|key| !drew(&key));
    lines.iter().filter_map(taken).find(may_be)
}

/// What a description states of its first audio stream.
pub(super) struct Stated {
    transport: String,
    pub(super) lines: Vec<Line>,
    pub(super) rtp: Option<SocketAddr>,
    refused: bool,
}

impl Stated {
    pub(super) fn of(description: &[u8]) -> Option<Self> {
        let stream = first_audio_stream(description)?;
        let doc = parse_sdp_body(description)?;
        let media = doc.media.get(stream.media_line)?;
        Some(Self {
            transport: media.transport.clone(),
            lines: Line::of(media),
            rtp: stream.rtp,
            refused: stream.refused,
        })
    }

    /// Why it can secure nothing, its profile first.
    fn unsecured(&self) -> Option<KeyFault> {
        let transport = &self.transport;
        if secured(transport) == Some(transport.to_ascii_uppercase().as_str()) {
            return self.lines.is_empty().then(|| KeyFault::of("no-key", "no crypto line"));
        }
        let kind = if plain(transport).is_some() { "plain-profile" } else { "other-profile" };
        Some(KeyFault::of(kind, format!("{transport} where the media is SRTP")))
    }
}

/// A settled exchange: the suite, and each side's line.
pub(super) struct Settled {
    pub(super) suite: Suite,
    pub(super) own: Line,
    pub(super) far: Line,
}

/// What the system's `answer` settles of the party's `offer`; nothing where
/// it refuses the stream. No key the party `drew` is the system's.
pub(super) fn of_answer(
    offer: &Stated,
    answer: &Stated,
    drew: impl Fn(&MasterKey) -> bool,
) -> Option<Result<Settled, KeyFault>> {
    if answer.refused || offer.refused {
        return None;
    }
    if let Some(fault) = answer.unsecured() {
        return Some(Err(fault));
    }
    Some(of_answer_lines(&offer.lines, &answer.lines, drew))
}

fn of_answer_lines(
    offered: &[Line],
    answered: &[Line],
    drew: impl Fn(&MasterKey) -> bool,
) -> Result<Settled, KeyFault> {
    let listed = |of: fn(&Line) -> &str| offered.iter().map(of).collect::<Vec<_>>().join(", ");
    let [far] = answered else {
        let detail = format!("{} crypto lines in an answer", answered.len());
        return Err(KeyFault::of("several-keys", detail));
    };
    if !offered.iter().any(|own| own.suite.eq_ignore_ascii_case(&far.suite)) {
        let detail = format!("{} where {} were offered", far.suite, listed(|l| &l.suite));
        return Err(KeyFault::of("suite-not-offered", detail));
    }
    let under = offered.iter().find(|own| own.tag == far.tag);
    let Some(own) = under.filter(|own| own.suite.eq_ignore_ascii_case(&far.suite)) else {
        let detail = match under {
            Some(own) => format!("tag {} with {}, offered with {}", far.tag, far.suite, own.suite),
            None => format!("tag {} answers none of {}", far.tag, listed(|l| &l.tag)),
        };
        return Err(KeyFault::of("changed-tag", detail));
    };
    let suite = Suite::from_name(&own.suite).ok_or_else(|| unknown(&own.suite))?;
    if drew(&far.key(suite).map_err(unreadable)?) {
        return Err(own_key());
    }
    Ok(Settled { suite, own: own.clone(), far: far.clone() })
}

/// What the party's `answer` settles of the system's `offer`.
pub(super) fn of_offer(offer: &Stated, answer: &Stated, suites: &[Suite]) -> Option<Settled> {
    let own = answer.lines.first().filter(|_| !answer.refused)?;
    let far = offer.lines.iter().find(|far| far.tag == own.tag)?;
    Some(Settled { suite: far.suite_of(suites)?, own: own.clone(), far: far.clone() })
}

/// What is wrong with the system's `offer` to a party of `suites`: why it
/// takes no key of it, or a key in it that the party `drew`, beside one it may
/// take too.
pub(super) fn fault_of(
    offer: &Stated,
    suites: &[Suite],
    drew: impl Fn(&MasterKey) -> bool,
) -> Option<KeyFault> {
    if offer.refused {
        return None;
    }
    if let Some(fault) = offer.unsecured() {
        return Some(fault);
    }
    let keys = offer.lines.iter().filter_map(|line| line.key(line.suite_of(suites)?).ok());
    if keys.into_iter().any(|key| drew(&key)) {
        return Some(own_key());
    }
    if first_taken(&offer.lines, suites, drew).is_some() {
        return None;
    }
    let unread = offer.lines.iter().filter_map(|line| line.key(line.suite_of(suites)?).err());
    Some(unread.map(unreadable).next().unwrap_or_else(|| {
        let offered: Vec<&str> = offer.lines.iter().map(|line| line.suite.as_str()).collect();
        let own: Vec<&str> = suites.iter().map(|suite| suite.name()).collect();
        let detail =
            format!("{} offered where the lane has {}", offered.join(", "), own.join(", "));
        KeyFault::of("no-suite", detail)
    }))
}

fn own_key() -> KeyFault {
    KeyFault::of("own-key", "a key the party states for what it sends itself")
}

fn unknown(suite: &str) -> KeyFault {
    KeyFault::of("suite-not-offered", suite)
}

/// The kind of a key that does not read: several keys in one line are told
/// apart (RFC 4568 §6.1).
fn unreadable(why: SdesError) -> KeyFault {
    let kind = if why == SdesError::SeveralKeys { "several-keys" } else { "unreadable-key" };
    KeyFault::of(kind, why.to_string())
}
