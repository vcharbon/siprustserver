//! What a `query` or `delete` reply lets be known of a side's RTP apart from its
//! RTCP. The relay counts a party's RTCP among its RTP stream's packets where it
//! comes on the RTP port (RFC 5761), and its RTP alone by SSRC, of which it keeps a
//! bounded number: a figure these do not settle is `None`, and so is one of the
//! wrong type, which fails no release.

use crate::bencode::{Dict, Value};
use crate::reply::Count;
use crate::request::{CALLEE_TAG, CALLER_TAG};

/// The SSRCs a media keeps, as rtpengine 26.3.1.5 does, one of a datagram it refused
/// included: a list as long may have lost its oldest.
const SSRCS_KEPT: usize = 20;

/// What one side's party sent in RTP.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Heard {
    /// Its RTP, each source it sent a packet from and in all.
    pub rtp: Option<(Count, Vec<Source>)>,
    /// The last second it came, in UNIX seconds: `None` too where it cannot be told
    /// from an offer, an answer or RTCP.
    pub last: Option<i64>,
    /// What the party said in RTCP of the media the relay sends it; `None`: nothing
    /// the relay could judge, which takes the reports of both parties.
    pub reported: Option<Reported>,
}

/// The packets of one SSRC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source {
    pub ssrc: u32,
    pub packets: u64,
}

/// The mean of what `samples` receiver reports said.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reported {
    pub loss_percent: u64,
    pub jitter_ms: u64,
    pub samples: u64,
}

/// What the caller's tag and the callee's sent; `None`: no such tag.
pub fn heard(body: &Dict<'_>) -> (Option<Heard>, Option<Heard>) {
    let signalled = body.get("last signal").and_then(Value::as_int);
    let of = |tag| {
        let tag = body.get("tags")?.as_dict()?.get(tag)?.as_dict()?;
        Some(side(tag, signalled))
    };
    (of(CALLER_TAG), of(CALLEE_TAG))
}

fn side(tag: &Dict<'_>, signalled: Option<i64>) -> Heard {
    let Some(medias) = tag.get("medias").and_then(Value::as_list) else {
        return Heard::default();
    };
    let Some(read) = medias.iter().map(media).collect::<Option<Vec<Media>>>() else {
        return Heard { reported: reported(medias), ..Heard::default() };
    };
    let (mut all, mut sources) = (Count::default(), Vec::new());
    let (mut streams, mut last) = (0_u64, None);
    for media in read {
        for (source, count) in media.sources.into_iter().filter(|(_, count)| count.packets > 0) {
            all.add(count);
            sources.push(source);
        }
        streams = streams.saturating_add(media.stream);
        last = last.max(media.last);
    }
    let all_rtp = all.packets > 0 && all.packets == streams;
    let told = |last: &i64| all_rtp && signalled.is_some_and(|signalled| *last > signalled);
    Heard { rtp: Some((all, sources)), last: last.filter(told), reported: reported(medias) }
}

/// The RTP of one media.
struct Media {
    sources: Vec<(Source, Count)>,
    /// The packets of its RTP streams, and the last of their seconds.
    stream: u64,
    last: Option<i64>,
}

/// `None` where the SSRCs listed are not all those the party sent from.
fn media(value: &Value<'_>) -> Option<Media> {
    let media = value.as_dict()?;
    let sources = ssrcs(media)?.iter().map(source).collect::<Option<Vec<_>>>()?;
    let (mut stream, mut last) = (0_u64, None);
    for value in media.get("streams")?.as_list()? {
        let value = value.as_dict()?;
        let flags = value.get("flags")?.as_list()?;
        if flags.iter().any(|flag| flag.as_bytes() == Some(b"RTP")) {
            stream = stream.saturating_add(count(value.get("stats")?)?.packets);
            last = last.max(value.get("last packet").and_then(Value::as_int));
        }
    }
    let complete = sources.len() < SSRCS_KEPT && (!sources.is_empty() || stream == 0);
    complete.then_some(Media { sources, stream, last })
}

fn ssrcs<'v, 'a>(media: &'v Dict<'a>) -> Option<&'v [Value<'a>]> {
    media.get("ingress SSRCs")?.as_list()
}

fn source(value: &Value<'_>) -> Option<(Source, Count)> {
    let ssrc = u32::try_from(value.as_dict()?.get("SSRC")?.as_int()?).ok()?;
    let count = count(value)?;
    Some((Source { ssrc, packets: count.packets }, count))
}

fn count(value: &Value<'_>) -> Option<Count> {
    let value = value.as_dict()?;
    Some(Count { packets: number(value, "packets")?, bytes: number(value, "bytes")? })
}

fn number(value: &Dict<'_>, key: &str) -> Option<u64> {
    u64::try_from(value.get(key)?.as_int()?).ok()
}

/// What the party of `medias` reported. The relay files it under the SSRC the
/// party sends from, with the average of its samples.
fn reported(medias: &[Value<'_>]) -> Option<Reported> {
    let listed = medias.iter().filter_map(|media| ssrcs(media.as_dict()?)).flatten();
    let averages = listed.filter_map(|ssrc| {
        let average = ssrc.as_dict()?.get("average MOS")?.as_dict()?;
        let samples = number(average, "samples")?;
        Some((number(average, "packet loss")?, number(average, "jitter")?, samples))
    });
    let (mut loss, mut jitter, mut samples) = (0_u64, 0_u64, 0_u64);
    for (of_loss, of_jitter, of_samples) in averages {
        loss = loss.saturating_add(of_loss.saturating_mul(of_samples));
        jitter = jitter.saturating_add(of_jitter.saturating_mul(of_samples));
        samples = samples.saturating_add(of_samples);
    }
    let (loss_percent, jitter_ms) = (loss.checked_div(samples)?, jitter.checked_div(samples)?);
    Some(Reported { loss_percent, jitter_ms, samples })
}
