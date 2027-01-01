//! The keys of a secured side, test keys all, the requests about one written
//! out as the relay was proved to take them (rtpengine 26.3.1.5), and the
//! replies it gives.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use b2bua::anchor::{
    AnchorSideId, Direction, Far, FarKeys, FarSecurity, KeyRef, Open, Renew, SideSecurity,
    SrtpSuite,
};
use sip_message::sdp_sealed::KeyHandle;
use srtp::{sdes, MasterKey, Suite};

use crate::relay::{at, s, Bench, Received};

pub const SESSION: &str = "example-1";
/// Nobody's address: what a side told closed is at.
pub const NOWHERE: &str = "0.0.0.0:9";

const STATIC: &str = "0 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18";
const DYNAMIC: &str = "96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 \
                       115 116 117 118 119 120 121 122 123 124 125 126 127";

/// The flags of a request to a side of every suite.
pub const OF_ALL: &str = "5:flagsl13:port latching13:strict source7:recrypt\
    26:SDES-only-AEAD_AES_256_GCM26:SDES-only-AEAD_AES_128_GCM33:SDES-only-AES_CM_128_HMAC_SHA1_80\
    68:SDES-order:AEAD_AES_256_GCM;AEAD_AES_128_GCM;AES_CM_128_HMAC_SHA1_80e";
/// The flags of a request to a side of SHA1-80 alone.
pub const OF_SHA1: &str = "5:flagsl13:port latching13:strict source7:recrypt\
    33:SDES-only-AES_CM_128_HMAC_SHA1_8034:SDES-order:AES_CM_128_HMAC_SHA1_80e";
/// The flags of a request to a side of both GCM suites.
pub const OF_GCM: &str = "5:flagsl13:port latching13:strict source7:recrypt\
    26:SDES-only-AEAD_AES_256_GCM26:SDES-only-AEAD_AES_128_GCM\
    44:SDES-order:AEAD_AES_256_GCM;AEAD_AES_128_GCMe";

/// The key of `suite` numbered `n`, unlike any other's.
pub fn key(suite: SrtpSuite, n: u8) -> Arc<MasterKey> {
    let suite = Suite::from_name(suite.name()).unwrap();
    let octets = |len: usize| -> Vec<u8> { (1..=len as u8).map(|o| o ^ (n << 2)).collect() };
    let key = MasterKey::new(suite, &octets(suite.key_len()), &octets(suite.salt_len()));
    Arc::new(key.unwrap())
}

/// `key` as a `crypto` attribute writes it.
pub fn params(key: &MasterKey) -> String {
    sdes::write(key).as_str().to_owned()
}

/// The line of the key numbered `n` of `suite`, under `tag`.
pub fn line(tag: u32, suite: SrtpSuite, n: u8) -> String {
    format!("a=crypto:{tag} {} {}\r\n", suite.name(), params(&key(suite, n)))
}

/// A line a suite of `suites`, tagged from 1, the keys numbered from `first`.
pub fn lines(suites: &[SrtpSuite], first: u8) -> String {
    (1..).zip(suites).map(|(tag, suite)| line(tag, *suite, first + tag as u8 - 1)).collect()
}

/// The description of nobody in `profile`, `direction` its flow.
pub fn nobody(profile: &str, direction: &str) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\n\
         m=audio 9 {profile} {STATIC} {DYNAMIC}\r\na={direction}\r\n"
    )
}

/// The description of the party at `rtp`, in `profile`, `lines` before its
/// `direction`.
pub fn party(rtp: &str, profile: &str, lines: &str, direction: &str) -> String {
    let (ip, port) = rtp.split_once(':').unwrap();
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} {profile} {STATIC}\r\n{lines}a={direction}\r\n"
    )
}

/// The request `command` whose session is [`SESSION`], from the tag `from` to
/// the tag `to` where one is named, its flags `flags`, the description `sdp`
/// of its sender, the other side described in `toward`.
pub fn request(
    command: &str,
    (from, to): (&str, Option<&str>),
    flags: &str,
    sdp: &str,
    toward: &str,
) -> String {
    let replace = if sdp.contains("m=audio 9 ") { "7:replacel12:zero addresse" } else { "" };
    let to = to.map(|to| format!("6:to-tag{}", s(to))).unwrap_or_default();
    format!(
        "d4:DTLS3:off7:call-id9:example-17:command{}17:endpoint-learning3:off{flags}\
         8:from-tag{}{replace}3:sdp{}{to}18:transport protocol{}e",
        s(command),
        s(from),
        s(sdp),
        s(toward)
    )
}

/// The reply describing a side at the relay's `port` in `profile`, by
/// `lines`.
pub fn granted(port: u16, profile: &str, lines: &str) -> String {
    let sdp = format!(
        "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\nm=audio {port} {profile} 0 101\r\n\
         c=IN IP4 0.0.0.0\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:101 /0\r\na=sendonly\r\na=rtcp:{}\r\n\
         {lines}",
        port + 1
    );
    format!("d3:sdp{}6:result2:oke", s(&sdp))
}

/// A session whose sides are secured under `caller` and `callee`, plain where
/// there is none.
pub fn opening(caller: &[SrtpSuite], callee: &[SrtpSuite]) -> Open {
    let mut open = Open::new(SESSION, "pair-1");
    open.caller.security = security(caller);
    open.callee.security = security(callee);
    open
}

pub fn security(suites: &[SrtpSuite]) -> SideSecurity {
    match suites {
        [] => SideSecurity::Plain,
        suites => SideSecurity::Secured { suites: suites.to_vec() },
    }
}

pub fn renewal(side: AnchorSideId, suites: &[SrtpSuite]) -> Renew {
    Renew { session: SESSION.to_owned(), side, security: security(suites) }
}

/// A side's party at `rtp`, in the clear.
pub fn plain(side: AnchorSideId, rtp: &str) -> Far {
    Far::new(SESSION, side, at(rtp), None, Direction::SendRecv)
}

/// A side's party at `rtp`, speaking under the key numbered `party`, the
/// relay under `ours`, which it named `tag`.
pub fn keyed(
    side: AnchorSideId,
    rtp: &str,
    suite: SrtpSuite,
    party: u8,
    (tag, ours): (u32, Arc<MasterKey>),
) -> Far {
    let named = |n: u8, key| KeyRef { handle: KeyHandle::new([n; 16], [0; 4]), key: Some(key) };
    let (party, ours) = (named(party, key(suite, party)), named(0xff, ours));
    let keys = FarKeys { suite, party, ours, relay_tag: tag };
    plain(side, rtp).with_security(FarSecurity::Secured(Some(keys)))
}

/// A secured side told closed.
pub fn closed(side: AnchorSideId) -> Far {
    let far = Far::new(SESSION, side, at(NOWHERE), None, Direction::Inactive);
    far.with_security(FarSecurity::Secured(None))
}

/// What `asked` of the port comes to, the relay answering each request it
/// sends with the next of `replies`, and those requests. `None`: nothing came
/// of it within 5 s of the last.
pub async fn scripted<T: Send + 'static>(
    bench: &Bench,
    asked: impl Future<Output = T> + Send + 'static,
    replies: &[String],
) -> (Option<T>, Vec<Received>) {
    let mut asked = tokio::spawn(asked);
    let mut sent = Vec::new();
    for reply in replies {
        tokio::select! {
            biased;
            ended = &mut asked => return (Some(ended.unwrap()), sent),
            request = bench.next() => {
                bench.reply(&request, reply).await;
                sent.push(request);
            }
        }
    }
    let ended = tokio::time::timeout(Duration::from_secs(5), &mut asked).await;
    asked.abort();
    sent.extend(bench.drained());
    (ended.ok().map(Result::unwrap), sent)
}

/// The dictionary of each of `requests`.
pub fn bodies(requests: &[Received]) -> Vec<String> {
    let body = |request: &Received| {
        let text = String::from_utf8(request.raw.clone()).unwrap();
        text.split_once(' ').unwrap().1.to_owned()
    };
    requests.iter().map(body).collect()
}
