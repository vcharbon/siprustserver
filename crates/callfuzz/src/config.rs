//! The knobs of a fuzz run, as the caller states them.

/// What a fuzz run draws and how far it may push a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuzzConfig {
    /// The run's seed: with the call's token, each call's ([`crate::call_seed`]).
    pub run_seed: u64,
    /// Replay one call: every call draws this seed instead of its own.
    pub call_seed: Option<u64>,
    /// Percent of calls carrying hostile headers and odd INFO bodies.
    pub payload_pct: u64,
    /// Percent of odd INFOs requiring an extension no party implements: of
    /// their UAS (`Require`), or, on a path through a proxy, of the proxy
    /// (`Proxy-Require`), which a UAS ignores.
    pub unknown_require_pct: u64,
    /// Percent of odd INFOs whose body the peer's UA cannot process, so
    /// refuses 415 ([`scenario_harness::actor::media_types`]).
    pub unprocessable_pct: u64,
    /// The calls cross a proxy that Record-Routes.
    pub proxied: bool,
    /// Percent of calls whose goal dwells are jittered.
    pub jitter_pct: u64,
    /// Percent of calls whose offer mode and body framings are drawn.
    pub offer_pct: u64,
    /// Percent of calls whose caller holds an ACK to a 2xx, and, drawn apart,
    /// whose parties hold or refuse the renegotiations they take.
    pub hold_pct: u64,
    /// A party drawn to answer renegotiations late may refuse them too.
    pub refuse: bool,
    /// The longest drawn PRACK hold. The default, 3000 ms, is past the
    /// provisional's third re-send at T1 = 500 ms and inside the 64·T1 its
    /// sender re-sends it for (RFC 3262 §3); a call whose answer timing its
    /// expected ending derives from states a shorter one.
    pub prack_hold_max_ms: u64,
    /// Bytes the fuzzer may add to one INVITE's headers, so the message stays
    /// inside the receiver's size bound with room for what a proxy adds.
    pub header_budget: usize,
    /// Bodies an RFC refuses may be drawn (a multipart boundary outside
    /// RFC 2046 §5.1.1's `bcharsnospace`).
    pub illegal: bool,
    /// Every held callee rings a drawn provisional train.
    pub train: bool,
    /// Provisionals in one callee's train, at most.
    pub train_max: usize,
    /// Each call's draw is written to stderr as one `FUZZ-DRAW` line.
    pub log_draws: bool,
    /// The roles that send no odd INFO: a call that refuses a party's INFO.
    pub quiet: &'static [&'static str],
    /// The fields of an initial INVITE a payload call may draw into
    /// ([`crate::identity`]).
    pub targets: Targets,
    /// The name-addr headers ([`AddrForm`](sip_message::header::AddrForm)
    /// `name-addr / addr-spec`) a payload call may add, each with a drawn
    /// display name and user.
    pub addr_headers: &'static [&'static str],
    /// The free-text headers (an extension header, `Subject`, `Organization`)
    /// a payload call may add, each with a drawn value.
    pub text_headers: &'static [&'static str],
    /// The drawn names and values may hold every character their grammar
    /// slot allows ([`crate::chars`]).
    pub all_chars: bool,
    /// A drawn framing may be a hand-framed multipart body under lawful
    /// oddities ([`scenario_harness::actor::ugly_framing`]).
    pub ugly_bodies: bool,
    /// The chance in a hundred each party has a video stream it offers or
    /// accepts ([`scenario_harness::actor::Video`]).
    pub video_pct: u64,
    /// The chance in a hundred each party states PCMU, PCMA and
    /// telephone-event as its audio codecs ([`scenario_harness::actor::Codecs`]).
    pub codec_pct: u64,
    /// The chance in a hundred each party's 2xx states no description where
    /// its reliable provisional answered the offer
    /// ([`scenario_harness::actor::MediaState::with_bare_final`]).
    pub bare_final_pct: u64,
    /// The chance in a hundred one party of the call breaks its own `o=`
    /// continuity once ([`scenario_harness::actor::OriginBreak`]): a
    /// non-compliance the audit waives on that party alone.
    pub origin_break_pct: u64,
    /// A payload call's INVITE may spell its header block under lawful
    /// oddities ([`scenario_harness::head_quirks`]).
    pub odd_heads: bool,
    /// Each party may decorate its in-dialog requests and its responses with
    /// extension headers and an odd header block
    /// ([`scenario_harness::decoration`]).
    pub decorations: bool,
    /// The network loses copies: a drawn instant that must follow a delivery
    /// waits past its recovery (a CANCEL past [`crate::CANCEL_AFTER_LOSS`]).
    pub lossy: bool,
    /// Some parties are echo peers, sending a message again on each reaction
    /// to it: on such a run, as on a lossy one, a stray goes at most 2 s past
    /// the call's end (`crate::stray`).
    pub echoes: bool,
    /// Percent of parties behind a port-translating NAT: each names a sent-by
    /// port it does not listen on and asks for `rport`, so the stack they reach
    /// answers at the source (RFC 3581 §4).
    pub nat_pct: u64,
    /// Percent of parties stating their Contact under a drawn form: display
    /// name, user-part parameter, URI and header parameters, which the stack
    /// carries back unchanged as their remote target (`crate::contact`).
    pub contact_pct: u64,
    /// Percent of calls whose fields that accept a tel URI may each take one
    /// (`crate::tel`).
    pub tel_pct: u64,
    /// Percent of calls whose parties send strays during the call, and, drawn
    /// apart, once their dialog ended (`crate::stray`).
    pub stray_pct: u64,
    /// Percent of calls one party of which copies its final, INVITE or ACK
    /// off the system's transaction hold (`crate::copies`); none unless a lane
    /// asks. A copy is judged
    /// by every datagram its party receives: never on a lane that absorbs a
    /// repeated ACK ahead of the party (`loadgen::mux`).
    pub copy_pct: u64,
    /// Percent of two-party calls whose caller re-attempts its INVITE once
    /// the call ended (`crate::reattempt`); none unless a lane asks, and
    /// never on a run whose network loses, delays or echoes.
    pub reattempt_pct: u64,
}

/// The fields of an initial INVITE the fuzzer may draw into, beyond its
/// hostile extension headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Targets {
    /// The From display name.
    pub from: bool,
    /// The To display name.
    pub to: bool,
    /// A preloaded `Route` naming the request's first hop (RFC 3261 §8.1.2).
    pub route: bool,
    /// The wire spelling of the headers the stack writes: compact forms and
    /// any case (RFC 3261 §7.3.1, §7.3.3).
    pub names: bool,
}

impl Targets {
    /// Every target.
    pub const ALL: Targets = Targets { from: true, to: true, route: true, names: true };
    /// No target.
    pub const NONE: Targets = Targets { from: false, to: false, route: false, names: false };

    /// The targets a comma list names among `from`, `to`, `route` and
    /// `names`; `none` alone names none. Any other word, and `none` beside
    /// another, is refused.
    pub fn parse(list: &str) -> Result<Self, String> {
        let words: Vec<&str> = list.split(',').map(str::trim).filter(|w| !w.is_empty()).collect();
        if words.contains(&"none") && words.len() > 1 {
            return Err(format!("{list:?}: none stands alone"));
        }
        let mut targets = Targets::NONE;
        for word in words {
            match word {
                "from" => targets.from = true,
                "to" => targets.to = true,
                "route" => targets.route = true,
                "names" => targets.names = true,
                "none" => {}
                other => {
                    return Err(format!("{other:?} is none of from, to, route, names and none"))
                }
            }
        }
        Ok(targets)
    }
}

impl Default for FuzzConfig {
    /// Run seed 1, payloads on half the calls, jitter on 70 %, offer modes and
    /// framings on half, a held ACK on a fifth, an `o=` break on one call in
    /// twenty, strays on one in ten, no late copy, no re-attempt, a 6000-byte
    /// header budget, legal messages only, no trains unless asked (30 at most),
    /// every target, `P-Asserted-Identity` as the name-addr header, no
    /// free-text header, no all-chars values, hand-framed multipart bodies, odd header blocks, decorated dialogs,
    /// every party free to send an odd INFO, a network that loses nothing.
    fn default() -> Self {
        FuzzConfig {
            run_seed: 1,
            call_seed: None,
            payload_pct: 50,
            jitter_pct: 70,
            unknown_require_pct: 25,
            unprocessable_pct: 20,
            proxied: false,
            offer_pct: 50,
            hold_pct: 20,
            refuse: true,
            prack_hold_max_ms: 3000,
            header_budget: 6000,
            illegal: false,
            train: false,
            train_max: 30,
            log_draws: false,
            quiet: &[],
            targets: Targets::ALL,
            addr_headers: &["P-Asserted-Identity"],
            text_headers: &[],
            all_chars: false,
            ugly_bodies: true,
            video_pct: 20,
            codec_pct: 20,
            bare_final_pct: 30,
            origin_break_pct: 5,
            odd_heads: true,
            decorations: true,
            lossy: false,
            echoes: false,
            nat_pct: 20,
            contact_pct: 30,
            tel_pct: 20,
            stray_pct: 10,
            copy_pct: 0,
            reattempt_pct: 0,
        }
    }
}

impl FuzzConfig {
    /// The seed the call of `token` draws from.
    pub fn seed_of(&self, token: &str) -> u64 {
        crate::call_seed(self.run_seed, self.call_seed, token)
    }
}
