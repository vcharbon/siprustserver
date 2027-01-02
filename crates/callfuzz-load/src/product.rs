//! The `callfuzz-loadgen` product: the fuzzed shapes behind loadgen's
//! command, and the run's draws written beside its records.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use callfuzz::failover::FAILOVER_ID;
use callfuzz::out::parse_seed;
use callfuzz::{lost_message, stable_hash, wrapped_shapes, FuzzConfig, Gap, Only, Policy, Stretch};
use e2e_model::ShapeRegistry;
use loadgen::app::{Args, Product, RunLayout};
use loadgen::{Beside, CallFaults, FaultsOf};
use pivot_replay::spec::JudgedBy;
use scenario_harness::actor::Branch;
use sip_message::exchange::EXCHANGE_FAULTS_MAX;
use sip_net::RealSignalingNetwork;

use crate::cells::{self, Cells, Filter, CELL_ID};
use crate::failover::{self, Failovers};
use crate::srtp_ends;
use crate::talking::Talking;

/// The command's product.
#[derive(Default)]
pub struct Fuzzed {
    /// The run's draw and its cells, which its shape places and its audio and
    /// its network follow; made with the registry.
    run: OnceLock<(FuzzConfig, Arc<Cells>)>,
    failovers: OnceLock<Arc<Failovers>>,
}

impl Fuzzed {
    fn run(&self) -> Result<&(FuzzConfig, Arc<Cells>), String> {
        self.run.get().ok_or_else(|| "the run's shapes come first".into())
    }
}

/// The flags the fuzzer adds.
#[derive(clap::Args, Debug)]
pub struct FuzzFlags {
    /// The run seed: the nth `fz_cell` call of two runs of one seed is the
    /// same call (decimal or 0x hex).
    #[arg(long, default_value = "1")]
    pub fuzz_seed: String,
    /// Replay one call: every call draws this seed.
    #[arg(long)]
    pub fuzz_call_seed: Option<String>,
    /// The cells `fz_cell` draws among, in the words of a draw:
    /// `then=reinvite|hold,talk=short,end!=ack-withheld`. No call it places is
    /// transferred. The values of `end`: caller-bye, callee-bye,
    /// cancel-before-1xx, cancel-crossing-1xx, cancel-after-1xx,
    /// cancel-then-early-bye, cancel-crossing-final, cancel-after-final,
    /// ack-withheld, bye-before-ack, prack-withheld, bye-crossing-ack,
    /// keepalive-unanswered, prack-unanswered.
    #[arg(long, default_value = "")]
    pub fuzz_cells: String,
    /// The rate of one dimension of the draw, `<word>=<percent>`, repeatable;
    /// `all`, `audio` and `signalling` state those of a kind, a later word
    /// its own. `lost-message=100` has every call lose the first copy of one
    /// message, named in its draw (`lost-message:2xx@caller`, `:unsent` after it
    /// where the call sends none): invite, 100, reliable-18x, prack, prack-200,
    /// 2xx, ack-2xx, non-2xx, ack-non-2xx, cancel, bye or re-invite; 1,500 calls
    /// lose each on each leg. Under any loss, this one or `--drop-rate`, `reattempt` is not drawn.
    #[arg(long)]
    pub fuzz_rate: Vec<String>,
    /// Keep only this of each call's draw, in the words the draw prints,
    /// repeatable: a dimension (`jitter`), a party's part of one
    /// (`contact(bob)`) or a piece (`decor(bob):cseq-tab`, `lost-message:bye`);
    /// `none` alone keeps no dimension. What is kept is as it was drawn, but
    /// the jitter once a `cancel`, `refer` or `move` is taken out, the digits
    /// once a `source`, `leap`, `silence` or `marker` is, and the instant of a
    /// `cancel` or a `stray-late` once the call loses no message any more. A
    /// callee held, its train and the words of `fz_failover` stay whatever is
    /// kept.
    #[arg(long)]
    pub fuzz_only: Vec<String>,
    /// The drawn names and values may hold every character their grammar
    /// slot allows.
    #[arg(long)]
    pub fuzz_all_chars: bool,
    /// Every held callee rings a drawn train of provisionals.
    #[arg(long)]
    pub fuzz_train: bool,
    /// The refusals of its first destination the system tries the second one
    /// after, for `fz_failover`; it relays any other to the caller, and tries
    /// the second after a first one that answers nothing or rings too long.
    /// A draw of `fz_failover` says how the first fails (`1st=`, `kept-<status>`
    /// a refusal it relays), what it sent before (`before=`), what crosses the switch (`cross=`), what the second
    /// does (`2nd=`) and what a party then asks of the answered call (`then=`, `by=`).
    #[arg(long, value_delimiter = ',', default_value = FAILOVER_ON)]
    pub fuzz_failover_on: Vec<u16>,
    /// The draw fair to a system under test you do not run: without what one
    /// may fail while every RFC allows what it did. Left out:
    /// `end=keepalive-unanswered` (no RFC asks for a ping of the dialog),
    /// `end=prack-unanswered` (how the call then ends is the system's choice),
    /// `copy` (timed off the system's transaction holds), `nat` (RFC 3581),
    /// `origin-break` (a party breaks its `o=` line, which a system that relays
    /// descriptions passes on) and the probes of the dialog (a system may
    /// answer in the peer's place). A `--fuzz-rate` holds over it: `copy=5`,
    /// `nat=20` or `origin-break=5` puts that one back. So does a `=` term of
    /// `--fuzz-cells`: an `end=` that names every ending to draw, joined by
    /// `|`; a `!=` term leaves out more. For the probes, in place of this flag:
    /// `--fuzz-cells 'end!=keepalive-unanswered|prack-unanswered' --fuzz-rate
    /// nat=0 --fuzz-rate origin-break=0`.
    #[arg(long)]
    pub fuzz_black_box: bool,
    /// The parties of a `fz_cell` call do not probe their dialog, for an
    /// element that answers an in-dialog request in the peer's place.
    #[arg(long)]
    pub fuzz_no_probe: bool,
    /// Every `fz_cell` call drawn out, in the words `ring-ms=5000,talk-ms=3000,rings=4,infos=2`:
    /// the callee answers no sooner than 5 s after it rang, the BYE goes no
    /// sooner than 3 s after the act before it, the callee rings 4 times more
    /// and the party that hangs up first sends 2 INFOs. No callee rings a train.
    #[arg(long)]
    pub fuzz_stretch: Option<Stretch>,
    /// The parties of a `fz_cell` call talk, and what each heard is written in
    /// this directory, which `callfuzz-out judge` reads. Every call must be recorded (`--background-record-every 1`).
    #[arg(long)]
    pub fuzz_audio: Option<PathBuf>,
    /// How far apart the changes of a call that carries audio come, of what a
    /// party says and of the session it signals: milliseconds, or the range
    /// `<from>-<to>` each gap is drawn from. A signalled change waits for the
    /// one before it to complete, and its gap runs from there.
    #[arg(long, default_value_t = Gap::DEFAULT)]
    pub change_gap_ms: Gap,
    /// The longest wait, in milliseconds, a call judged by its packets may hold;
    /// where none is stated only a listener's quality fails it.
    #[arg(long)]
    pub hold_within_ms: Option<u64>,
    /// What a party heard is judged by: `packets` where the element relays
    /// RTP as it is, `audio` where it writes its own.
    #[arg(long, default_value = "packets", value_parser = judged_by)]
    pub fuzz_audio_by: JudgedBy,
    /// The end of each call whose media is SRTP, its keys in its descriptions
    /// (RFC 4568), `<caller|called>` or with its suites in order,
    /// `caller=AEAD_AES_128_GCM,AES_CM_128_HMAC_SHA1_80`; repeatable. Read where
    /// the parties talk (`--fuzz-audio`). No numbering leaps unless
    /// `--fuzz-rate leap=` says so.
    #[arg(long)]
    pub fuzz_srtp: Vec<String>,
}

fn judged_by(text: &str) -> Result<JudgedBy, String> {
    match text {
        "packets" => Ok(JudgedBy::Packets),
        "audio" => Ok(JudgedBy::Audio),
        _ => Err("neither packets nor audio".into()),
    }
}

fn seed(text: &str) -> Result<u64, String> {
    parse_seed(text).ok_or(format!("{text:?} is no seed"))
}

/// [`EXCHANGE_FAULTS_MAX`], as a flag states it.
const FAULTS_MAX: &str = "2";
const _: () = assert!(EXCHANGE_FAULTS_MAX == 2);

/// [`callshapes::failover::FAILOVER_ON`], as a flag states it.
const FAILOVER_ON: &str = "408,480,500,502,503,504";

impl FuzzFlags {
    /// The cells the flags keep, fuzzed under `config`.
    fn cells(&self, config: FuzzConfig) -> Result<Cells, String> {
        Cells::new(&Filter::parse(&self.fuzz_cells)?, config)
    }

    /// The configuration the flags state, over the fuzzer's defaults or its
    /// [`FuzzConfig::black_box`]; no audio is drawn where none is said, and no
    /// numbering leaps under SRTP, which numbers no packet half a turn ahead
    /// (RFC 3711 §3.3.1), unless a rate states it.
    pub fn config(&self) -> Result<FuzzConfig, String> {
        let base = match self.fuzz_black_box {
            true => FuzzConfig::black_box(),
            false => FuzzConfig::default(),
        };
        let mut config = FuzzConfig {
            run_seed: seed(&self.fuzz_seed)?,
            only: Only::parse(&self.fuzz_only)?,
            call_seed: self.fuzz_call_seed.as_deref().map(seed).transpose()?,
            all_chars: self.fuzz_all_chars,
            train: self.fuzz_train && self.fuzz_stretch.is_none(),
            change_gap: self.change_gap_ms,
            probe: base.probe && !self.fuzz_no_probe,
            stretch: self.fuzz_stretch.unwrap_or_default(),
            ..base
        };
        if !self.fuzz_srtp.is_empty() {
            config.rates.state("leap=0")?;
        }
        for rate in &self.fuzz_rate {
            config.rates.state(rate)?;
        }
        if self.fuzz_audio.is_none() {
            config.rates.state("audio=0")?;
        }
        Ok(config)
    }
}

/// What the fuzzer may change on a shipped shape: hold its callees and draw a
/// CANCEL where the shape is a plain answered call, the common draws alone on
/// any other. A shape that needs a decision engine's reroute or an
/// authorized transfer is left out: an element that routes by its own
/// configuration places neither.
fn policy(id: &str) -> Option<Policy> {
    let refers = id.starts_with("refer") || id.contains("rerout") || id.starts_with("reroute");
    if refers || id == "long_call" || id == "options_hold" {
        return None;
    }
    let plain = matches!(id, "basic_call" | "reinvite");
    let cancel_endings = plain.then_some(Branch::CANCEL_RACES);
    Some(Policy { cancel_endings, callee_reliable: false, callee_roles: &["bob"] })
}

impl Product for Fuzzed {
    type Flags = FuzzFlags;

    fn name(&self) -> &'static str {
        "callfuzz-loadgen"
    }

    fn about(&self) -> &'static str {
        "The load generator, its calls drawn by the seeded call fuzzer"
    }

    fn flag_defaults(&self) -> &'static [(&'static str, &'static str)] {
        &[("exchange_faults_max", FAULTS_MAX)]
    }

    /// The parties send again what the network lost, as RFC 3261 §17 has every
    /// UA do, unless a mix entry says otherwise.
    fn configure(&self, flags: &FuzzFlags, args: &mut Args) -> Result<(), String> {
        args.auto_retransmit = true;
        args.explicit.insert("auto_retransmit".into());
        let config = flags.config()?;
        Failovers::new(&flags.fuzz_failover_on, config)?;
        srtp_ends::read(&flags.fuzz_srtp)?;
        flags.cells(config).map(|_| ())
    }

    /// The draw follows the network of `layout`.
    fn registry(&self, flags: &FuzzFlags, layout: &RunLayout<'_>) -> Result<ShapeRegistry, String> {
        let (lossy, echoes) = (layout.lossy, layout.echoes);
        let config = FuzzConfig { lossy, echoes, ..flags.config()? };
        let cells = Arc::new(flags.cells(config)?);
        let (config, cells) = self.run.get_or_init(|| (config, cells)).clone();
        let failovers = Arc::new(Failovers::new(&flags.fuzz_failover_on, config)?);
        let failovers = self.failovers.get_or_init(|| failovers).clone();
        let shipped = ShapeRegistry::with_defaults();
        let mut shapes = wrapped_shapes(&shipped, config, policy);
        shapes.push(cells::shape().load_shared(cells));
        shapes.push(failover::shape().load_shared(failovers));
        let mut registry = ShapeRegistry::empty();
        for shape in shapes {
            registry.register(shape);
        }
        Ok(registry)
    }

    fn beside(&self, flags: &FuzzFlags) -> Result<Option<Arc<dyn Beside>>, String> {
        let Some(dir) = &flags.fuzz_audio else { return Ok(None) };
        let network = Arc::new(RealSignalingNetwork::new());
        let talking = Talking::new(self.run()?.1.clone(), flags.fuzz_audio_by, network, dir)?;
        let talking = talking.secured(srtp_ends::read(&flags.fuzz_srtp)?);
        Ok(Some(Arc::new(talking.holding_within(flags.hold_within_ms))))
    }

    /// Each call's faults follow from its own seed, its lost message among
    /// them ([`lost_message`]).
    fn faults(&self, _: &FuzzFlags) -> Result<Option<FaultsOf>, String> {
        let (config, cells) = self.run()?.clone();
        let failovers = self.failovers.get().ok_or("the run's shapes come first")?.clone();
        Ok(Some(Arc::new(move |shape, token| {
            let (seed, config) = match shape {
                CELL_ID => (cells.coming(token), config),
                FAILOVER_ID => (failovers.coming(token), callfuzz::failover::config(config)),
                _ => (config.seed_of(token), config),
            };
            let lost = lost_message(seed, &config);
            CallFaults { seed: seed ^ stable_hash("network"), lost }
        })))
    }
}

#[cfg(test)]
#[path = "product_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "product_calls_tests.rs"]
mod calls_tests;
