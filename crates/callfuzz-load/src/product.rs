//! The `callfuzz-loadgen` product: the fuzzed shapes behind loadgen's
//! command, and the run's draws written beside its records.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use callfuzz::out::parse_seed;
use callfuzz::{wrapped_shapes, FuzzConfig, Gap, Policy};
use e2e_model::{ShapeDescriptor, ShapeRegistry};
use loadgen::app::{Args, Product, RunLayout};
use loadgen::Beside;
use pivot_replay::spec::JudgedBy;
use scenario_harness::actor::Branch;
use sip_net::RealSignalingNetwork;

use crate::cells::{Cells, Filter, CELL_ID};
use crate::talking::Talking;

/// The command's product.
#[derive(Default)]
pub struct Fuzzed {
    /// The run's cells, which its shape places and its audio follows.
    cells: OnceLock<Arc<Cells>>,
}

impl Fuzzed {
    fn cells(&self, flags: &FuzzFlags) -> Result<Arc<Cells>, String> {
        let filter = Filter::parse(&flags.fuzz_cells)?;
        let cells = Cells::new(&filter, flags.config()?, !flags.fuzz_no_probe)?;
        Ok(self.cells.get_or_init(|| Arc::new(cells)).clone())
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
    /// The cells `fz_cell` draws among: `then=reinvite|hold,xfer=none,
    /// end!=ack-withheld`, in the words of a draw.
    #[arg(long, default_value = "")]
    pub fuzz_cells: String,
    /// The rate of one dimension of the draw, `<word>=<percent>`, repeatable;
    /// `all`, `audio` and `signalling` state those of a kind, a later word
    /// its own.
    #[arg(long)]
    pub fuzz_rate: Vec<String>,
    /// The drawn names and values may hold every character their grammar
    /// slot allows.
    #[arg(long)]
    pub fuzz_all_chars: bool,
    /// Every held callee rings a drawn train of provisionals.
    #[arg(long)]
    pub fuzz_train: bool,
    /// The parties of a `fz_cell` call do not probe their dialog, for an
    /// element that answers an in-dialog request in the peer's place.
    #[arg(long)]
    pub fuzz_no_probe: bool,
    /// The parties of a `fz_cell` call that transfers nothing talk, and what
    /// each heard is written in this directory, which `callfuzz-out judge`
    /// reads. Every call must be recorded (`--background-record-every 1`).
    #[arg(long)]
    pub fuzz_audio: Option<PathBuf>,
    /// How far apart the changes of a call that carries audio come, of what a
    /// party says and of the session it signals: milliseconds, or the range
    /// `<from>-<to>` each gap is drawn from. A signalled change waits for the
    /// one before it to complete, and its gap runs from there.
    #[arg(long, default_value_t = Gap::DEFAULT)]
    pub change_gap_ms: Gap,
    /// A call judged by its packets fails where a listener waits longer than this,
    /// in milliseconds, for audio it is owed, or a way an offer closed carries
    /// audio longer than this; where none is stated only a listener's quality
    /// fails it.
    #[arg(long)]
    pub hold_within_ms: Option<u64>,
    /// What a party heard is judged by: `packets` where the element relays
    /// RTP as it is, `audio` where it writes its own.
    #[arg(long, default_value = "packets", value_parser = judged_by)]
    pub fuzz_audio_by: JudgedBy,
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

impl FuzzFlags {
    /// The configuration the flags state, over the fuzzer's defaults; no
    /// audio is drawn where none is said.
    pub fn config(&self) -> Result<FuzzConfig, String> {
        let mut config = FuzzConfig {
            run_seed: seed(&self.fuzz_seed)?,
            call_seed: self.fuzz_call_seed.as_deref().map(seed).transpose()?,
            all_chars: self.fuzz_all_chars,
            train: self.fuzz_train,
            change_gap: self.change_gap_ms,
            ..FuzzConfig::default()
        };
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

    fn configure(&self, flags: &FuzzFlags, _: &mut Args) -> Result<(), String> {
        flags.config()?;
        Filter::parse(&flags.fuzz_cells)?.cells().map(|_| ())
    }

    fn registry(&self, flags: &FuzzFlags, _: &RunLayout<'_>) -> Result<ShapeRegistry, String> {
        let config = flags.config()?;
        let cells = self.cells(flags)?;
        let shipped = ShapeRegistry::with_defaults();
        let mut shapes = wrapped_shapes(&shipped, config, policy);
        shapes.push(ShapeDescriptor::new(CELL_ID).load_shared(cells));
        let mut registry = ShapeRegistry::empty();
        for shape in shapes {
            registry.register(shape);
        }
        Ok(registry)
    }

    fn beside(&self, flags: &FuzzFlags) -> Result<Option<Arc<dyn Beside>>, String> {
        let Some(dir) = &flags.fuzz_audio else { return Ok(None) };
        let network = Arc::new(RealSignalingNetwork::new());
        let talking = Talking::new(self.cells(flags)?, flags.fuzz_audio_by, network, dir)?;
        Ok(Some(Arc::new(talking.holding_within(flags.hold_within_ms))))
    }
}

#[cfg(test)]
#[path = "product_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "product_calls_tests.rs"]
mod calls_tests;
