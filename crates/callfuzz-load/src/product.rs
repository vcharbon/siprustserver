//! The `callfuzz-loadgen` product: the fuzzed shapes behind loadgen's
//! command, and the run's draws written beside its records.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use callfuzz::out::parse_seed;
use callfuzz::{wrapped_shapes, FuzzConfig, Only, Policy};
use e2e_model::ShapeRegistry;
use loadgen::app::{Args, Product, RunLayout};
use loadgen::Beside;
use pivot_replay::spec::JudgedBy;
use scenario_harness::actor::Branch;
use sip_net::RealSignalingNetwork;

use crate::cells::{self, Cells, Filter};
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
        let cells = Cells::new(&filter, flags.config()?)?;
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
    /// The cells `fz_cell` draws among, in the words of a draw:
    /// `then=reinvite|hold,talk=short,end!=ack-withheld`. No call it places is
    /// transferred.
    #[arg(long, default_value = "")]
    pub fuzz_cells: String,
    /// The rate of one dimension of the draw, `<word>=<percent>`, repeatable;
    /// `all`, `audio` and `signalling` state those of a kind, a later word
    /// its own.
    #[arg(long)]
    pub fuzz_rate: Vec<String>,
    /// Keep only this of each call's draw, in the words the draw prints,
    /// repeatable: a dimension (`jitter`), a party's part of one
    /// (`contact(bob)`) or a piece (`decor(bob):cseq-tab`, `head:fold`);
    /// `none` alone keeps no dimension. What is kept is as it was drawn, but
    /// the jitter once a `cancel`, `refer` or `move` is taken out, and the
    /// digits once a `source`, `leap`, `silence` or `marker` is. A callee held
    /// and its train stay whatever is kept.
    #[arg(long)]
    pub fuzz_only: Vec<String>,
    /// The drawn names and values may hold every character their grammar
    /// slot allows.
    #[arg(long)]
    pub fuzz_all_chars: bool,
    /// Every held callee rings a drawn train of provisionals.
    #[arg(long)]
    pub fuzz_train: bool,
    /// The draw fair to a system under test you do not run: without what one
    /// may fail while every RFC allows what it did (docs/testing/callfuzz.md).
    /// A `--fuzz-rate` holds over it, and so does a `=` term of `--fuzz-cells`
    /// on its dimension; a `!=` term leaves out more.
    #[arg(long)]
    pub fuzz_black_box: bool,
    /// The parties of a `fz_cell` call do not probe their dialog, for an
    /// element that answers an in-dialog request in the peer's place.
    #[arg(long)]
    pub fuzz_no_probe: bool,
    /// The parties of a `fz_cell` call talk, and what each heard is written in
    /// this directory, which `callfuzz-out judge` reads. Every call must be recorded (`--background-record-every 1`).
    #[arg(long)]
    pub fuzz_audio: Option<PathBuf>,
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
    /// The configuration the flags state, over the fuzzer's defaults or its
    /// [`FuzzConfig::black_box`]; no audio is drawn where none is said.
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
            train: self.fuzz_train,
            probe: base.probe && !self.fuzz_no_probe,
            ..base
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
        Cells::new(&Filter::parse(&flags.fuzz_cells)?, flags.config()?).map(|_| ())
    }

    fn registry(&self, flags: &FuzzFlags, _: &RunLayout<'_>) -> Result<ShapeRegistry, String> {
        let config = flags.config()?;
        let cells = self.cells(flags)?;
        let shipped = ShapeRegistry::with_defaults();
        let mut shapes = wrapped_shapes(&shipped, config, policy);
        shapes.push(cells::shape().load_shared(cells));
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
        Ok(Some(Arc::new(talking)))
    }
}

#[cfg(test)]
#[path = "product_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "product_calls_tests.rs"]
mod calls_tests;
