//! The `callfuzz-loadgen` product: the fuzzed shapes behind loadgen's
//! command, and the run's draws written beside its records.

use std::sync::Arc;

use callfuzz::dims::TABLE;
use callfuzz::out::parse_seed;
use callfuzz::{wrapped_shapes, FuzzConfig, Policy};
use e2e_model::{ShapeDescriptor, ShapeRegistry};
use loadgen::app::{Args, Product, RunLayout};
use scenario_harness::actor::Branch;

use crate::cells::{Cells, Filter, CELL_ID};

/// The command's product.
pub struct Fuzzed;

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
    /// `all=<percent>` states every one, a later word its own.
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
}

fn seed(text: &str) -> Result<u64, String> {
    parse_seed(text).ok_or(format!("{text:?} is no seed"))
}

impl FuzzFlags {
    /// The configuration the flags state, over the fuzzer's defaults.
    pub fn config(&self) -> Result<FuzzConfig, String> {
        let mut config = FuzzConfig {
            run_seed: seed(&self.fuzz_seed)?,
            call_seed: self.fuzz_call_seed.as_deref().map(seed).transpose()?,
            all_chars: self.fuzz_all_chars,
            train: self.fuzz_train,
            ..FuzzConfig::default()
        };
        for rate in &self.fuzz_rate {
            let (word, pct) = rate.split_once('=').ok_or(format!("{rate:?} holds no ="))?;
            let pct: u64 = pct.parse().map_err(|_| format!("{rate:?} states no percent"))?;
            if pct > 100 {
                return Err(format!("{rate:?} is over 100 percent"));
            }
            let named = TABLE.iter().filter(|row| word == "all" || row.word == word);
            let dims: Vec<_> = named.map(|row| row.dim).collect();
            if dims.is_empty() {
                let words: Vec<_> = TABLE.iter().map(|row| row.word).collect();
                return Err(format!("{word:?} is none of all, {}", words.join(", ")));
            }
            dims.into_iter().for_each(|dim| config.rates.set(dim, pct));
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
        let cells = Cells::new(&Filter::parse(&flags.fuzz_cells)?, config, !flags.fuzz_no_probe)?;
        let shipped = ShapeRegistry::with_defaults();
        let mut shapes = wrapped_shapes(&shipped, config, policy);
        shapes.push(ShapeDescriptor::new(CELL_ID).load_shared(Arc::new(cells)));
        let mut registry = ShapeRegistry::empty();
        for shape in shapes {
            registry.register(shape);
        }
        Ok(registry)
    }
}

#[cfg(test)]
#[path = "product_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "product_calls_tests.rs"]
mod calls_tests;
