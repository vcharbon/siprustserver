//! `callfuzz-loadgen`: the load generator over the fuzzed shapes
//! ([`callfuzz_load::product`]). Its draws are written to the file
//! `CALLFUZZ_DRAWS` names once the run ends, for `callfuzz-out judge`.

/// jemalloc, not the system allocator, as the `loadgen` command runs.
#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() -> std::io::Result<()> {
    #[cfg(not(target_env = "msvc"))]
    jemalloc_stats::log_config();
    loadgen::app::main(callfuzz_load::product::Fuzzed::default())?;
    match std::env::var_os("CALLFUZZ_DRAWS") {
        Some(path) => callfuzz::write_draws(path.as_ref(), &callfuzz::take_drawn()),
        None => Ok(()),
    }
}
