//! `pivot-replay`: the replay with nothing registered but the plain system
//! (`pivot_replay::plain`) on the built-in simulated lane; its command line is
//! `pivot_replay::cli`'s, which a product's binary shares with its own
//! systems registered.

fn main() {
    let plain = pivot_replay::plain::PlainB2bua::default();
    std::process::exit(pivot_replay::cli::run(std::env::args().skip(1), &[&plain]));
}
