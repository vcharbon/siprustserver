//! Where the program that placed a run is, to place its calls again.

use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::command::Recorded;
use super::Refused;

/// The load generator whose calls the fuzzer draws.
pub const GENERATOR: &str = "callfuzz-loadgen";

/// Whether `program` is the [`GENERATOR`], wherever it is.
pub(super) fn is_generator(program: &str) -> bool {
    Path::new(program).file_stem().is_some_and(|name| name == GENERATOR)
}

fn is_program(file: &Path) -> bool {
    file.metadata().is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

impl Recorded {
    /// The program the run's command names: a bare word in the directories of
    /// `path`, a `PATH`, any other as the path it is. A [`GENERATOR`] that is
    /// not there any more is the one beside `reader`, the program that asks.
    /// Refused where the run drew no call from a seed, or nothing is there.
    pub fn program(&self, path: Option<&OsStr>, reader: &Path) -> Result<PathBuf, Refused> {
        self.seeded().map_err(Refused::Nothing)?;
        let word = self.word();
        let named = match word.contains('/') {
            true => Some(PathBuf::from(word)).filter(|file| is_program(file)),
            false => {
                let dirs = path.map(std::env::split_paths).into_iter().flatten();
                dirs.map(|dir| dir.join(word)).find(|file| is_program(file))
            }
        };
        let beside = || Some(reader.with_file_name(GENERATOR)).filter(|_| is_generator(word));
        named.or_else(beside).ok_or_else(|| {
            let place = if word.contains('/') { "" } else { " on the PATH" };
            Refused::Io(format!(
                "there is no program {word}{place}, which placed the calls of this run: build or \
                 install it there, then place the call again"
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new directory that holds `programs`, and a file `notes` that is none.
    fn holding(name: &str, programs: &[&str]) -> PathBuf {
        let name = format!("callfuzz-program-{}-{name}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("notes"), "").unwrap();
        for program in programs {
            let file = dir.join(program);
            std::fs::write(&file, "").unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        dir
    }

    /// Where the program of a run whose command starts with `word` is.
    fn found(word: &str, path: &Path, reader: &Path) -> Result<PathBuf, Refused> {
        Recorded::started_by(&[word, "--fuzz-seed", "1"]).program(Some(path.as_os_str()), reader)
    }

    #[test]
    fn a_run_is_placed_again_by_the_program_its_command_names() {
        let dir = holding("named", &["places-calls", GENERATOR]);
        let reader = Path::new("/nowhere/callfuzz-out");
        let at = |name: &str| dir.join(name);
        for name in ["places-calls", GENERATOR] {
            assert_eq!(found(name, &dir, reader), Ok(at(name)), "on the PATH");
            let absolute = at(name).display().to_string();
            assert_eq!(found(&absolute, Path::new(""), reader), Ok(at(name)));
        }
        for gone in ["places-none", "/nowhere/places-calls", "notes"] {
            let Err(Refused::Io(why)) = found(gone, &dir, reader) else { panic!("{gone} found") };
            assert!(why.contains(gone) && why.contains("install it"), "{why}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The binaries of an old run moved together: its generator is beside the
    /// reader now.
    #[test]
    fn a_generator_that_moved_is_the_one_beside_the_reader() {
        let reader = Path::new("/opt/bin/callfuzz-out");
        for gone in ["./target/release/callfuzz-loadgen", "/old/callfuzz-loadgen", GENERATOR] {
            let beside = Ok(PathBuf::from("/opt/bin/callfuzz-loadgen"));
            assert_eq!(found(gone, Path::new("/nowhere"), reader), beside, "{gone}");
        }
    }
}
