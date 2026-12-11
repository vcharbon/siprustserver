//! Where a caught panic was raised. A process-wide panic hook, chained onto
//! the hook installed before it (which still runs), keeps each thread's
//! latest panic: its message and its site. A `catch_unwind` boundary reads
//! the site of the panic it caught on its own thread, before any await
//! ([`site_of`]).

use std::any::Any;
use std::cell::RefCell;
use std::sync::Once;

thread_local! {
    /// The latest panic raised on this thread: its message and site.
    static LATEST: RefCell<Option<(String, String)>> = const { RefCell::new(None) };
}

static INSTALL: Once = Once::new();

/// Install the chained hook. Idempotent: every call after the first is a
/// no-op.
pub fn install() {
    INSTALL.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if let (Some(message), Some(at)) = (message(info.payload()), info.location()) {
                let site = site(at.file(), at.line());
                LATEST.with(|slot| *slot.borrow_mut() = Some((message, site)));
            }
            previous(info);
        }));
    });
}

/// The text of a panic payload: its `&str` or `String`; none for any other.
pub fn message(payload: &(dyn Any + Send)) -> Option<String> {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
}

/// The site of the panic `payload` carries: this thread's latest panic, when
/// its message is the payload's; none when the hook is not installed, or a
/// later panic (one raised and caught while unwinding) took its place.
pub fn site_of(payload: &(dyn Any + Send)) -> Option<String> {
    let message = message(payload)?;
    LATEST.with(|slot| {
        slot.borrow().as_ref().filter(|(m, _)| *m == message).map(|(_, site)| site.clone())
    })
}

/// `file:line`, the file from its crate's directory on (`loadgen/src/x.rs`)
/// when it lies under a `crates/` directory, so one site reads alike in
/// every checkout and workspace.
fn site(file: &str, line: u32) -> String {
    let file = file.rsplit_once("crates/").map_or(file, |(_, rest)| rest);
    format!("{file}:{line}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A caught panic's site is its `file:line` under its crate; another
    /// payload's message reads no site.
    #[test]
    fn a_caught_panic_reads_its_site() {
        install();
        let line = line!() + 1;
        let payload = std::panic::catch_unwind(|| panic!("boom {}", 7)).unwrap_err();
        let site = site_of(&*payload).expect("the hook saw the panic");
        assert_eq!(site, format!("scenario-harness/src/panic_site.rs:{line}"));
        let other: Box<dyn Any + Send> = Box::new("another panic");
        assert_eq!(site_of(&*other), None);
    }

    #[test]
    fn a_site_outside_crates_keeps_its_path() {
        assert_eq!(site("src/main.rs", 3), "src/main.rs:3");
        assert_eq!(site("/x/upstream/crates/a/src/b.rs", 4), "a/src/b.rs:4");
    }
}
