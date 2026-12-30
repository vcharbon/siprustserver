//! The lab's certificates: one authority made anew, `ca.pem`, and for each name
//! `<name>.pem` and `<name>.key`. They hold for a year from now.

use std::io::Write;
use std::path::Path;

use base64::Engine;
use sip_clock::Clock;
use sip_tls_testkit::{Holder, TestAuthority, DAY};

/// Writes in `dir` a certificate and a key for each of `names`, then the authority's
/// certificate: where that one is, the others are.
pub fn write(dir: &Path, names: &[String], clock: &Clock) -> Result<(), String> {
    let now = clock.now_ms() / 1_000;
    let authority = TestAuthority::new("lab");
    let file = |name: String, text: String| {
        let path = dir.join(name);
        private(&path)
            .and_then(|mut file| file.write_all(text.as_bytes()))
            .map_err(|e| format!("{}: {e}", path.display()))
    };
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for name in names {
        let holder = Holder { dates: (now - DAY, now + 365 * DAY), ..Holder::of(&[name]) };
        let issued = authority.issue(&holder);
        let chain = issued.chain.iter().map(|one| pem("CERTIFICATE", one)).collect();
        file(format!("{name}.pem"), chain)?;
        file(format!("{name}.key"), pem("PRIVATE KEY", issued.key.secret_der()))?;
    }
    file("ca.pem".to_string(), pem("CERTIFICATE", &authority.certificate()))
}

/// `path`, made or emptied, for its owner alone.
fn private(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

fn pem(label: &str, der: &[u8]) -> String {
    let text = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<_> =
        text.as_bytes().chunks(64).map(|line| String::from_utf8_lossy(line)).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}
