//! The ends of a run's calls whose media is SRTP, as `--fuzz-srtp` names them.

use crate::audio::{SrtpEnd, SrtpEnds, SrtpSuite};

/// The ends `words` name, `<end>` or `<end>=<suite>,<suite>`, each once.
pub(crate) fn read(words: &[String]) -> Result<SrtpEnds, String> {
    let mut ends = SrtpEnds::default();
    for word in words {
        let (name, suites) = word.split_once('=').unwrap_or((word, ""));
        let end = match name {
            "caller" => &mut ends.caller,
            "called" => &mut ends.called,
            _ => return Err(format!("--fuzz-srtp {word}: {name} is neither caller nor called")),
        };
        let suites = suites.split(',').filter(|suite| !suite.is_empty()).map(suite);
        let stated = SrtpEnd { suites: suites.collect::<Result<_, _>>()? };
        if end.replace(stated).is_some() {
            return Err(format!("--fuzz-srtp {word}: {name} is named twice"));
        }
    }
    Ok(ends)
}

fn suite(name: &str) -> Result<SrtpSuite, String> {
    let named = SrtpSuite::ALL.into_iter().find(|suite| suite.suite().name() == name);
    named.ok_or_else(|| {
        let all = SrtpSuite::ALL.map(|suite| suite.suite().name()).join(", ");
        format!("--fuzz-srtp: {name} is none of {all}")
    })
}
