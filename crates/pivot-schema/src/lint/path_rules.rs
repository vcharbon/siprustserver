//! `paths` (§12.3): each names declared legs, a leg on one path at most, and
//! its hops can be crossed: one translator giving every leg of the path a
//! private address, shares of at most a hundred, instants timed from a step.
//! A captured case states none.

use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::lint::{Index, Report};
use crate::media::StreamStart;
use crate::path::{CasePath, PathHop};

pub(super) fn check(index: &Index<'_>, report: &mut Report) {
    let mut placed = BTreeSet::new();
    for (at, case_path) in index.pivot.paths.iter().enumerate() {
        let path = format!("paths[{at}]");
        if index.is_capture() {
            report.error(
                "path/authored-only",
                &path,
                "a captured case states a network, which its capture already crossed",
                "drop it, or author the case",
            );
        }
        for leg in &case_path.legs {
            if !index.legs.contains(leg.as_str()) {
                report.error(
                    "path/leg-unknown",
                    &path,
                    format!("`legs` names {leg:?}, which is not declared"),
                    "name a leg of the document",
                );
            }
            if !placed.insert(leg.as_str()) {
                report.error(
                    "path/leg-twice",
                    &path,
                    format!("leg {leg:?} is on a path already"),
                    "state every hop of a leg's media in one path",
                );
            }
        }
        hops(index, &path, case_path, report);
    }
}

fn hops(index: &Index<'_>, path: &str, case_path: &CasePath, report: &mut Report) {
    let mut translators = 0;
    for (at, hop) in case_path.hops.iter().enumerate() {
        let path = format!("{path}.hops[{at}]");
        match hop {
            PathHop::Nat { private, rebinds, .. } => {
                translators += 1;
                if translators > 1 {
                    report.error(
                        "path/nat-twice",
                        &path,
                        "a second translator on one path",
                        "state one: only the public side of the last is seen",
                    );
                }
                for leg in &case_path.legs {
                    let stated = private.get(leg);
                    if !stated.is_some_and(|address| address.parse::<IpAddr>().is_ok()) {
                        report.error(
                            "path/nat-private",
                            &path,
                            format!("leg {leg:?} has no private IP address, but {stated:?}"),
                            "give each leg of the path an address in `private`",
                        );
                    }
                }
                rebinds.iter().for_each(|start| timed(index, &path, start, report));
            }
            PathHop::Loss { percent, .. } | PathHop::Duplicate { percent } => {
                if *percent > 100 {
                    report.error(
                        "path/percent",
                        &path,
                        format!("{percent} percent of the packets"),
                        "state a share of at most 100",
                    );
                }
            }
            PathHop::Outage { start, .. } => timed(index, &path, start, report),
            PathHop::Delay { .. } => {}
        }
    }
}

fn timed(index: &Index<'_>, path: &str, start: &StreamStart, report: &mut Report) {
    if !index.steps.contains_key(start.step.as_str()) {
        report.error(
            "path/step-unknown",
            path,
            format!("timed from {:?}, which is no step", start.step),
            "time it from a step of the flow",
        );
    }
}
