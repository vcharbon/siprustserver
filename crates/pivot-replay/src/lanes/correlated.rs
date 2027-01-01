//! A lane whose cells share its fixed called addresses, told apart there by
//! the key each leg carries (ADR-0060): what the batch-spec
//! states of it, the multiplexer's correlation it reads, and the keys one
//! cell holds, with the header its dials carry where the key rides one.
//!
//! A caller needs no key: each binds a socket of its own, or is a party on a
//! connection. Cells sharing a key run in turn, each after the window of the
//! one before it; cells bearing keys of their own pay the window once, at the
//! end of the batch. So a pack gives each case a number of its own, or states
//! a short window.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use pivot_interpreter::DialogIdentity;
use pivot_schema::bundle::IdentityBindings;
use scenario_harness::realcall::CorrelationStamp;
use serde::Deserialize;
use sip_mux::{Correlation, RELEASE_HOLD};

use crate::{Case, Failure};

/// How long a cell stays bound to its keys after its last step, where its
/// lane states no window: 64·T1, when a retransmitting peer gives up.
pub const WINDOW: Duration = RELEASE_HOLD;

/// How the multiplexer reads a leg's key, named as the load generator names
/// its strategies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Strategy {
    Header,
    ToUser,
    FromUser,
    RuriUser,
    CallId,
}

/// The batch-spec's `correlation`: the lane's strategy and its parts, the
/// fixed called addresses the batch's multiplexer binds, and the window.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrelationSpec {
    pub strategy: Strategy,
    /// The header the key rides, under `header`.
    #[serde(default)]
    pub name: Option<String>,
    /// The header's value around `${token}`, under `header`.
    #[serde(default)]
    pub template: Option<String>,
    /// A regex whose first capture group recovers, from what the called side
    /// receives, the value the cell dialled (`call-id` states it).
    #[serde(default)]
    pub extract: Option<String>,
    /// How long a cell stays bound to its keys after its last step, at most
    /// [`WINDOW`]; [`WINDOW`] where unstated.
    #[serde(default)]
    pub window_ms: Option<u64>,
    /// The fixed called addresses, `ip:port`, each cell's n-th called
    /// endpoint at the n-th.
    pub addresses: Vec<String>,
}

impl CorrelationSpec {
    /// The multiplexer's correlation, or why the spec states none.
    pub fn correlation(&self) -> Result<Correlation, Failure> {
        let refused = |why: String| Failure::Refused(format!("correlation: {why}"));
        let extract = self.extract.as_deref();
        match (self.strategy, &self.name) {
            (Strategy::Header, Some(name)) => match &self.template {
                None if extract.is_none() => Ok(Correlation::header(name.clone())),
                template => Correlation::header_templated(
                    name.clone(),
                    template.clone().unwrap_or_else(|| "${token}".to_string()),
                    extract,
                )
                .map_err(refused),
            },
            (Strategy::Header, None) => Err(refused("strategy header names its header".into())),
            (_, Some(_)) => Err(refused("a name is the header's, under strategy header".into())),
            (Strategy::ToUser, None) if extract.is_none() => Ok(Correlation::to_user()),
            (Strategy::ToUser, None) => Err(refused("to-user reads the whole To user".into())),
            (Strategy::FromUser, None) => match extract {
                None => Ok(Correlation::from_user()),
                Some(re) => Correlation::from_user_extract(re).map_err(refused),
            },
            (Strategy::RuriUser, None) => match extract {
                None => Ok(Correlation::ruri_user()),
                Some(re) => Correlation::ruri_user_extract(re).map_err(refused),
            },
            (Strategy::CallId, None) => match extract {
                Some(re) => Correlation::call_id(re).map_err(refused),
                None => Err(refused("call-id states its extract".into())),
            },
        }
    }

    /// How long a cell stays bound to its keys after its last step.
    pub fn window(&self) -> Result<Duration, Failure> {
        match self.window_ms.map(Duration::from_millis) {
            None => Ok(WINDOW),
            Some(window) if window <= WINDOW => Ok(window),
            Some(window) => Err(Failure::Refused(format!(
                "correlation: window_ms {} is past {} ms, 64·T1",
                window.as_millis(),
                WINDOW.as_millis()
            ))),
        }
    }
}

/// The keys one cell holds on the multiplexer, its first the call's token,
/// and the header each call's dial carries where the key rides one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellKeys {
    pub keys: Vec<String>,
    pub stamps: Stamps,
}

/// Call id → the header name and value its dial carries.
pub type Stamps = BTreeMap<String, (String, String)>;

/// What a cell's keys are read from: its case, the numbers its positions
/// compose with and the identities its run binds, its calls' dialog
/// identities and its nonce.
pub struct CellParts<'a> {
    pub case: &'a Case,
    pub numbers: &'a BTreeMap<String, String>,
    pub identities: &'a IdentityBindings,
    pub seeds: &'a [DialogIdentity],
    pub nonce: &'a str,
    /// The trunk a `trunk-composed` Request-URI dials its number behind.
    pub trunk: &'a str,
}

/// The keys `cell` holds under `strategy`, read by `correlation`: under
/// `header` its nonce, which each call's dial carries in the header; under
/// `ruri-user` and `to-user` every number its calls dial, as composed and
/// trunk-composed, and every form of each called identity; under
/// `from-user` the same of its callers; under `call-id` each call's
/// Call-ID. A cell that dials nobody holds no key, and none is refused
/// there: it binds nothing on the multiplexer.
pub fn keys_of(
    strategy: Strategy,
    correlation: &Correlation,
    cell: &CellParts<'_>,
) -> Result<CellKeys, Failure> {
    let mut stamps = BTreeMap::new();
    let keys: Vec<String> = match strategy {
        Strategy::Header => {
            let CorrelationStamp::Header { name, value } = correlation.stamp(cell.nonce) else {
                return Err(Failure::Refused("correlation: a header stamps no header".into()));
            };
            for call in &cell.case.document.calls {
                stamps.insert(call.id.clone(), (name.clone(), value.clone()));
            }
            vec![cell.nonce.to_string()]
        }
        Strategy::ToUser | Strategy::RuriUser => dialled(cell, Party::Called),
        Strategy::FromUser => dialled(cell, Party::Caller),
        Strategy::CallId => cell.seeds.iter().map(|seed| seed.call_id.clone()).collect(),
    };
    Ok(CellKeys { keys, stamps })
}

/// Which side of a call a key names.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Party {
    Caller,
    Called,
}

/// Every user `cell` puts on `party`'s side of its dials, in order, once each.
fn dialled(cell: &CellParts<'_>, party: Party) -> Vec<String> {
    let document = &cell.case.document;
    let mut users = Vec::new();
    for (position, number) in cell.numbers {
        if party_of(position) == party {
            let user = user_of(number);
            users.push(format!("+{}{user}", cell.trunk));
            users.push(user);
        }
    }
    for call in &document.calls {
        let caller = document
            .legs
            .iter()
            .find(|leg| leg.id == call.caller_leg)
            .and_then(|leg| document.actors.iter().find(|actor| actor.id == leg.actor))
            .and_then(|actor| actor.identity.clone());
        let called = call.attempts.iter().map(|attempt| attempt.callee.identity.clone());
        let names: Vec<String> = match party {
            Party::Caller => caller.into_iter().collect(),
            Party::Called => called.collect(),
        };
        for name in names {
            users.extend(forms_of(document, cell.identities, &name));
        }
    }
    let mut seen = BTreeSet::new();
    users.into_iter().filter(|user| !user.is_empty() && seen.insert(user.clone())).collect()
}

/// The side a numbers position names: `caller`, or `called[b][p]`, either
/// behind its call's id.
fn party_of(position: &str) -> Party {
    let bare = position.rsplit('.').next().unwrap_or(position);
    if bare == "caller" {
        Party::Caller
    } else {
        Party::Called
    }
}

/// The user of every form identity `name` is bound in.
fn forms_of(
    document: &pivot_schema::PivotV3,
    identities: &IdentityBindings,
    name: &str,
) -> Vec<String> {
    let Some(identity) = document.identities.iter().find(|identity| identity.name == name) else {
        return Vec::new();
    };
    identity
        .forms
        .iter()
        .filter_map(|form| identities.resolve(name, form).ok())
        .map(user_of)
        .collect()
}

/// The user part of `value`, a number, a user, or an address with or
/// without its scheme.
fn user_of(value: &str) -> String {
    let user = value.split('@').next().unwrap_or(value);
    user.trim_start_matches("sip:").trim_start_matches("tel:").to_string()
}

#[cfg(test)]
#[path = "correlated_tests.rs"]
mod tests;
