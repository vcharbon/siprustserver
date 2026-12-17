//! A plan's structural validity, independent of any call env.

use scenario_harness::StepError;

use super::{glare, Script};
use super::{
    CancelAt, EarlyMethod, Establishment, ForkWinner, Forks, Party, ShapePlan, Stage, Teardown,
    Transfer,
};

/// The fork wiring every forked establishment shares: at least two tags, a
/// tagged winner among them.
fn validate_forks(tags: &[&str], winner: ForkWinner) -> Result<(), &'static str> {
    if tags.len() < 2 {
        return Err("Forked needs >= 2 distinct fork tags");
    }
    if let ForkWinner::Tag(w) = winner {
        if !tags.contains(&w) {
            return Err("Forked winner must be one of the declared tags");
        }
    }
    Ok(())
}

/// An early stage of a Held establishment (`held_reliable`: whether its
/// provisionals are reliable; `None`: not Held), before any answered stage.
fn validate_early(
    held_reliable: Option<bool>,
    answered: bool,
    by: Party,
    method: EarlyMethod,
    count: u32,
) -> Result<(), &'static str> {
    let Some(reliable) = held_reliable else {
        return Err("an Early stage needs a Held establishment");
    };
    if answered {
        return Err("an Early stage must precede every answered stage");
    }
    if count == 0 {
        return Err("Early count must be >= 1");
    }
    if method == EarlyMethod::UpdateCrossingPrack && by != Party::Callee {
        return Err("the PRACK an UPDATE crosses is the caller's, so the UPDATE is the callee's");
    }
    if method != EarlyMethod::Info && !reliable {
        return Err("an early UPDATE needs reliable provisionals: only they carry the INVITE's answer (RFC 3311 §5.1)");
    }
    if by == Party::Callee && !reliable {
        return Err("a callee's early request needs reliable provisionals: only the PRACK tells it the caller holds its early dialog (RFC 3262)");
    }
    Ok(())
}

impl ShapePlan {
    /// Whether the establishment terminates the call by itself (no dialog to
    /// script or tear down).
    fn is_terminal(&self) -> bool {
        matches!(
            self.establish,
            Establishment::RejectTerminal { .. }
                | Establishment::AbandonAfterRinging
                | Establishment::CancelAnswerCrossing
        )
    }

    /// Structural validity, independent of any call env: a terminal
    /// establishment admits no stages and no teardown; every other chain MUST
    /// tear down (the repo-wide "properly terminated" rule).
    pub fn validate(&self) -> Result<(), StepError> {
        let err = |detail: &str| StepError::UnexpectedKind {
            who: self.id.to_string(),
            detail: detail.to_string(),
        };
        if self.is_terminal() {
            if !self.stages.is_empty() {
                return Err(err("stage chained after a terminal establishment"));
            }
            if !matches!(self.teardown, Teardown::None) {
                return Err(err("teardown declared on a terminal establishment"));
            }
        } else if matches!(self.teardown, Teardown::None) {
            return Err(err("non-terminal shape with no teardown (calls must terminate)"));
        }
        if let Establishment::Forked { tags, winner, loser_late_200, .. } = self.establish {
            validate_forks(tags, winner).map_err(&err)?;
            if let Some(loser) = loser_late_200 {
                if winner == ForkWinner::Tag(loser) || !tags.contains(&loser) {
                    return Err(err("Forked loser_late_200 must be a declared tag != winner"));
                }
            }
        }
        if let Establishment::Held { forks: Forks::Forked { tags, winner }, .. } = self.establish {
            validate_forks(tags, winner).map_err(&err)?;
        }
        let held_reliable = match self.establish {
            Establishment::Held { reliable, .. } => Some(reliable),
            _ => None,
        };
        let mut answered = false;
        for stage in &self.stages {
            if let Stage::Script(Script::Reinvite { n }) | Stage::Callee(Script::Reinvite { n }) =
                stage
            {
                if *n == 0 {
                    return Err(err("Reinvite n must be >= 1"));
                }
            }
            if matches!(stage, Stage::Script(Script::UpdateEarly))
                && !matches!(self.establish, Establishment::Reliable)
            {
                return Err(err("UpdateEarly requires a reliable establishment (early dialog)"));
            }
            if matches!(stage, Stage::Callee(Script::UpdateEarly)) {
                return Err(err("UpdateEarly is the caller's; a callee's is Stage::Early"));
            }
            if let Stage::Glare { caller, callee } = stage {
                if !glare::crossable(*caller, *callee) {
                    return Err(err(
                        "a Glare stage crosses one re-INVITE or UPDATE per party, or one INFO each",
                    ));
                }
            }
            if let Stage::Early { by, method, count } = stage {
                validate_early(held_reliable, answered, *by, *method, *count).map_err(&err)?;
            } else {
                answered = true;
            }
        }
        if matches!(self.teardown, Teardown::AckWithheld { .. }) && answered {
            return Err(err("a withheld ACK leaves no acknowledged dialog to script on"));
        }
        if matches!(self.teardown, Teardown::PrackWithheld | Teardown::PrackUnanswered { .. }) {
            let sole = matches!(
                self.establish,
                Establishment::Held { forks: Forks::Sole, reliable: true }
            );
            if !sole || !self.stages.is_empty() {
                return Err(err("a silent PRACK needs one reliable early dialog and no stage"));
            }
        }
        if matches!(self.teardown, Teardown::NotifyUnanswered { .. }) {
            let transfers: Vec<_> =
                self.stages.iter().filter(|st| matches!(st, Stage::Transfer(_))).collect();
            let plain = |st: &&Stage| {
                matches!(
                    st,
                    Stage::Transfer(
                        Transfer::Blind { hangup: None, .. } | Transfer::BlindDeclined { .. }
                    )
                )
            };
            if transfers.len() != 1 || !transfers.iter().all(plain) {
                return Err(err("an unanswered NOTIFY needs one transfer, with no hang-up"));
            }
        }
        if matches!(self.teardown, Teardown::ReinviteAnswererBye) {
            let reinvite = |st: &&Stage| {
                matches!(
                    st,
                    Stage::Script(Script::Reinvite { n: 1 })
                        | Stage::Callee(Script::Reinvite { n: 1 })
                )
            };
            let after: Vec<_> =
                self.stages.iter().filter(|st| !matches!(st, Stage::Early { .. })).collect();
            if after.len() != 1 || !after.iter().all(reinvite) {
                return Err(err("a re-INVITE answerer's BYE follows that one re-INVITE alone"));
            }
        }
        if matches!(self.teardown, Teardown::KeepaliveUnanswered) && answered {
            return Err(err("a callee leaving the keepalive unanswered is scripted nothing"));
        }
        if let Teardown::Cancel(at) = self.teardown {
            if held_reliable.is_none() {
                return Err(err("a Cancel teardown needs a Held establishment"));
            }
            if answered {
                return Err(err("a Cancel teardown follows early stages only"));
            }
            let early = !self.stages.is_empty();
            if early && matches!(at, CancelAt::BeforeProvisional | CancelAt::CrossingProvisional) {
                return Err(err("a CANCEL before the provisional leaves no early dialog to use"));
            }
        }
        Ok(())
    }
}
