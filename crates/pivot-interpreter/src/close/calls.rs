//! A leg's ladder split into the calls that crossed it.

use pivot_schema::bundle::{Dir, RecordedMessage};
use sip_message::sniff;

/// What crossed a leg of one call, by Call-ID. The leg's INVITE sent again on
/// another branch while the first awaits its final (RFC 3261 §17.1.3) is a
/// call beside it, which holds what crosses on that branch alone.
pub(super) struct Call<'m> {
    pub call_id: String,
    /// The branch of the second copy, where it is one.
    copy: Option<String>,
    pub messages: Vec<&'m RecordedMessage>,
}

impl Call<'_> {
    fn is_copied_by(&self, sent: &RecordedMessage) -> bool {
        let branch = sniff::via_branch(sent.wire());
        let first = |m: &&RecordedMessage| {
            let first_branch = sniff::via_branch(m.wire());
            sends_invite(m)
                && sniff::cseq_number(m.wire()) == sniff::cseq_number(sent.wire())
                && first_branch != branch
                && !self.has_final_on(first_branch.as_deref())
        };
        sends_invite(sent) && branch.is_some() && self.messages.iter().any(first)
    }

    fn has_final_on(&self, branch: Option<&str>) -> bool {
        self.messages.iter().any(|m| {
            m.dir == Dir::In
                && sniff::resp_status(m.wire()).is_some_and(|status| status >= 200)
                && sniff::cseq_method_token(m.wire()).as_deref() == Some("INVITE")
                && sniff::via_branch(m.wire()).as_deref() == branch
        })
    }
}

fn sends_invite(m: &RecordedMessage) -> bool {
    m.dir == Dir::Out && sniff::req_method(m.wire()).as_deref() == Some("INVITE")
}

/// A leg's ladder call by call, in the order each first crossed it.
pub(super) fn calls(messages: &[RecordedMessage]) -> Vec<Call<'_>> {
    let mut calls: Vec<Call<'_>> = Vec::new();
    for recorded in messages {
        let call_id = sniff::call_id(recorded.wire()).unwrap_or_default();
        let branch = sniff::via_branch(recorded.wire());
        match position(&calls, &call_id, branch.as_deref()) {
            Some(at) if calls[at].is_copied_by(recorded) => {
                calls.push(Call { call_id, copy: branch, messages: vec![recorded] });
            }
            Some(at) => calls[at].messages.push(recorded),
            None => calls.push(Call { call_id, copy: None, messages: vec![recorded] }),
        }
    }
    calls
}

/// The part of a leg's ladder a message under `call_id`, on `branch`, is of.
pub(super) fn call<'m>(
    messages: &'m [RecordedMessage],
    call_id: &str,
    branch: Option<&str>,
) -> Vec<&'m RecordedMessage> {
    let mut calls = calls(messages);
    position(&calls, call_id, branch).map(|at| calls.swap_remove(at).messages).unwrap_or_default()
}

fn position(calls: &[Call<'_>], call_id: &str, branch: Option<&str>) -> Option<usize> {
    let under = |copy: Option<&str>| {
        calls.iter().position(|call| call.call_id == call_id && call.copy.as_deref() == copy)
    };
    under(branch).or_else(|| under(None))
}
