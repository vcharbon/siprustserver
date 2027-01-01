//! Parties whose Contact carries more than its address (RFC 3261 §20.10): a
//! display name, a parameter in the user part, URI parameters known and
//! unknown, flags and valued, in any case, and header parameters after the
//! `>`. The URI is the remote target the stack carries back unchanged in every
//! request it sends on that party's dialogs (RFC 3261 §12.2.1.1, §19.1.4). The
//! URI stays sip on the party's own address, lawful on an INVITE and its 2xx
//! (§8.1.1.8), and a transport it names is the one the party is reached over.

use scenario_harness::actor::ActorSpec;
use scenario_harness::contact_form::ContactForm;
use sip_message::header::ParamValue;
use sip_message::{SipStr, Transport};

use crate::{FuzzConfig, Rng};

/// The URI parameters a form may carry, one spelling of each drawn: the
/// transport, the outbound flag (RFC 5626 §5.4), an unknown flag and an
/// unknown valued parameter (RFC 3261 §19.1.1 `other-param`).
const URI_PARAMS: &[&[(&str, Option<&str>)]] = &[
    &[("transport", Some("udp")), ("Transport", Some("UDP")), ("TRANSPORT", Some("udp"))],
    &[("ob", None), ("Ob", None)],
    &[("fz-flag", None), ("FZ-Flag", None)],
    &[("fz", Some("Val")), ("Fz", Some("vAL"))],
];

/// The display names a form may carry.
const DISPLAYS: &[&str] = &["Fz", "Fz Party", "fz \"quoted\" party"];

/// `actor` states its Contact under a drawn form, named in `notes`.
pub(crate) fn draw(
    rng: &mut Rng,
    actor: &mut ActorSpec,
    config: &FuzzConfig,
    notes: &mut Vec<String>,
) {
    let form = reached_over(actor.agent.transport(), form(rng));
    let note = format!("contact({}):{}", actor.role, label(&form));
    if config.only.keeps(&note) {
        notes.push(note);
        actor.agent.contact_in(form);
    }
}

/// One drawn form: each part half the time, the user parameter three times in
/// ten; a draw of nothing carries the transport.
fn form(rng: &mut Rng) -> ContactForm {
    let mut form = ContactForm::default();
    if rng.chance(50) {
        form.display = Some(rng.pick(DISPLAYS).to_string());
    }
    if rng.chance(30) {
        form.user_param = Some("fz-u=1".to_string());
    }
    for spellings in URI_PARAMS {
        if rng.chance(50) {
            let (name, value) = *rng.pick(spellings);
            form.uri_params.push((name.to_string(), value.map(str::to_string)));
        }
    }
    if rng.chance(50) {
        form.header_params.push(("expires".to_string(), ParamValue::Token(SipStr::owned("3600"))));
    }
    if rng.chance(50) {
        let instance = format!("<urn:uuid:00000000-0000-1000-8000-{:012x}>", rng.below(1 << 40));
        form.header_params
            .push(("+sip.instance".to_string(), ParamValue::Quoted(SipStr::owned(&instance))));
    }
    if form.is_bare() {
        form.uri_params.push(("transport".to_string(), Some("udp".to_string())));
    }
    form
}

/// `form`, the transport it names being `transport`: a party on connections takes no
/// datagram.
fn reached_over(transport: Transport, mut form: ContactForm) -> ContactForm {
    if let Some(over) = transport.in_uri() {
        for (name, value) in &mut form.uri_params {
            if name.eq_ignore_ascii_case("transport") {
                *value = Some(over.to_string());
            }
        }
    }
    form
}

/// The parts of `form`, as a draw's notes name them.
fn label(form: &ContactForm) -> String {
    let mut parts = Vec::new();
    if form.display.is_some() {
        parts.push("display".to_string());
    }
    if form.user_param.is_some() {
        parts.push("user-param".to_string());
    }
    for (name, value) in &form.uri_params {
        parts.push(match value {
            Some(v) => format!("{name}={v}"),
            None => name.clone(),
        });
    }
    for (name, _) in &form.header_params {
        parts.push(format!(">{name}"));
    }
    parts.join("+")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_drawn_contact_names_no_transport_its_party_is_not_on() {
        let named = |over: Transport| -> Vec<String> {
            let forms = (0..64).map(|seed| reached_over(over, form(&mut Rng::new(seed))));
            let params = forms.flat_map(|form| form.uri_params);
            let mut named: Vec<String> = params
                .filter(|(name, _)| name.eq_ignore_ascii_case("transport"))
                .filter_map(|(_, value)| value)
                .collect();
            named.sort();
            named.dedup();
            named
        };
        assert_eq!(named(Transport::Udp), ["UDP", "udp"]);
        assert_eq!(named(Transport::Tls), ["tls"]);
    }
}
