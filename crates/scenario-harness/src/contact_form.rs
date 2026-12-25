//! The form a UA's Contact takes beyond its address (RFC 3261 §20.10): a
//! display name, a parameter in the URI's user part, URI parameters and
//! header parameters after the `>`. The URI is the remote target the UA's
//! dialog peers address their requests to, carried back unchanged (RFC 3261
//! §12.2.1.1, §19.1.4). It stays a sip URI on its address, so it is lawful on
//! a dialog-creating request (§8.1.1.8).

use std::net::SocketAddr;

use sip_message::header::{self, ParamValue, Uri};
use sip_message::{SipStr, Transport};

/// A Contact's form beyond its address; the default is the bare
/// `<sip:name@ip:port>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContactForm {
    /// The display name before the `<`.
    pub display: Option<String>,
    /// A `name=value` parameter in the user part, after the UA's name and a
    /// `;` (RFC 3261 §25.1 `user-unreserved`).
    pub user_param: Option<String>,
    /// URI parameters in order, a flag where the value is `None`.
    pub uri_params: Vec<(String, Option<String>)>,
    /// Header parameters after the `>`, in order.
    pub header_params: Vec<(String, ParamValue)>,
}

impl ContactForm {
    /// Whether the form adds nothing to the bare Contact.
    pub fn is_bare(&self) -> bool {
        *self == ContactForm::default()
    }

    /// The Contact of the UA named `name` at `addr` over `transport` under this
    /// form, whose own `transport` parameter stands where it states one.
    pub(crate) fn contact(
        &self,
        name: &str,
        addr: SocketAddr,
        transport: Transport,
    ) -> header::Contact {
        let user = match &self.user_param {
            Some(param) => format!("{name};{param}"),
            None => name.to_string(),
        };
        let host = SipStr::owned(&addr.ip().to_string());
        let mut uri = Uri::sip_user(SipStr::owned(&user), host).with_port(addr.port());
        let stated = self.uri_params.iter().any(|(n, _)| n.eq_ignore_ascii_case("transport"));
        if let Some(transport) = transport.in_uri().filter(|_| !stated) {
            uri = uri.with_param("transport", ParamValue::Token(SipStr::from_static(transport)));
        }
        for (name, value) in &self.uri_params {
            uri = match value {
                Some(v) => uri.with_param(SipStr::owned(name), ParamValue::Token(SipStr::owned(v))),
                None => uri.with_flag(SipStr::owned(name)),
            };
        }
        let mut contact = header::Contact::from_uri(uri);
        if let Some(display) = &self.display {
            contact = contact.with_display(SipStr::owned(display));
        }
        for (name, value) in &self.header_params {
            contact = contact.with_param(SipStr::owned(name), value.clone());
        }
        contact
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_form_writes_its_display_user_uri_and_header_parameters_in_order() {
        let form = ContactForm {
            display: Some("Fz Party".into()),
            user_param: Some("fz-u=1".into()),
            uri_params: vec![("Transport".into(), Some("UDP".into())), ("ob".into(), None)],
            header_params: vec![
                ("expires".into(), ParamValue::Token(SipStr::owned("3600"))),
                ("+sip.instance".into(), ParamValue::Quoted(SipStr::owned("<urn:uuid:1>"))),
            ],
        };
        let addr: SocketAddr = "192.0.2.7:5062".parse().unwrap();
        assert_eq!(
            form.contact("alice", addr, Transport::Udp).to_string(),
            "\"Fz Party\" <sip:alice;fz-u=1@192.0.2.7:5062;Transport=UDP;ob>\
             ;expires=3600;+sip.instance=\"<urn:uuid:1>\""
        );
        assert_eq!(
            ContactForm::default().contact("alice", addr, Transport::Udp).to_string(),
            "<sip:alice@192.0.2.7:5062>"
        );
        assert_eq!(
            ContactForm::default().contact("alice", addr, Transport::Tcp).to_string(),
            "<sip:alice@192.0.2.7:5062;transport=tcp>"
        );
    }
}
