//! The user part of a sip or sips URI (RFC 3261 §19.1.1, §25.1: `userinfo =
//! ( user / telephone-subscriber ) [ ":" password ] "@"`): the user alone,
//! the parameters a telephone-subscriber carries after it (RFC 3966 §3 `par`,
//! RFC 4904 §5 `tgrp` and `trunk-context`), and the password. Each is read
//! as written, its escapes kept, and written escaped: a byte of a written
//! value that would end the user, start a parameter or the password, or end
//! the userinfo is written as an escape, so a value never adds a part.

use crate::char_class::{is_alphanum, is_unreserved};
use crate::sip_str::SipStr;
use crate::write_check::{Position, WriteRefusal};

use super::Uri;

/// The userinfo of a URI, split into its parts as written.
struct Userinfo<'u> {
    user: &'u str,
    params: Vec<(&'u str, Option<&'u str>)>,
    password: Option<&'u str>,
}

impl<'u> Userinfo<'u> {
    /// `userinfo` split at its first `:`, the password after it, and the
    /// subscriber before it at each `;`, its first item the user alone.
    fn of(userinfo: &'u str) -> Self {
        let (subscriber, password) = match userinfo.split_once(':') {
            Some((subscriber, password)) => (subscriber, Some(password)),
            None => (userinfo, None),
        };
        let mut items = subscriber.split(';');
        let user = items.next().unwrap_or_default();
        let params = items.map(param).collect();
        Self { user, params, password }
    }

    /// The userinfo written back from its parts.
    fn render(&self) -> SipStr {
        let mut out = String::from(self.user);
        for (name, value) in &self.params {
            out.push(';');
            out.push_str(name);
            if let Some(value) = value {
                out.push('=');
                out.push_str(value);
            }
        }
        if let Some(password) = self.password {
            out.push(':');
            out.push_str(password);
        }
        SipStr::owned(&out)
    }
}

/// One `pname [ "=" pvalue ]` item as written.
fn param(item: &str) -> (&str, Option<&str>) {
    match item.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (item, None),
    }
}

/// The bytes a user alone holds unescaped: RFC 3261 §25.1 `unreserved` and
/// `user-unreserved` but `;`, which starts a parameter, and `?`, which a
/// reader looking for the URI's headers stops at.
pub(super) fn is_user_alone_char(b: u8) -> bool {
    is_unreserved(b) || matches!(b, b'&' | b'=' | b'+' | b'$' | b',' | b'/')
}

/// The bytes a user parameter's value holds unescaped: RFC 3966 §3
/// `paramchar` that RFC 3261 §25.1 also admits in a `user`, so neither `:`,
/// which starts the password, nor a bracket.
pub(super) fn is_user_param_char(b: u8) -> bool {
    is_unreserved(b) || matches!(b, b'&' | b'+' | b'$' | b'/')
}

/// `text` with each byte outside `raw` written as an escape, an escape it
/// already holds kept; refused when empty, holding CR, LF or NUL, or a `%`
/// that starts no escape.
fn escaped(text: &str, raw: fn(u8) -> bool) -> Result<String, WriteRefusal> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Err(refusal("empty".to_owned()));
    }
    let mut out = String::with_capacity(text.len());
    let mut escape_left = 0usize;
    for (at, &byte) in bytes.iter().enumerate() {
        if escape_left > 0 {
            out.push(char::from(byte));
            escape_left -= 1;
            continue;
        }
        match bytes.get(at..) {
            Some(&[b'%', high, low, ..]) if high.is_ascii_hexdigit() && low.is_ascii_hexdigit() => {
                out.push('%');
                escape_left = 2;
            }
            Some(&[b'%', ..]) => {
                return Err(refusal(format!("a `%` that starts no escape at {at}")));
            }
            _ if matches!(byte, b'\r' | b'\n' | 0) => {
                return Err(refusal(format!("byte 0x{byte:02x} at {at}")));
            }
            _ if raw(byte) => out.push(char::from(byte)),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    Ok(out)
}

fn refusal(reason: String) -> WriteRefusal {
    WriteRefusal { position: Position::UriUser, reason }
}

/// Whether `name` is an RFC 3966 §3 `pname`: `1*( alphanum / "-" )`.
fn is_pname(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| is_alphanum(b) || b == b'-')
}

impl Uri {
    /// The user without its parameters and its password, as written, its
    /// escapes kept; `None` when the URI names no user.
    pub fn user_alone(&self) -> Option<&str> {
        self.user().map(|userinfo| Userinfo::of(userinfo).user)
    }

    /// The parameters inside the user part, in written order, each name and
    /// its value as written, `None` for a parameter written without `=`;
    /// none when the URI names no user.
    pub fn user_params(&self) -> impl Iterator<Item = (&str, Option<&str>)> {
        self.user().map(|userinfo| Userinfo::of(userinfo).params).unwrap_or_default().into_iter()
    }

    /// The password after the user, as written; `None` when the userinfo
    /// holds none.
    pub fn password(&self) -> Option<&str> {
        self.user().and_then(|userinfo| Userinfo::of(userinfo).password)
    }

    /// This URI with `user` in place of the user alone, its parameters and
    /// its password kept, `user` written escaped where RFC 3261 §25.1 does
    /// not admit a byte of it unescaped, `;`, `?`, `:` and `@` included, an
    /// escape it holds kept. Refused on a URI other than sip or sips, and for
    /// a `user` empty, holding CR, LF or NUL, or a `%` that starts no escape.
    pub fn with_user_alone(mut self, user: &str) -> Result<Self, WriteRefusal> {
        let written = escaped(user, is_user_alone_char)?;
        self.sip_or_sips()?;
        let mut parts = self.user.as_ref().map_or_else(
            || Userinfo { user: "", params: Vec::new(), password: None },
            |userinfo| Userinfo::of(userinfo.as_str()),
        );
        parts.user = &written;
        let rendered = parts.render();
        self.user = Some(rendered);
        Ok(self.normalized())
    }

    /// This URI with the user parameter `name` holding `value`: in place of
    /// the parameter of that name, letter case ignored, or after the others,
    /// `value` written escaped where RFC 3966 §3 `paramchar` or RFC 3261
    /// §25.1 `user` does not admit a byte of it. Refused on a URI other than
    /// sip or sips or one that names no user, for a `name` that is no
    /// `pname`, and for a `value` [`with_user_alone`](Self::with_user_alone)
    /// would refuse.
    pub fn with_user_param(mut self, name: &str, value: &str) -> Result<Self, WriteRefusal> {
        if !is_pname(name) {
            return Err(refusal(format!("{name:?} is no parameter name")));
        }
        let written = escaped(value, is_user_param_char)?;
        self.sip_or_sips()?;
        let Some(userinfo) = self.user.clone() else {
            return Err(refusal("no user to hold a parameter".to_owned()));
        };
        let mut parts = Userinfo::of(userinfo.as_str());
        match parts.params.iter_mut().find(|(held, _)| held.eq_ignore_ascii_case(name)) {
            Some(held) => held.1 = Some(&written),
            None => parts.params.push((name, Some(&written))),
        }
        let rendered = parts.render();
        self.user = Some(rendered);
        Ok(self.normalized())
    }

    /// This URI without the user parameters named `name`, letter case
    /// ignored; unchanged when it holds none.
    pub fn without_user_param(mut self, name: &str) -> Self {
        let Some(userinfo) = self.user.clone() else {
            return self;
        };
        let mut parts = Userinfo::of(userinfo.as_str());
        let before = parts.params.len();
        parts.params.retain(|(held, _)| !held.eq_ignore_ascii_case(name));
        if parts.params.len() == before {
            return self;
        }
        self.user = Some(parts.render());
        self.normalized()
    }

    /// Refused unless the scheme is sip or sips, the schemes with a user.
    fn sip_or_sips(&self) -> Result<(), WriteRefusal> {
        match self.is_sip_or_sips() && self.opaque_part.is_none() {
            true => Ok(()),
            false => Err(refusal(format!("a {:?} URI has no user", self.scheme()))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uri(text: &str) -> Uri {
        Uri::parse(&SipStr::owned(text)).unwrap_or_else(|e| panic!("{text}: {}", e.reason))
    }

    fn reread(uri: &Uri) -> Uri {
        let text = uri.to_string();
        Uri::parse(&SipStr::owned(&text)).unwrap_or_else(|e| panic!("{text}: {}", e.reason))
    }

    #[test]
    fn the_user_alone_leaves_out_its_parameters_and_the_password() {
        let read = uri("sip:5550100;tgrp=a1;trunk-context=example.com;isub:secret@example.com");
        assert_eq!(read.user_alone(), Some("5550100"));
        let params: Vec<_> = read.user_params().collect();
        assert_eq!(
            params,
            [("tgrp", Some("a1")), ("trunk-context", Some("example.com")), ("isub", None)]
        );
        assert_eq!(read.password(), Some("secret"));
        assert_eq!(uri("sip:%2B5550100@example.com").user_alone(), Some("%2B5550100"));
        assert_eq!(uri("sip:%2B5550100@example.com").password(), None);
        assert_eq!(uri("sip:example.com").user_alone(), None);
        assert_eq!(uri("sip:example.com").user_params().count(), 0);
        assert_eq!(uri("tel:+15550100;phone-context=example.com").user_alone(), None);
    }

    #[test]
    fn a_user_written_alone_keeps_the_parameters_and_the_password() {
        let read = uri("sip:5550100;tgrp=a1:secret@example.com;user=phone");
        let written = read.with_user_alone("5550199").expect("a user");
        assert_eq!(written.to_string(), "sip:5550199;tgrp=a1:secret@example.com;user=phone");
        let created = uri("sip:example.com").with_user_alone("alice").expect("a user");
        assert_eq!(created.to_string(), "sip:alice@example.com");
    }

    #[test]
    fn a_byte_that_would_add_a_part_is_written_escaped() {
        let base = uri("sip:5550100;tgrp=a1@example.com");
        for (user, written) in [
            ("555;tgrp=x", "555%3Btgrp=x"),
            ("a@b", "a%40b"),
            ("a:b", "a%3Ab"),
            ("a?b", "a%3Fb"),
            ("a>,<sip:x@y>", "a%3E,%3Csip%3Ax%40y%3E"),
            ("\"a\" b", "%22a%22%20b"),
            ("é", "%C3%A9"),
            ("%2B555", "%2B555"),
        ] {
            let read = reread(&base.clone().with_user_alone(user).expect(user));
            assert_eq!(read.user_alone(), Some(written), "{user}");
            assert_eq!(read.user_params().collect::<Vec<_>>(), [("tgrp", Some("a1"))], "{user}");
            assert_eq!(read.host(), "example.com", "{user}");
        }
    }

    #[test]
    fn a_user_that_cannot_be_written_is_refused() {
        let base = uri("sip:5550100@example.com");
        for user in ["", "12%4", "%zz", "a\r\nb", "a\0b", "100%"] {
            let refused = base.clone().with_user_alone(user).expect_err(user);
            assert_eq!(refused.position, Position::UriUser, "{user:?}");
        }
        let tel = uri("tel:+15550100");
        assert!(tel.clone().with_user_alone("5550100").is_err());
        assert!(tel.with_user_param("tgrp", "a1").is_err());
    }

    #[test]
    fn a_user_parameter_is_written_in_place_or_after_the_others() {
        let base = uri("sip:5550100;TGRP=a1@example.com");
        let replaced = reread(&base.clone().with_user_param("tgrp", "b2").expect("a value"));
        assert_eq!(replaced.user_params().collect::<Vec<_>>(), [("TGRP", Some("b2"))]);
        let added = reread(&base.with_user_param("trunk-context", "+1-555").expect("a value"));
        assert_eq!(
            added.user_params().collect::<Vec<_>>(),
            [("TGRP", Some("a1")), ("trunk-context", Some("+1-555"))]
        );
        let escaped = reread(
            &uri("sip:5550100@example.com").with_user_param("tgrp", "a;b=c:d").expect("a value"),
        );
        assert_eq!(escaped.user_params().collect::<Vec<_>>(), [("tgrp", Some("a%3Bb%3Dc%3Ad"))]);
        assert_eq!(escaped.user_alone(), Some("5550100"));
    }

    #[test]
    fn a_user_parameter_needs_a_user_and_a_name() {
        assert!(uri("sip:example.com").with_user_param("tgrp", "a1").is_err());
        let base = uri("sip:5550100@example.com");
        for name in ["", "a;b", "a=b", "a b"] {
            assert!(base.clone().with_user_param(name, "x").is_err(), "{name:?}");
        }
    }

    #[test]
    fn a_user_parameter_is_removed_by_name() {
        let base = uri("sip:5550100;tgrp=a1;isub=2@example.com");
        let removed = reread(&base.clone().without_user_param("TGRP"));
        assert_eq!(removed.user_params().collect::<Vec<_>>(), [("isub", Some("2"))]);
        assert_eq!(removed.user_alone(), Some("5550100"));
        assert_eq!(base.clone().without_user_param("other").to_string(), base.to_string());
    }
}
