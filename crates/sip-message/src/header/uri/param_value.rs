//! A parameter of a sip or sips URI written by value (RFC 3261 §25.1:
//! `uri-parameter = pname [ "=" pvalue ]`, both `1*paramchar`): the value
//! written escaped where `paramchar` does not admit a byte, so a value
//! never ends the parameter, starts another or the URI's headers, or ends
//! the URI.

use crate::char_class::is_paramchar;
use crate::sip_str::SipStr;
use crate::write_check::{Position, WriteRefusal};

use super::super::params::ParamValue;
use super::escape::escaped;
use super::Uri;

impl Uri {
    /// This URI with the URI parameter `name` holding `value`: in place of
    /// the parameter of that name as [`same_uri_param`](Self::same_uri_param)
    /// tells it, its name kept as written, or after the others, `value`
    /// written escaped where `paramchar` does not admit a
    /// byte of it, `;`, `?`, `=`, `@`, `,` and `>` included, an escape it
    /// holds kept. Refused on a URI other than sip or sips, for a `name`
    /// that is no `pname` as written, and for a `value` empty, holding CR,
    /// LF or NUL, or a `%` that starts no escape.
    pub fn with_param_value(self, name: &str, value: &str) -> Result<Self, WriteRefusal> {
        let refusal = |reason: String| WriteRefusal { position: Position::UriParam, reason };
        if escaped(name, is_paramchar, Position::UriParam).ok().as_deref() != Some(name) {
            return Err(refusal(format!("{name:?} is no parameter name")));
        }
        let written = escaped(value, is_paramchar, Position::UriParam)?;
        if !self.is_sip_or_sips() || self.opaque_part().is_some() {
            return Err(refusal(format!("a {:?} URI has no parameters", self.scheme())));
        }
        Ok(self.with_param(name, ParamValue::Token(SipStr::owned(&written))))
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
    fn a_byte_that_would_add_a_part_is_written_escaped() {
        let base = uri("sip:5550100@example.com;user=phone");
        for (value, written) in [
            ("a;b", "a%3Bb"),
            ("a?b=c", "a%3Fb%3Dc"),
            ("a@b,c>d", "a%40b%2Cc%3Ed"),
            ("\"a\" b", "%22a%22%20b"),
            ("a:b/c[d]", "a:b/c[d]"),
            ("%2B555", "%2B555"),
            ("é", "%C3%A9"),
        ] {
            let read = reread(&base.clone().with_param_value("x", value).expect(value));
            assert_eq!(read.param("x").and_then(ParamValue::as_str), Some(written), "{value}");
            assert_eq!(read.param("user").and_then(ParamValue::as_str), Some("phone"), "{value}");
            assert_eq!(read.params().len(), 2, "{value}");
            assert_eq!(read.escaped_headers().count(), 0, "{value}");
        }
    }

    #[test]
    fn a_parameter_is_written_in_place_letter_case_aside() {
        let base = uri("sip:5550100@example.com;USER=ip;lr");
        let written = reread(&base.with_param_value("user", "phone").expect("a value"));
        assert_eq!(written.to_string(), "sip:5550100@example.com;USER=phone;lr");
    }

    #[test]
    fn a_value_or_a_name_that_cannot_be_written_is_refused() {
        let base = uri("sip:5550100@example.com");
        for value in ["", "a%4", "%zz", "a\r\nb", "a\0b"] {
            let refused = base.clone().with_param_value("x", value).expect_err(value);
            assert_eq!(refused.position, Position::UriParam, "{value:?}");
        }
        for name in ["", "a;b", "a=b", "a b", "a%4"] {
            assert!(base.clone().with_param_value(name, "x").is_err(), "{name:?}");
        }
        assert!(uri("tel:+15550100").with_param_value("x", "1").is_err());
    }
}
