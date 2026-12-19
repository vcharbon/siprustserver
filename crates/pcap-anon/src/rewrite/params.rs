//! The parameters of a MIME field value (RFC 2045 §5.1, RFC 2183 §2), each
//! by its byte span: a leading value (a media type, a disposition type),
//! then `;`-separated parameters, a value a token or a quoted string whose
//! `;` separates nothing.

use std::ops::Range;

/// One parameter: its name and its value, each trimmed of blanks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Param {
    pub name: Range<usize>,
    pub value: Option<Range<usize>>,
}

/// A field value read as its leading value and its parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Spanned {
    pub lead: Range<usize>,
    pub params: Vec<Param>,
}

impl Spanned {
    /// The value span of the parameter named `name` (any case), if stated.
    pub(crate) fn value_of(&self, value: &[u8], name: &str) -> Option<Range<usize>> {
        self.params
            .iter()
            .find(|p| value[p.name.clone()].eq_ignore_ascii_case(name.as_bytes()))
            .and_then(|p| p.value.clone())
    }
}

/// `value` read as a leading value and its parameters.
pub(crate) fn spanned(value: &[u8]) -> Spanned {
    let lead_end = separator(value, 0);
    let lead = trimmed(value, 0..lead_end);
    let mut params = Vec::new();
    let mut at = lead_end;
    while at < value.len() {
        let start = at + 1;
        let end = separator(value, start);
        let param = match value[start..end].iter().position(|b| *b == b'=') {
            Some(eq) => Param {
                name: trimmed(value, start..start + eq),
                value: Some(trimmed(value, start + eq + 1..end)),
            },
            None => Param { name: trimmed(value, start..end), value: None },
        };
        params.push(param);
        at = end;
    }
    Spanned { lead, params }
}

/// Where the `;` that ends the element starting at `from` stands, outside a
/// quoted string; the end of `value` when none does.
fn separator(value: &[u8], from: usize) -> usize {
    let mut quoted = false;
    let mut i = from;
    while i < value.len() {
        match value[i] {
            b'\\' if quoted => i += 1,
            b'"' => quoted = !quoted,
            b';' if !quoted => return i,
            _ => {}
        }
        i += 1;
    }
    value.len()
}

/// `range` of `value` without its leading and trailing blanks.
fn trimmed(value: &[u8], range: Range<usize>) -> Range<usize> {
    let blank = |b: &u8| b.is_ascii_whitespace();
    let start = range.start + value[range.clone()].iter().take_while(|b| blank(b)).count();
    let end = range.end - value[start..range.end].iter().rev().take_while(|b| blank(b)).count();
    start..end
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(value: &str) -> (String, Vec<(String, Option<String>)>) {
        let s = spanned(value.as_bytes());
        let text = |r: Range<usize>| value[r].to_string();
        let params = s.params.into_iter().map(|p| (text(p.name), p.value.map(text))).collect();
        (text(s.lead), params)
    }

    #[test]
    fn a_value_reads_as_its_lead_and_its_parameters() {
        let (lead, params) =
            texts("multipart/related; type=\"application/sdp\" ;start=\"<a;b@h>\"");
        assert_eq!(lead, "multipart/related");
        assert_eq!(
            params,
            [
                ("type".to_string(), Some("\"application/sdp\"".to_string())),
                ("start".to_string(), Some("\"<a;b@h>\"".to_string())),
            ]
        );
    }

    #[test]
    fn a_quoted_value_keeps_its_escaped_quote_and_a_bare_name_has_no_value() {
        let (lead, params) = texts("attachment;filename=\"a\\\";b\";x-flag");
        assert_eq!(lead, "attachment");
        assert_eq!(
            params,
            [
                ("filename".to_string(), Some("\"a\\\";b\"".to_string())),
                ("x-flag".to_string(), None),
            ]
        );
    }
}
