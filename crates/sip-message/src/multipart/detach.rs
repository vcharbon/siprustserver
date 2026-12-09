//! A message body rebuilt without its session description: the entity parts
//! beside it, framed as [`attach`] frames parts that have no description.

use super::{attach, description_entity, entity_parts, Attached};

/// The body carrying every entity part of `body` (typed `content_type`,
/// described by the message's `entity_headers`, [`entity_parts`]) but the one
/// holding its session description ([`description_entity`]): one part left is
/// the body, its entity headers the message's; several are framed
/// `multipart/mixed`; none is no body ([`attach`]). A description nested in a
/// part takes that whole top-level part with it.
pub fn detach(
    content_type: Option<&str>,
    entity_headers: &[(String, String)],
    body: &[u8],
) -> Attached {
    let description = description_entity(content_type, entity_headers, body);
    let others: Vec<_> = entity_parts(content_type, entity_headers, body)
        .into_iter()
        .enumerate()
        .filter(|(index, _)| Some(*index) != description)
        .map(|(_, part)| part)
        .collect();
    attach(None, &[], &[], &others)
}
