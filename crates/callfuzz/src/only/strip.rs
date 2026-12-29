//! What no word keeps, taken out of an INVITE and of a party's decoration.

use scenario_harness::decoration::Decoration;
use scenario_harness::realcall::InvitePlan;

use super::Only;
use crate::payload;

impl Only {
    /// Take out of `plan` what the notes of `notes` from the `from`th on name
    /// and no word keeps, and those notes with it.
    pub(crate) fn strip_invite(&self, plan: &mut InvitePlan, notes: &mut Vec<String>, from: usize) {
        if self.0.is_none() {
            return;
        }
        let drawn = notes.split_off(from);
        notes.extend(drawn.into_iter().filter_map(|note| self.left_of(plan, note)));
    }

    /// `note` as it stands once what no word keeps is out of `plan`.
    fn left_of(&self, plan: &mut InvitePlan, note: String) -> Option<String> {
        if note.starts_with("head:") {
            let quirks = self.quirks("head", plan.presentation.head_quirks);
            plan.presentation.head_quirks = quirks;
            return (!quirks.is_empty()).then(|| format!("head:{}", quirks.label()));
        }
        if self.keeps(&note) {
            return Some(note);
        }
        let (name, value) = note.split_once(':').unwrap_or((&note, ""));
        let field = value.split([':', '=']).next().unwrap_or_default();
        match name {
            "from-dn" => plan.presentation.from_display = None,
            "to-dn" => plan.presentation.to_display = None,
            "name" => plan.presentation.name_forms.retain(|(canonical, _)| canonical != field),
            "hdr" => plan.headers.retain(|(name, _)| !payload::is_labelled(name, value)),
            "addr" | "text" => plan.headers.retain(|(name, _)| name != field),
            "route-self" => plan.headers.retain(|(name, _)| name != "Route"),
            _ => {}
        }
        None
    }

    /// `decoration`, drawn by the party `role`, without what no word keeps.
    pub(crate) fn strip_decoration(&self, role: &str, decoration: &mut Decoration) {
        let name = format!("decor({role})");
        decoration.headers.retain(|(header, _)| self.keeps(&format!("{name}:{header}")));
        decoration.quirks = self.quirks(&name, decoration.quirks);
        if !self.keeps(&format!("{name}:reason")) {
            decoration.reason = None;
        }
    }
}
