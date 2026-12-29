//! The tel draws ([`crate::tel`]): every field that accepts a tel URI takes
//! one that reads back as tel under its header's grammar, its parameters on
//! the URI; a field the plan states keeps its value.

use sip_message::header::{NameAddr, Uri};
use sip_message::sip_str::SipStr;

use super::*;

/// The URI an address field states, read as its header reads it.
fn addr_uri(value: &str) -> Uri {
    NameAddr::parse(&SipStr::owned(value)).expect(value).uri().clone()
}

/// Whether `uri` is a tel URI naming a 555 subscriber, a local one with its
/// `phone-context` on the URI (RFC 3966 §5.1.5).
fn drawn_tel(uri: &Uri) -> bool {
    let number = uri.user_identity().unwrap_or_default();
    let local = !number.starts_with('+');
    uri.scheme() == "tel"
        && number.trim_start_matches("+1").starts_with("555")
        && (!local || uri.param("phone-context").is_some())
}

#[tokio::test(start_paused = true)]
async fn every_field_accepting_tel_takes_one_that_reads_back_as_tel() {
    let (h, alice, bob) = agents("callfuzz-tel").await;
    let env = env(&alice, &bob, "t");
    let config = direct().with(Dim::Tel, 100);
    let mut seen = std::collections::BTreeSet::new();
    for seed in 0..200 {
        let mut call = basic(&env);
        let refer_to = "<sip:charlie@192.0.2.9>".to_string();
        let refer =
            GoalStep::Refer { refer_to: refer_to.clone(), authorization: None, referred_by: None };
        call.actors[1].goals.push(Goal::new(Barrier::None, refer));
        let mut notes = Vec::new();
        perturb(&mut Rng::new(seed), &mut call, &config, &mut notes);
        seen.extend(notes.iter().filter_map(|n| n.strip_prefix("tel:")).map(str::to_string));
        let plan = invite_plan(&call);
        if notes.iter().any(|n| n == "tel:ruri") {
            let ruri = plan.ruri.as_deref().expect("a drawn R-URI");
            assert!(drawn_tel(&Uri::parse(&SipStr::owned(ruri)).expect(ruri)), "{ruri}");
        }
        for (note, value) in [("tel:from", &plan.from), ("tel:to", &plan.to)] {
            if notes.iter().any(|n| n == note) {
                let value = value.as_deref().expect(note);
                assert!(drawn_tel(&addr_uri(value)), "seed {seed}: {note} {value}");
            }
        }
        for (name, value) in &plan.headers {
            if notes.contains(&format!("tel:{name}")) {
                assert!(drawn_tel(&addr_uri(value)), "seed {seed}: {name} {value}");
            }
        }
        let refer = call.actors[1].goals.iter().find_map(|g| match &g.step {
            GoalStep::Refer { refer_to, referred_by, .. } => Some((refer_to, referred_by)),
            _ => None,
        });
        let (to, by) = refer.expect("the REFER goal");
        match notes.iter().any(|n| n == "tel:refer-to") {
            true => assert!(drawn_tel(&addr_uri(to)), "seed {seed}: Refer-To {to}"),
            false => assert_eq!(to, &refer_to, "seed {seed}: an undrawn Refer-To is kept"),
        }
        if let Some(by) = by {
            assert!(drawn_tel(&addr_uri(by)), "seed {seed}: Referred-By {by}");
        }
    }
    for field in [
        "ruri",
        "from",
        "to",
        "P-Asserted-Identity",
        "P-Preferred-Identity",
        "refer-to",
        "referred-by",
    ] {
        assert!(seen.contains(field), "{field} never drawn: {seen:?}");
    }
    h.finish().await;
}

/// Each field of a REFER is kept alone as it was drawn, the other as the call
/// states it.
#[tokio::test(start_paused = true)]
async fn a_refer_keeps_the_fields_named_alone() {
    let (h, alice, bob) = agents("callfuzz-tel-only").await;
    let env = env(&alice, &bob, "t");
    let stated = ("<sip:charlie@192.0.2.9>".to_string(), None);
    let drawn = |seed, words: &[&str]| {
        let words: Vec<String> = words.iter().map(|word| word.to_string()).collect();
        let config = FuzzConfig { only: Only::parse(&words).unwrap(), ..direct() };
        let refer = GoalStep::Refer {
            refer_to: stated.0.clone(),
            authorization: None,
            referred_by: stated.1.clone(),
        };
        let mut call = basic(&env);
        call.actors[1].goals.push(Goal::new(Barrier::None, refer));
        perturb(&mut Rng::new(seed), &mut call, &config.with(Dim::Tel, 100), &mut Vec::new());
        let mut goals = call.actors.into_iter().flat_map(|a| a.goals);
        let refer = goals.find_map(|g| match g.step {
            GoalStep::Refer { refer_to, referred_by, .. } => Some((refer_to, referred_by)),
            _ => None,
        });
        refer.expect("the REFER goal")
    };
    let mut both = 0;
    for seed in 0..48 {
        let (to, by) = drawn(seed, &[]);
        both += usize::from(to != stated.0 && by.is_some());
        assert_eq!(drawn(seed, &["tel:refer-to"]), (to, None), "seed {seed}");
        assert_eq!(drawn(seed, &["tel:referred-by"]), (stated.0.clone(), by), "seed {seed}");
        assert_eq!(drawn(seed, &["tel:ruri"]), stated, "seed {seed}");
    }
    assert!(both > 5, "{both} of 48 draw both");
    h.finish().await;
}
