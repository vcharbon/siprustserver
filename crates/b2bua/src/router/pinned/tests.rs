use std::sync::Mutex;

use b2bua_core::config_generation::{pin, ConfigGenerationId, GENERATION_EXT};
use serde_json::json;

use super::*;
use crate::config::GenerationValues;
use crate::generation_source::ConfigGenerationSource;

/// A source holding every generation, each with a stamp of its identity,
/// that records each generation it is asked.
#[derive(Default)]
struct Every {
    asked: Mutex<Vec<u64>>,
}

impl Every {
    fn asked(&self) -> Vec<u64> {
        self.asked.lock().unwrap().clone()
    }
}

impl ConfigGenerationSource for Every {
    fn current(&self) -> ConfigGenerationId {
        ConfigGenerationId(1)
    }

    fn values(&self, generation: ConfigGenerationId) -> Option<Arc<GenerationValues>> {
        self.asked.lock().unwrap().push(generation.0);
        let stamp = format!("SIP;cause=200;text=\"{}\"", generation.0);
        Some(Arc::new(GenerationValues {
            own_release_reason: Some(stamp),
            ..GenerationValues::default()
        }))
    }
}

fn kept_of(source: &Arc<Every>) -> KeptGenerations {
    KeptGenerations::new(source.clone())
}

fn call() -> Call {
    let config = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let mut ids = sip_ids::TurnIds::fixed(1);
    let invite = crate::test_call::invite("w0", "w1", "pinned");
    crate::initial_invite::build_initial_call(
        &invite,
        crate::test_call::src(),
        &config,
        &mut ids,
        0,
    )
}

/// The release reason a turn reads under `config`, the stamp of a
/// generation's identity.
fn stamp(config: &Result<TurnConfig<'_>, Missing>) -> Option<String> {
    config.as_ref().ok().and_then(|c| c.own_release_reason.clone())
}

/// A slot whose value names no identity, here a string of one, is a missing
/// generation on a node whose source holds every one, and the source is
/// asked nothing; the same identity as a number reads its generation.
#[test]
fn a_slot_holding_no_identity_is_a_missing_generation() {
    let node = B2buaConfig::default();
    let source = Arc::new(Every::default());
    let kept = kept_of(&source);
    let mut unreadable = call();
    call::helpers::set_call_ext(&mut unreadable, GENERATION_EXT, Some(json!("1")));
    assert!(matches!(turn_config(&node, Some(&kept), &unreadable), Err(Missing)));
    assert_eq!(source.asked(), Vec::<u64>::new());

    let mut pinned = call();
    pin(&mut pinned, ConfigGenerationId(1));
    let read = turn_config(&node, Some(&kept), &pinned);
    assert_eq!(stamp(&read).as_deref(), Some("SIP;cause=200;text=\"1\""));
}

/// A terminating call reads the generation the node keeps, and one pinned to
/// a generation the node does not keep reads none and has the source asked
/// nothing: its ending runs under the node's own values.
#[test]
fn a_terminating_call_never_has_the_source_asked() {
    let node = B2buaConfig::default();
    let source = Arc::new(Every::default());
    let kept = kept_of(&source);
    let mut live = call();
    pin(&mut live, ConfigGenerationId(1));
    assert!(turn_config(&node, Some(&kept), &live).is_ok());
    let asked_while_live = source.asked();

    let mut ending = live.clone();
    ending.state = CallModelState::Terminating;
    let read = turn_config(&node, Some(&kept), &ending);
    assert_eq!(stamp(&read).as_deref(), Some("SIP;cause=200;text=\"1\""), "the kept one");
    let mut unkept = ending.clone();
    pin(&mut unkept, ConfigGenerationId(2));
    assert!(matches!(turn_config(&node, Some(&kept), &unkept), Err(Missing)));
    assert_eq!(source.asked(), asked_while_live, "no turn of an ending call asks the source");
}
