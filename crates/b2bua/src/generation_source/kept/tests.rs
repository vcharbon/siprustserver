use std::sync::Mutex;

use super::*;
use crate::config::GenerationValues;

/// A source holding the generations of its map, each with its own
/// `own_release_reason`, that counts the values it is asked.
#[derive(Default)]
struct Counted {
    held: Mutex<Vec<(ConfigGenerationId, Arc<GenerationValues>)>>,
    asked: Mutex<Vec<ConfigGenerationId>>,
}

impl Counted {
    fn hold(&self, id: u64) {
        let values = GenerationValues {
            own_release_reason: Some(format!("SIP;cause=200;text=\"{id}\"")),
            ..GenerationValues::default()
        };
        self.held.lock().unwrap().push((ConfigGenerationId(id), Arc::new(values)));
    }

    fn retire(&self, id: u64) {
        self.held.lock().unwrap().retain(|(held, _)| *held != ConfigGenerationId(id));
    }

    fn asked_of(&self, id: u64) -> usize {
        self.asked.lock().unwrap().iter().filter(|asked| **asked == ConfigGenerationId(id)).count()
    }
}

impl ConfigGenerationSource for Counted {
    fn current(&self) -> ConfigGenerationId {
        ConfigGenerationId(0)
    }

    fn values(&self, generation: ConfigGenerationId) -> Option<Arc<GenerationValues>> {
        self.asked.lock().unwrap().push(generation);
        let held = self.held.lock().unwrap();
        held.iter().find(|(id, _)| *id == generation).map(|(_, values)| values.clone())
    }
}

fn node() -> B2buaConfig {
    B2buaConfig { sip_local_ip: "192.0.2.1".to_string(), ..B2buaConfig::default() }
}

#[test]
fn a_generation_is_composed_once_and_every_resolution_shares_it() {
    let source = Arc::new(Counted::default());
    source.hold(7);
    let kept = KeptGenerations::new(source.clone());
    let node = node();

    let first = kept.config_of(&node, ConfigGenerationId(7)).expect("the source holds 7");
    let second = kept.config_of(&node, ConfigGenerationId(7)).expect("7 is kept");

    assert!(Arc::ptr_eq(&first, &second), "one configuration, shared");
    assert_eq!(source.asked_of(7), 1, "the source is asked once");
    assert_eq!(first.own_release_reason.as_deref(), Some("SIP;cause=200;text=\"7\""));
    assert_eq!(first.sip_local_ip, "192.0.2.1", "the node's own values");
}

#[test]
fn a_generation_the_source_does_not_hold_resolves_to_none() {
    let source = Arc::new(Counted::default());
    let kept = KeptGenerations::new(source.clone());

    assert!(kept.config_of(&node(), ConfigGenerationId(9)).is_none());
}

#[test]
fn a_retired_generation_goes_at_the_next_resolution_of_one_not_kept() {
    let source = Arc::new(Counted::default());
    source.hold(1);
    source.hold(2);
    let kept = KeptGenerations::new(source.clone());
    let node = node();
    kept.config_of(&node, ConfigGenerationId(1)).expect("the source holds 1");
    source.retire(1);

    kept.config_of(&node, ConfigGenerationId(2)).expect("the source holds 2");

    assert!(kept.config_of(&node, ConfigGenerationId(1)).is_none(), "1 is kept no more");
    assert!(kept.config_of(&node, ConfigGenerationId(2)).is_some(), "2 is kept");
}
