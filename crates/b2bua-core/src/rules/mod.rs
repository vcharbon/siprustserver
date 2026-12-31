//! The rule engine — declarative match descriptors ([`b2bua_sdk::model`]), a
//! first-match/layer-ranked executor, the action vocabulary + executor
//! ([`actions`]), framework invariants, and the rule families: the CORE
//! lifecycle set ([`defaults`]), the 18x-policy services ([`relay_first_18x`],
//! [`promote_pem`]), REFER transfer ([`refer_transfer`]), release/reroute
//! ([`release_reroute`]), evidence the record cannot explain ([`evidence`]), a 2xx
//! after the dialog's BYE ([`ended_dialog_2xx`]), and an operator's release
//! ([`operator_release`]).

pub mod actions;
pub mod capabilities;
pub mod charging;
pub mod crossed_cancel;
pub mod defaults;
pub mod docgen;
mod drawn_description;
pub mod ended_dialog_2xx;
pub mod evidence;
pub mod executor;
mod held_ack;
pub mod invariants;
pub mod kind_methods;
pub mod kinds_held;
pub mod lifecycle_delivery;
pub mod method_table;
pub mod operator_release;
mod pending_refusal;
mod pending_reinvite;
pub mod promote_pem;
pub mod refer_transfer;
pub mod relay;
pub mod relay_first_18x;
pub mod release_reroute;
pub mod service;
pub mod stated_headers;

pub use actions::ActionExecutor;
pub use b2bua_sdk::model::{
    AttemptOpening, Effect, EffectKind, LifecycleEvent, Match, MatchKind, MessageTransform,
    RouteAnswer, RuleAction, RuleCall, RuleContext, RuleDefinition, RuleHandleResult, StatusMatch,
    TimerDelay, CORE_LAYER, SERVICE_LAYER,
};
pub use b2bua_sdk::relayed_final::RelayedFinal;
pub use defaults::{default_rules, default_rules_with, ComposeOptions};
pub(crate) use defaults::{force_terminal_actions, rack_tokens};
pub use docgen::{check_registry, render_registry, render_registry_html, MachineGraph};
pub use executor::{execute_rules, execute_turn, pick_ranked};
pub use promote_pem::promote_pem_rules;
pub use refer_transfer::{transfer_rules, transfer_seed_rules, transfer_service_def};
pub use relay_first_18x::{relay_first_18x_rules, relay_first_18x_service_def};
pub use service::{compose_rules, seed_services, ServiceDef, ServiceSeed, Terminal};

// Re-exported for the `define_service!` / `sm_rule!` macros (and the public Rule
// SDK) so authored services reference framework types through `$crate`.
pub use call::{Call, MachineId, StateLabel};
