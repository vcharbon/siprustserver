//! The base generator's cuts of a call an element re-routes once its first
//! called side failed (`ts/corpus/test/cut/rerouted-through-element.ts`): Alice
//! calls Bob, who answers 503 or nothing at all, and the element sends the call
//! on to Carol, who answers. Each case directory is the generator's output, and
//! `base-generator.test.ts` holds it equal to that output. Each document states
//! why the call moved on from Bob, lints clean and compiles to a plan: the
//! lint refuses a chain whose earlier attempt states no cause
//! (`attempt/cause-missing`).

use std::path::PathBuf;

use pivot_interpreter::plan::Plan;
use pivot_schema::PivotV3;

/// Each case directory under `tests/fixtures`, with the cause its first attempt states.
const CASES: [(&str, &str); 2] =
    [("rerouted-after-503-1", "external:503"), ("rerouted-after-silence-1", "transaction-timeout")];

/// The document of the case directory `case`.
fn document(case: &str) -> PivotV3 {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(case)
        .join(format!("{case}.v3.json"));
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: does not read: {e}", path.display()));
    PivotV3::from_json(&text).unwrap_or_else(|e| panic!("{case}: does not parse: {e}"))
}

#[test]
fn each_cut_states_why_the_call_moved_on_lints_clean_and_compiles() {
    for (case, cause) in CASES {
        let document = document(case);
        let report = pivot_schema::lint(&document);
        assert!(!report.has_errors(), "{case}:\n{}", report.render());
        let causes: Vec<Option<String>> = document
            .calls
            .iter()
            .flat_map(|call| &call.attempts)
            .map(|attempt| attempt.cause.map(|cause| cause.to_string()))
            .collect();
        assert_eq!(causes, [Some(cause.to_string()), None], "{case}: the attempts' causes");
        if let Err(errors) = Plan::compile(document) {
            let detail: Vec<String> = errors.iter().map(ToString::to_string).collect();
            panic!("{case}: the plan refuses it: {}", detail.join("; "));
        }
    }
}
