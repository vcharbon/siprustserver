use std::collections::{BTreeMap, BTreeSet};

use callfuzz::dims::TABLE;
use callfuzz::Dim;
use e2e_model::EndpointConfig;
use loadgen::app::parse_from;

use super::*;

/// The flags the command line `args` states after the command's name.
fn flags(args: &[&str]) -> FuzzFlags {
    let line = ["callfuzz-loadgen"].iter().chain(args);
    parse_from(&Fuzzed::default(), line).expect("the command line parses").0
}

fn rated(rates: &[&str]) -> Result<FuzzConfig, String> {
    FuzzFlags { fuzz_rate: rates.iter().map(|r| r.to_string()).collect(), ..flags(&[]) }.config()
}

/// The rates `config` states for the cancel, the bare final and the offer.
fn three(config: &FuzzConfig) -> [u64; 3] {
    [Dim::Cancel, Dim::BareFinal, Dim::Offer].map(|dim| config.pct(dim))
}

#[test]
fn a_rate_states_its_dimension_and_leaves_the_others_at_their_defaults() {
    let config = rated(&["bare-final=100"]).unwrap();
    assert_eq!(three(&config), [25, 100, 50]);
}

#[test]
fn all_states_every_rate_and_a_later_word_its_own() {
    let config = rated(&["all=0", "offer=40"]).unwrap();
    assert_eq!(three(&config), [0, 0, 40]);
    let drawn = TABLE.iter().filter(|row| config.pct(row.dim) != 0).map(|row| row.word);
    assert_eq!(drawn.collect::<Vec<_>>(), ["offer"]);
    assert_eq!(three(&rated(&["offer=40", "all=0"]).unwrap()), [0, 0, 0], "the last word holds");
}

#[test]
fn the_signalling_and_the_audio_are_each_rated_apart() {
    let audio_rate = |config: &FuzzConfig| config.pct(Dim::Source);
    let quiet = rated(&["signalling=0"]).unwrap();
    assert_eq!(three(&quiet), [0, 0, 0]);
    let default = FuzzConfig::default();
    assert_eq!(audio_rate(&quiet), 0, "no audio is drawn where none is said");
    let mut rates = default.rates;
    rates.state("signalling=0").unwrap();
    let said = FuzzConfig { rates, ..default };
    assert_eq!((three(&said), audio_rate(&said)), ([0, 0, 0], audio_rate(&default)));
}

#[test]
fn a_rate_that_states_no_known_dimension_or_no_percent_is_refused() {
    let refused = |rate| rated(&[rate]).unwrap_err();
    assert_eq!(refused("offer=101"), "\"offer=101\" is over 100 percent");
    assert_eq!(three(&rated(&["offer=100"]).unwrap()), [25, 30, 100], "100 is a percent");
    assert_eq!(refused("offer"), "\"offer\" holds no =");
    assert_eq!(refused("offer=-1"), "\"offer=-1\" states no percent");
    assert_eq!(refused("offer="), "\"offer=\" states no percent");
    let unknown = refused("dance=5");
    assert!(
        unknown.starts_with("\"dance\" is none of all, audio, signalling, cancel, "),
        "{unknown}"
    );
    assert!(unknown.contains(", bare-final, "), "{unknown}");
}

#[test]
fn the_refusals_failed_over_on_are_those_of_the_shape_unless_stated() {
    assert_eq!(flags(&[]).fuzz_failover_on, callshapes::failover::FAILOVER_ON);
    assert_eq!(flags(&["--fuzz-failover-on", "486,503"]).fuzz_failover_on, [486, 503]);
}

#[test]
fn the_seeds_are_read_in_decimal_and_in_hex() {
    let config = flags(&["--fuzz-seed", "0x1f", "--fuzz-call-seed", "42"]).config().unwrap();
    assert_eq!((config.run_seed, config.call_seed), (31, Some(42)));
}

/// The words kept leave every other dimension undrawn, whatever its rate.
#[test]
fn the_words_kept_leave_the_rest_undrawn_and_an_unknown_one_is_refused() {
    let kept = |words: &[&str]| {
        let fuzz_only = words.iter().map(|word| word.to_string()).collect();
        FuzzFlags { fuzz_only, ..flags(&["--fuzz-rate", "nat=100"]) }.config()
    };
    let drawn = |config: FuzzConfig| {
        let drawn = TABLE.iter().filter(|row| config.pct(row.dim) != 0).map(|row| row.word);
        drawn.collect::<Vec<_>>()
    };
    let words = ["decor(bob):cseq-tab", "jitter"];
    assert_eq!(drawn(kept(&words).unwrap()), ["jitter", "decor"]);
    assert_eq!(drawn(flags(&["--fuzz-only", "jitter"]).config().unwrap()), ["jitter"]);
    assert_eq!(drawn(kept(&["none"]).unwrap()), Vec::<&str>::new());
    assert!(kept(&["dance"]).unwrap_err().starts_with("\"dance\" is no word of a draw"));
}

#[test]
fn the_command_line_is_refused_where_a_flag_states_nothing_it_may() {
    let refused = |flag, value| {
        let parsed = parse_from(&Fuzzed::default(), ["callfuzz-loadgen", flag, value]);
        parsed.map(|_| ()).expect_err("the command line is refused").to_string()
    };
    assert!(refused("--fuzz-seed", "seven").contains("\"seven\" is no seed"));
    assert!(refused("--fuzz-call-seed", "0xzz").contains("\"0xzz\" is no seed"));
    assert!(refused("--fuzz-rate", "offer=101").contains("over 100 percent"));
    assert!(refused("--fuzz-failover-on", "503,302").contains("refuses with 302"));
    assert!(refused("--fuzz-cells", "then=dance").contains("no cell states then=dance"));
}

/// What docs/testing/callfuzz.md types to put each row of its table back:
/// beside `--fuzz-black-box`, the last in its place.
const KEEPALIVE: &str = "end=caller-bye|callee-bye|cancel-before-1xx|cancel-crossing-1xx|\
    cancel-after-1xx|cancel-then-early-bye|cancel-crossing-final|cancel-after-final|\
    ack-withheld|bye-before-ack|prack-withheld|bye-crossing-ack|keepalive-unanswered";
const PRACK: &str = "end=caller-bye|callee-bye|cancel-before-1xx|cancel-crossing-1xx|\
    cancel-after-1xx|cancel-then-early-bye|cancel-crossing-final|cancel-after-final|\
    ack-withheld|bye-before-ack|prack-withheld|bye-crossing-ack|prack-unanswered";
const PROBED: [&str; 6] = [
    "--fuzz-cells",
    "end!=keepalive-unanswered|prack-unanswered",
    "--fuzz-rate",
    "nat=0",
    "--fuzz-rate",
    "origin-break=0",
];

/// The black-box draw leaves out what the preset names. Each term the page
/// gives puts its row back and nothing else.
#[test]
fn each_row_of_the_black_box_draw_is_put_back_as_the_page_types_it() {
    let config = |args: &[&str]| flags(args).config().unwrap();
    let endings = |args: &[&str]| -> BTreeSet<String> {
        let flags = flags(args);
        let cells = flags.cells(flags.config().unwrap()).unwrap();
        let word = |cell: &str| cell.split(' ').find(|w| w.starts_with("end=")).map(str::to_owned);
        (0..40_000).filter_map(|n| word(&cells.cell_of(cells.seed_at(n)).to_string())).collect()
    };
    let plain = config(&["--fuzz-black-box"]);
    let rates = [Dim::Copy, Dim::Nat, Dim::OriginBreak].map(|dim| plain.pct(dim));
    assert_eq!((rates, plain.probe), ([0, 0, 0], false));
    for (dim, rate, pct) in [
        (Dim::Copy, "copy=5", 5),
        (Dim::Nat, "nat=20", 20),
        (Dim::OriginBreak, "origin-break=5", 5),
    ] {
        let stated = config(&["--fuzz-black-box", "--fuzz-rate", rate]);
        assert_eq!(stated, plain.with(dim, pct), "{rate}");
    }
    let (every, fair) = (endings(&[]), endings(&["--fuzz-black-box"]));
    let left_out: Vec<&String> = every.difference(&fair).collect();
    assert_eq!(left_out, ["end=keepalive-unanswered", "end=prack-unanswered"]);
    for (term, back) in [(KEEPALIVE, left_out[0]), (PRACK, left_out[1])] {
        let stated = endings(&["--fuzz-black-box", "--fuzz-cells", term]);
        assert_eq!(stated.difference(&fair).collect::<Vec<_>>(), [back], "{term}");
        assert!(stated.is_superset(&fair), "{term}");
    }
    assert_eq!(config(&PROBED), FuzzConfig { probe: true, cells: "", ..plain });
    assert_eq!(endings(&PROBED), fair);
}

/// An ending left out beside the preset leaves the preset's own out too.
#[test]
fn a_term_that_leaves_cells_out_adds_to_the_black_box_draw() {
    let args = ["--fuzz-black-box", "--fuzz-cells", "end!=ack-withheld,then=bye,talk=short"];
    let flags = flags(&args);
    let cells = flags.cells(flags.config().unwrap()).unwrap();
    let drawn = (0..2000).map(|n| cells.cell_of(cells.seed_at(n)).to_string());
    let left_out = ["end=ack-withheld", "end=keepalive-unanswered", "end=prack-unanswered"];
    let found: Vec<String> = drawn.filter(|c| left_out.iter().any(|out| c.contains(out))).collect();
    assert_eq!(found, Vec::<String>::new());
}

/// The registry of a run between a caller and a callee, under the flags
/// `args` states.
pub(super) fn registry(args: &[&str]) -> ShapeRegistry {
    on_network(&Fuzzed::default(), args, false).expect("the shapes")
}

/// [`registry`] of `product`, on a network that loses copies where `lossy`.
pub(super) fn on_network(
    product: &Fuzzed,
    args: &[&str],
    lossy: bool,
) -> Result<ShapeRegistry, String> {
    let addr = |s: &str| s.parse().expect("an address");
    let roles = [("alice", "127.0.0.1:6000"), ("bob", "127.0.0.1:6001"), ("lb", "127.0.0.1:5060")];
    let endpoint = EndpointConfig {
        schema: None,
        infra_shape: "test".into(),
        roles: roles
            .map(|(role, at)| (role.to_string(), addr(at)))
            .into_iter()
            .collect::<BTreeMap<_, _>>(),
        recv_timeout_ms: 1000,
        egress: None,
    };
    product.registry(&flags(args), &RunLayout { endpoint: &endpoint, lossy, echoes: false })
}

/// The faults of the calls `tokens` name, of shape `shape`, in a run under
/// `args`.
fn faults(args: &[&str], shape: &'static str, tokens: &[&str]) -> Vec<CallFaults> {
    let product = Fuzzed::default();
    on_network(&product, args, false).expect("the shapes");
    let of = product.faults(&flags(args)).unwrap().expect("the fuzzer states its faults");
    tokens.iter().map(|token| of(shape, token)).collect()
}

/// A call placed again by its seed meets the faults it met in its run, its
/// lost message among them, whichever shape it is of and wherever it falls.
#[test]
fn a_call_placed_again_meets_its_faults() {
    const LOSING: [&str; 2] = ["--fuzz-rate", "lost-message=100"];
    let run = faults(&LOSING, CELL_ID, &["a", "b", "c"]);
    let config = flags(&LOSING).config().unwrap();
    let cells = flags(&LOSING).cells(config).unwrap();
    for (nth, met) in run.iter().enumerate() {
        let seed = cells.seed_at(nth as u64).to_string();
        let again = [&LOSING[..], &["--fuzz-call-seed", &seed]].concat();
        assert_eq!(faults(&again, CELL_ID, &["z"]), [*met]);
        assert_eq!(met.lost, callfuzz::lost_message(cells.seed_at(nth as u64), &config));
    }
    let run = faults(&LOSING, FAILOVER_ID, &["a", "b", "c"]);
    let failovers = Failovers::new(&flags(&LOSING).fuzz_failover_on, config).unwrap();
    for (nth, met) in run.iter().enumerate() {
        let seed = failovers.seed_at(nth as u64);
        let text = seed.to_string();
        let again = [&LOSING[..], &["--fuzz-call-seed", &text]].concat();
        assert_eq!(faults(&again, FAILOVER_ID, &["z"]), [*met]);
        let config = callfuzz::failover::config(config);
        assert_eq!(met.lost, callfuzz::lost_message(seed, &config));
    }
    let of_token = faults(&LOSING, "fz_basic_call", &["a", "b"]);
    let seed = config.seed_of("b").to_string();
    let again = [&LOSING[..], &["--fuzz-call-seed", &seed]].concat();
    assert_eq!(faults(&again, "fz_basic_call", &["z"]), of_token[1..]);
    assert_ne!(of_token[0].seed, of_token[1].seed);
    assert_eq!(faults(&[], CELL_ID, &["a"])[0].lost, None, "none unless asked");
}

/// The parties send again what is lost, and an exchange loses two copies at
/// most, unless the run states another number.
#[test]
fn the_parties_recover_what_a_run_loses() {
    let args = |stated: &[&str]| {
        let line = ["callfuzz-loadgen", "--drop-rate", "0.02"].iter().chain(stated);
        parse_from(&Fuzzed::default(), line).expect("the command line parses").1
    };
    let capped = [&[][..], &["--exchange-faults-max", "0"]].map(args);
    assert_eq!(capped.map(|a| (a.auto_retransmit, a.exchange_faults_max)), [(true, 2), (true, 0)]);
}

#[test]
fn the_shapes_offered_are_the_drawn_ones_and_the_wrapped_calls_between_two_parties() {
    let registry = registry(&[]);
    for kept in
        [CELL_ID, FAILOVER_ID, "fz_basic_call", "fz_reinvite", "fz_forked", "fz_invite_reject"]
    {
        assert!(registry.get(kept).is_some(), "{kept} is offered");
    }
    let left_out = [
        "refer",
        "refer_charlie_reject",
        "rerouting_prack",
        "rerouting_noanswer",
        "long_call",
        "options_hold",
    ];
    let shipped = ShapeRegistry::with_defaults();
    for id in left_out {
        assert!(shipped.get(id).is_some(), "{id} is shipped");
        assert!(registry.get(&format!("fz_{id}")).is_none(), "{id} is offered");
    }
    for shape in registry.iter() {
        let roles: Vec<_> = shape.callee_legs().iter().map(|leg| leg.role).collect();
        let bound: &[&str] = if shape.id == FAILOVER_ID { &["bob", "bob2"] } else { &["bob"] };
        assert_eq!(roles, bound, "{} asks for another callee", shape.id);
    }
}

/// The `meta` of the report of a run that places no call, under `args`.
async fn reported(name: &str, args: &[&str]) -> serde_json::Value {
    let dir = std::env::temp_dir().join(format!("product-{}-{name}", std::process::id()));
    let out_dir = dir.display().to_string();
    let line = ["callfuzz-loadgen", "--duration", "0", "--scenario", "fz_cell=1"]
        .into_iter()
        .chain(["--shared-socket", "--base-port", "0", "--metrics-addr", "127.0.0.1:0"])
        .chain(["--target", "127.0.0.1:5060", "--out-dir", &out_dir])
        .chain(args.iter().copied());
    let product = Fuzzed::default();
    let (flags, args) = parse_from(&product, line).expect("the command line parses");
    loadgen::app::run(&product, &flags, args).await.expect("the run");
    let report = std::fs::read(dir.join("load-result.json")).expect("its report");
    std::fs::remove_dir_all(&dir).expect("its directory");
    let mut report: serde_json::Value = serde_json::from_slice(&report).expect("JSON");
    report["meta"].take()
}

/// A run's report states each address of the system its command does, and no
/// list where it states none.
#[tokio::test(start_paused = true)]
async fn the_addresses_of_the_system_are_in_the_report() {
    let none = reported("unstated", &[]).await;
    assert_eq!(
        (none["target"].as_str(), none.get("systemAddresses")),
        (Some("127.0.0.1:5060"), None)
    );
    let stated = ["--system-address", "127.0.0.1:5061", "--system-address", "[2001:db8:0::6]:5060"];
    let meta = reported("stated", &stated).await;
    let addresses = serde_json::json!(["127.0.0.1:5061", "[2001:db8::6]:5060"]);
    assert_eq!((&meta["target"], &meta["systemAddresses"]), (&none["target"], &addresses));
}

/// Each end of a run's calls whose media is SRTP is named, its suites in the
/// order its offers state them.
#[test]
fn the_ends_whose_media_is_srtp_are_named_one_by_one() {
    let read = |words: &[&str]| {
        let flags = words.iter().flat_map(|word| ["--fuzz-srtp", word]);
        let parsed = parse_from(&Fuzzed::default(), ["callfuzz-loadgen"].into_iter().chain(flags));
        parsed.map(|_| ()).map_err(|e| e.to_string())
    };
    assert_eq!(read(&["caller"]), Ok(()));
    assert_eq!(read(&["called=AES_CM_128_HMAC_SHA1_80,AEAD_AES_128_GCM", "caller"]), Ok(()));
    assert!(read(&["bob"]).unwrap_err().contains("neither caller nor called"));
    assert!(read(&["caller=NULL"]).unwrap_err().contains("NULL is none of AEAD_AES_256_GCM"));
    assert!(read(&["caller", "caller"]).unwrap_err().contains("caller is named twice"));
}

/// SRTP numbers no packet of a source half a turn of its sequence or more
/// ahead (RFC 3711 §3.3.1): no numbering leaps unless its rate is stated.
#[test]
fn no_numbering_leaps_under_srtp_unless_its_rate_is_stated() {
    let leaps = |words: &[&str]| {
        let words = [&["--fuzz-audio", "heard"], words].concat();
        flags(&words).config().unwrap().pct(Dim::Leap)
    };
    assert_ne!(leaps(&[]), 0);
    assert_eq!(leaps(&["--fuzz-srtp", "called"]), 0);
    assert_eq!(leaps(&["--fuzz-srtp", "called", "--fuzz-rate", "leap=7"]), 7);
}
