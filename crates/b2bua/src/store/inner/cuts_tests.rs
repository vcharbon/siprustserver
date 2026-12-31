//! Every write of the call map, cut at each of its steps in turn: the next
//! pass leaves the tables as whole as a write that ran to its end, whatever was
//! written between the two, and the call beside it keeps all it had.

use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use call::{call_index_keys, Call, LimiterEntry, OutboundInvite, RequestRecord};

use super::cuts;
use crate::metrics::B2buaMetrics;
use crate::store::{CallState, CallTopology, Enveloped, MaterialiseOrigin};
use crate::test_call::{invite, src};

/// A call on `cid` whose outgoing leg is on `b_call_id`.
fn call(cid: &str, b_call_id: &str) -> Call {
    let config = crate::config::B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let mut ids = sip_ids::TurnIds::fixed(1);
    let invite = invite("w0", "w1", cid);
    let mut call = crate::initial_invite::build_initial_call(&invite, src(), &config, &mut ids, 0);
    let mut b = call.a_leg.clone();
    b.leg_id = "b-1".into();
    b.call_id = b_call_id.into();
    b.invite = Some(RequestRecord::dialled(1, None, OutboundInvite::new("btag", 0)));
    call::helpers::add_b_leg(&mut call, b);
    call
}

/// `call`, moved onto a limiter id nothing holds for it.
fn uncounted(mut call: Call) -> Call {
    call.limiter.replace_set(vec![LimiterEntry { id: "trunk".into(), limit: 1 }], true);
    assert!(call.limiter.runs_uncounted());
    call
}

fn backed_by(bak: &str) -> Option<CallTopology> {
    Some(CallTopology::new("w0", bak, 1, 0))
}

/// The Call-ID of the outgoing leg of the call beside, which some writes take
/// over.
const SHARED: &str = "shared@192.0.2.9";
const OWN: &str = "own@192.0.2.9";

struct Scene {
    state: CallState,
    beside: String,
    written: String,
}

impl Scene {
    /// The call beside, alone.
    fn alone() -> Self {
        let state = CallState::new("w0", B2buaMetrics::new());
        let beside = state.create(uncounted(call("beside", SHARED)), backed_by("w1"));
        let written = call("written", OWN).call_ref;
        Self { state, beside, written }
    }

    /// The call beside, and the one to write, resident on `b_call_id` with a
    /// lock entry and every mark. The call beside is written last: it holds the
    /// key both have.
    async fn both(b_call_id: &str) -> Self {
        let scene = Self::alone();
        scene.state.create(uncounted(call("written", b_call_id)), backed_by("w1"));
        scene.state.update_quiet(uncounted(call("beside", SHARED)));
        let guard = scene.state.lock(&scene.written).await;
        scene.state.mark_takeover(&scene.written);
        scene.state.park(&scene.written);
        scene.state.mark_discharging(&guard);
        drop(guard);
        scene
    }

    /// The call on the written reference is one that entered since: it has no
    /// mark an earlier call left.
    fn assert_unmarked(&self, at: &str) {
        let inner = self.state.locked();
        let marks = [inner.takeover.len(), inner.parked.len(), inner.discharging.len()];
        assert_eq!(marks, [0; 3], "{at}: marks of the call before it");
    }

    /// Every table states the resident calls and nothing else.
    fn assert_whole(&self, at: &str) {
        let inner = self.state.locked();
        for (call_ref, call) in &inner.calls {
            let keys = call_index_keys(call);
            assert_eq!(inner.indexed.get(call_ref), Some(&keys), "{at}: the keys of {call_ref}");
            assert!(inner.touched.contains_key(call_ref), "{at}: no stamp of {call_ref}");
            for key in &keys {
                assert!(inner.sip_index.contains_key(key), "{at}: {key} names no call");
            }
            let bak = inner.topologies.get(call_ref).map(|t| t.bak.as_str()).expect("placed");
            let mut backed = inner.topologies.backed_past(bak, None, usize::MAX);
            assert!(backed.any(|(r, _)| r == call_ref), "{at}: {call_ref} is not under {bak}");
        }
        for (key, owner) in &inner.sip_index {
            let listed = inner.indexed.get(owner).is_some_and(|keys| keys.contains(key));
            assert!(listed, "{at}: {key} names {owner}, which does not own it");
        }
        let calls = inner.calls.len();
        let lengths = (inner.indexed.len(), inner.touched.len(), inner.topologies.len());
        assert_eq!(lengths, (calls, calls, calls), "{at}: orphans");
        assert_eq!(inner.topologies.listed(), calls, "{at}: listed under a backup it left");
        let marked = [inner.takeover.len(), inner.parked.len(), inner.discharging.len()];
        let resident = usize::from(inner.calls.contains_key(&self.written));
        assert!(marked.iter().all(|n| *n <= resident), "{at}: marks of a gone call {marked:?}");
        assert!(inner.locks.len() <= resident, "{at}: the lock entry of a gone call");
        let uncounted = inner.calls.values().filter(|c| c.limiter.runs_uncounted()).count() as u64;
        assert_eq!(inner.uncounted, uncounted, "{at}: the tally");
        let published = self.state.metrics.limiter().uncounted_calls();
        assert_eq!(published, uncounted, "{at}: the gauge");
    }
}

/// What runs between a cut write and the pass.
#[derive(Clone, Copy, Debug)]
enum Between {
    Nothing,
    /// The call beside is written.
    AnotherWrite,
    /// The cut write is made again, whole.
    TheSameWrite,
    /// The call leaves.
    ItsRemoval,
    /// Another call enters on the reference.
    ANewerCall,
}

/// Cut `write` at each of its steps on a fresh `scene`, then run `between` and
/// one pass.
async fn cut_everywhere<F: Future<Output = Scene>>(
    name: &str,
    scene: impl Fn() -> F,
    write: impl Fn(&Scene),
) {
    use Between::{ANewerCall, AnotherWrite, ItsRemoval, Nothing, TheSameWrite};
    for between in [Nothing, AnotherWrite, TheSameWrite, ItsRemoval, ANewerCall] {
        let mut last = None;
        for step in 0.. {
            let at = format!("{name}, cut at step {step}, then {between:?}");
            let scene = scene().await;
            cuts::at(Some(step));
            let cut = catch_unwind(AssertUnwindSafe(|| write(&scene))).is_err();
            cuts::at(None);
            if !cut {
                scene.assert_whole(&format!("{name}, whole"));
                assert!(step > 5, "{name} has {step} steps");
                break;
            }
            match between {
                Nothing => {}
                AnotherWrite => {
                    scene.state.update_quiet(call("beside", SHARED));
                }
                TheSameWrite => write(&scene),
                ItsRemoval => scene.state.remove(&scene.written),
                ANewerCall => {
                    scene.state.create(call("written", "newer@192.0.2.9"), backed_by("w2"));
                    scene.assert_unmarked(&at);
                }
            }
            last = Some(scene.state.reconcile(7));
            assert!(scene.state.contains(&scene.beside), "{at}: the call beside");
            scene.assert_whole(&at);
            assert!(scene.state.reconcile(8).is_clean(), "{at}: one pass is enough");
        }
        let last = last.expect("cut once at least");
        assert!(last.is_clean(), "{name}: a write cut past its last step owes nothing: {last:?}");
    }
}

/// A call enters, taking the key of the call beside.
#[tokio::test]
async fn an_entry_cut_anywhere_is_repaired_by_one_pass() {
    cut_everywhere(
        "create",
        || async { Scene::alone() },
        |s| drop(s.state.create(uncounted(call("written", SHARED)), backed_by("w1"))),
    )
    .await;
    cut_everywhere(
        "materialise",
        || async { Scene::alone() },
        |s| {
            let copy = Enveloped::new(uncounted(call("written", SHARED)), backed_by("w1"));
            s.state.materialize_if_absent(copy, MaterialiseOrigin::Takeover);
        },
    )
    .await;
}

/// A call enters in place of a resident one on its reference, on another
/// outgoing leg, under another backup, no longer uncounted.
#[tokio::test]
async fn an_entry_over_a_resident_call_cut_anywhere_is_repaired_by_one_pass() {
    cut_everywhere(
        "create over a call",
        || Scene::both(OWN),
        |s| drop(s.state.create(call("written", SHARED), backed_by("w2"))),
    )
    .await;
}

/// A call takes the key of the call beside, and one leaves the key they share.
#[tokio::test]
async fn a_replacement_cut_anywhere_is_repaired_by_one_pass() {
    for (from, to) in [(OWN, SHARED), (SHARED, OWN)] {
        cut_everywhere(
            &format!("update {from} to {to}"),
            || Scene::both(from),
            |s| s.state.update_quiet(Arc::new(call("written", to))),
        )
        .await;
        cut_everywhere(
            &format!("a meeting, {from} to {to}"),
            || Scene::both(from),
            |s| {
                let held = s.state.try_lock(&s.written).expect("free");
                let met = Enveloped::new(call("written", to), backed_by("w2"));
                s.state.update_enveloped(&held, met);
            },
        )
        .await;
    }
}

#[tokio::test]
async fn a_removal_cut_anywhere_is_repaired_by_one_pass() {
    for b_call_id in [OWN, SHARED] {
        let name = format!("remove on {b_call_id}");
        cut_everywhere(&name, || Scene::both(b_call_id), |s| s.state.remove(&s.written)).await;
    }
}

/// Two calls enter one after the other, each taking the key the call beside
/// held, and both are cut: the key is back with the one that is left.
#[tokio::test]
async fn a_key_two_cut_entries_took_goes_back_to_its_call() {
    let cut = |scene: &Scene, cid: &str, step: usize| {
        cuts::at(Some(step));
        let enter = || scene.state.create(uncounted(call(cid, SHARED)), backed_by("w1"));
        let cut = catch_unwind(AssertUnwindSafe(enter)).is_err();
        cuts::at(None);
        cut
    };
    for first in 0.. {
        for second in 0.. {
            let scene = Scene::alone();
            if !cut(&scene, "written", first) {
                assert!(first > 5, "an entry has {first} steps");
                return;
            }
            if !cut(&scene, "third", second) {
                break;
            }
            scene.state.reconcile(7);
            scene.assert_whole(&format!("cut at step {first}, then another at {second}"));
        }
    }
}
