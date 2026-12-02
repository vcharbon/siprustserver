//! What the queue reads of an answer: a statement answered not held posts
//! its name's session-gone event, once; a statement refused is counted; a
//! release answered not held, and a send that fails, post nothing.

use std::sync::Mutex as StdMutex;

use b2bua_sdk::event::CallEvent;

use super::*;
use crate::anchor::gone::{self, GoneSource};

/// The incarnations of two calls (`{call_ref}#{mark}`).
const ONE: &str = "w0|c1@h|t1#m1";
const TWO: &str = "w0|c2@h|t2#m2";

/// A relay that answers each command of a name by the answer the test
/// gives that name, or fails it unreachable.
#[derive(Default)]
struct Answering {
    answers: StdMutex<Vec<(String, Answer)>>,
}

impl Answering {
    fn with(answers: &[(&str, Answer)]) -> Self {
        let answers = answers.iter().map(|(name, a)| ((*name).to_string(), a.clone())).collect();
        Self { answers: StdMutex::new(answers) }
    }
}

#[async_trait]
impl AnchorPort for Answering {
    fn pair(&self) -> &str {
        "pair-a"
    }

    async fn open(&self, _: &Open) -> Result<AnchorGrant, AnchorRefused> {
        Err(AnchorRefused("no opening in these tests".to_string()))
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        let answers = self.answers.lock().unwrap();
        let answer = answers.iter().find(|(name, _)| name == command.session());
        answer.map(|(_, a)| a.clone()).ok_or_else(|| Unreachable("scripted".to_string()))
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        Ok(BTreeSet::new())
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        Ok(Probe::default())
    }
}

/// A started queue on `port` and the events it posted.
fn posting(port: Answering) -> (Arc<CommandQueue>, Arc<StdMutex<Vec<CallEvent>>>) {
    let posted = Arc::new(StdMutex::new(Vec::new()));
    let kept = posted.clone();
    let post: GonePost = Box::new(move |event| kept.lock().unwrap().push(event));
    let queue = CommandQueue::new(Arc::new(port), &RelayBounds::default(), post);
    start(&queue);
    (queue, posted)
}

/// The sessions the posted events name, each read back as the gate reads it.
fn named(posted: &StdMutex<Vec<CallEvent>>) -> Vec<(GoneSource, String)> {
    let posted = posted.lock().unwrap();
    let read = posted.iter().map(|e| gone::of(e).map(|g| (g.source, g.session.to_string())));
    read.collect::<Option<_>>().expect("every posted event reads")
}

#[tokio::test(start_paused = true)]
async fn a_far_address_or_an_unaddressed_side_answered_not_held_posts_its_session_gone() {
    let port = Answering::with(&[(ONE, Answer::NotHeld), (TWO, Answer::NotHeld)]);
    let (queue, posted) = posting(port);
    queue.push(far(ONE, AnchorSideId::Callee, 5004));
    queue.push(unaddressed(TWO, AnchorSideId::Caller));
    settle().await;
    let expected = [(GoneSource::NotHeld, ONE.to_string()), (GoneSource::NotHeld, TWO.to_string())];
    assert_eq!(named(&posted), expected);
    assert_eq!(queue.counts(), RelayCounts::default(), "the gate counts each, not the queue");
}

#[tokio::test(start_paused = true)]
async fn a_release_answered_not_held_posts_nothing() {
    let (queue, posted) = posting(Answering::with(&[(ONE, Answer::NotHeld)]));
    queue.push(release(ONE));
    settle().await;
    assert_eq!(named(&posted), []);
    assert_eq!(queue.unsent(), 0, "the release is settled");
}

#[tokio::test(start_paused = true)]
async fn a_statement_refused_is_counted_and_posts_nothing() {
    let refused = Answer::Refused("load limit".to_string());
    let (queue, posted) = posting(Answering::with(&[(ONE, refused)]));
    queue.push(far(ONE, AnchorSideId::Caller, 49170));
    queue.push(unaddressed(ONE, AnchorSideId::Callee));
    settle().await;
    assert_eq!(named(&posted), []);
    assert_eq!(queue.counts(), RelayCounts { statements_refused: 2, ..RelayCounts::default() });
}

#[tokio::test(start_paused = true)]
async fn a_far_address_taken_or_unreachable_posts_nothing() {
    let (queue, posted) = posting(Answering::with(&[(ONE, Answer::Taken)]));
    queue.push(far(ONE, AnchorSideId::Caller, 49170));
    queue.push(far(TWO, AnchorSideId::Caller, 49172));
    settle().await;
    assert_eq!(named(&posted), []);
    assert_eq!(queue.counts().failed_sends, 1, "the unreachable one failed, to be sent again");
    assert_eq!(queue.counts().statements_refused, 0);
}

#[tokio::test(start_paused = true)]
async fn a_name_that_is_no_incarnation_answered_not_held_is_counted_as_reaching_no_call() {
    let (queue, posted) = posting(Answering::with(&[("bare", Answer::NotHeld)]));
    queue.push(far("bare", AnchorSideId::Caller, 49170));
    settle().await;
    assert_eq!(named(&posted), []);
    let gone = queue.counts().sessions_gone;
    assert_eq!(gone.get(GoneSource::NotHeld, GoneOutcome::NoCall), 1, "{gone:?}");
}
