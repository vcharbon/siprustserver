use super::*;

const PLAIN: &str =
    "by=caller early=none then=bye win=sole 1xx=plain end=caller-bye talk=short xfer=none";
const TALKING: &str = "by=callee early=update then=renumber win=first-fork 1xx=reliable \
                       end=callee-bye talk=past-keepalive xfer=none";

/// What is left of a call, the steps it took and the lines it told.
struct Told {
    needs: Option<Vec<String>>,
    steps: Vec<String>,
    lines: Vec<String>,
}

/// The call drawn as `cell` with the notes `drew`, reduced where it fails in
/// `failing(what is left)` of 3.
fn reduced(cell: &str, drew: &str, told: &[Word], failing: &dyn Fn(&str) -> usize) -> Told {
    reduced_under(&[], cell, drew, told, failing)
}

/// [`reduced`], of a run that states `faults`.
fn reduced_under(
    faults: &[String],
    cell: &str,
    drew: &str,
    told: &[Word],
    failing: &dyn Fn(&str) -> usize,
) -> Told {
    let (mut steps, mut lines) = (Vec::new(), Vec::new());
    let mut step = |_: usize, left: Option<&Left>| {
        let (cell, drew) = match left {
            Some(left) => (left.shape.unwrap().filter().replace(',', " "), left.drawn.join(" ")),
            None => (cell.to_string(), drew.to_string()),
        };
        let faults = left.map_or(faults, |left| &left.faults);
        let draw = format!("{cell} | Wrap | generated_cell {drew}");
        let needs = Left::of(&draw, faults).needs().join(" ");
        steps.push(needs.clone());
        Ok(Shown { failing: failing(&needs), calls: 3, behind: 0, draw })
    };
    let reduced = reduce(&mut step, faults, told, &mut |line| lines.push(line)).unwrap();
    if let Some(reduced) = &reduced {
        assert_eq!(reduced.steps, steps.len());
    }
    Told { needs: reduced.map(|reduced| reduced.left.needs()), steps, lines }
}

fn word(word: &str, failing: usize, of_failing: usize) -> Word {
    Word { word: word.into(), failing, of_failing, passing: 1, of_passing: 100 }
}

/// The failure of a call that holds each of `needed`, in 3 calls of 3.
fn all_of<'a>(needed: &'a [&'a str]) -> impl Fn(&str) -> usize + 'a {
    |needs| match needed.iter().all(|word| needs.split(' ').any(|w| w == *word)) {
        true => 3,
        false => 0,
    }
}

const DREW: &str = "jitter<50ms hdr:emoji hdr:lws head:fold+tight tel:ruri \
                    decor(alice):|fold decor(bob):X-Fuzz-Lws|fold+cseq-tab|reason";

/// The words its failing calls share are tried alone at once; without them the
/// same cause is reached in halves.
#[test]
fn a_call_is_left_with_what_its_failure_needs() {
    let failing = all_of(&["decor(bob):cseq-tab", "1xx=reliable"]);
    let shared = [word("decor(bob):cseq-tab", 9, 9), word("1xx=reliable", 9, 9)];
    let needs = ["decor(bob):cseq-tab", "1xx=reliable"];
    let told = reduced(TALKING, DREW, &shared, &failing);
    assert_eq!(told.needs.unwrap(), needs);
    assert_eq!(told.steps[1], needs.join(" "));
    assert_eq!(told.steps.len(), 4, "{:?}", told.steps);
    let untold = reduced(TALKING, DREW, &[], &failing);
    assert_eq!(untold.needs.unwrap(), needs);
    assert!(untold.steps.len() < 16, "{:?}", untold.steps);
}

/// A word few of the failing calls drew leads nowhere, and one that names a
/// dimension keeps its pieces for last.
#[test]
fn a_shared_word_counts_where_most_failing_calls_drew_it() {
    let failing = all_of(&["head:tight"]);
    let dims = [word("head", 8, 9), word("jitter", 2, 9)];
    let second = |told: &[Word]| {
        let told = reduced(PLAIN, DREW, told, &failing);
        assert_eq!(told.needs.unwrap(), ["head:tight"]);
        told.steps[1].clone()
    };
    assert_eq!(second(&dims), "head:fold head:tight");
    let half = [word("head", 9, 9), word("head:tight", 5, 9)];
    assert_eq!(second(&half), "head:tight");
    let most = [word("head:tight", 9, 9), word("head:fold", 5, 9)];
    assert_eq!(second(&most), "head:tight");
}

/// A fault rate of the network goes with all else the failure shows without,
/// and is the cause where it does not.
#[test]
fn a_network_fault_is_taken_away_or_named() {
    let faults = ["drop-rate=0.03".to_string(), "echo-rate=0.05".to_string()];
    let reduced = |needed: &[&str]| {
        reduced_under(&faults, TALKING, DREW, &[], &all_of(needed)).needs.unwrap()
    };
    assert_eq!(reduced(&["head:tight"]), ["head:tight"]);
    assert_eq!(reduced(&["drop-rate=0.03"]), ["drop-rate=0.03"]);
    assert_eq!(reduced(&["echo-rate=0.05", "1xx=reliable"]), ["echo-rate=0.05", "1xx=reliable"]);
}

/// The message a call loses is a piece as any other, told by its name.
#[test]
fn a_lost_message_is_taken_away_or_named() {
    let drew = format!("{DREW} lost-message:prack-200@bob");
    let needs = |needed: &[&str]| {
        reduced(TALKING, &drew, &[word("lost-message", 9, 9)], &all_of(needed)).needs.unwrap()
    };
    assert_eq!(needs(&["then=renumber"]), ["then=renumber"]);
    let lost = ["lost-message:prack-200", "1xx=reliable"];
    assert_eq!(needs(&lost), lost);
}

/// A failure nothing drawn makes is left with its shape, and one the plainest
/// call shows with nothing.
#[test]
fn a_failure_of_the_shape_is_left_with_the_shape() {
    let of_shape = reduced(TALKING, DREW, &[], &all_of(&["then=renumber"]));
    assert_eq!(of_shape.needs.unwrap(), ["then=renumber"]);
    let of_any = reduced(TALKING, DREW, &[], &|_| 3);
    assert_eq!((of_any.needs.unwrap(), of_any.steps.len()), (vec![], 2));
}

/// What stands beside a word may hide the failure without it: it is tried again
/// once that is gone.
#[test]
fn a_word_kept_is_tried_again_once_less_stands_beside_it() {
    let failing = |needs: &str| {
        let hidden = needs.contains("hdr:emoji") && !needs.contains("jitter");
        3 * usize::from(needs.contains("head:tight") && !hidden)
    };
    let told = reduced(PLAIN, "jitter<50ms hdr:emoji head:tight", &[], &failing);
    assert!(told.lines.iter().any(|line| line.contains("jitter kept")), "{:?}", told.lines);
    assert_eq!(told.needs.unwrap(), ["head:tight"]);
}

/// Half as often as the call as drawn holds, less does not: the count is
/// always held against the first.
#[test]
fn a_piece_goes_where_the_failure_shows_about_as_often_without_it() {
    let seen = |without: usize| {
        let failing = move |needs: &str| if needs.contains("jitter") { 3 } else { without };
        reduced(PLAIN, "jitter<50ms", &[], &failing)
    };
    assert_eq!(seen(2).needs.unwrap(), Vec::<String>::new());
    let kept = seen(1);
    assert_eq!(kept.needs.unwrap(), ["jitter"]);
    assert_eq!(kept.lines.last().unwrap(), "  2. jitter kept: 1 of 3 without it, 3 of 3 with");
}

/// A failure not seen as drawn reduces nothing; one seen in some calls only is
/// told so.
#[test]
fn a_failure_that_shows_only_sometimes_asks_for_more_calls() {
    let first = |failing: usize| reduced(PLAIN, "jitter<50ms", &[], &move |_| failing);
    assert_eq!(first(0).needs, None);
    let asks = |n| first(n).lines.iter().any(|line| line.contains("a higher --times"));
    assert_eq!([0, 1, 2, 3].map(asks), [false, true, true, false]);
}

/// A callee that acts needs something to do: what is left of it is told as
/// what no call is legal without, not as what the failure needs.
#[test]
fn a_word_only_the_legal_calls_need_is_told_so() {
    let told = reduced(TALKING, "", &[], &all_of(&["by=callee"]));
    assert_eq!(told.needs.unwrap(), ["by=callee", "early=update", "1xx=reliable"]);
    let legal = "early=update kept: no call is legal without it and with by=callee";
    assert!(told.lines.iter().any(|line| line.contains(legal)), "{:?}", told.lines);
}

/// A shape without a word may be without another to stay legal: the lines name
/// both.
#[test]
fn a_line_names_every_word_the_calls_placed_lacked() {
    let shared = [word("early=update", 9, 9)];
    let told = reduced(TALKING, "", &shared, &all_of(&["early=update"]));
    let kept = "1xx=reliable kept: 0 of 3 without it and early=update, 3 of 3 with";
    assert!(told.lines.iter().any(|line| line.ends_with(kept)), "{:?}", told.lines);
    let some = "then=renumber early=update win=first-fork 1xx=reliable end=callee-bye: some of it \
                is needed";
    assert!(told.lines[1].ends_with(some), "{:?}", told.lines);
}

/// Every legal shape reaches the plainest call, and one word taken alone
/// takes no other away where a legal call holds the others.
#[test]
fn a_shape_reaches_the_plainest_call() {
    for cell in callshapes::generator::compatible_cells().iter().step_by(997) {
        let shape = Shape::of(&cell.to_string()).expect("a cell is read back");
        let odd = shape.odd();
        assert!(shape.without(&odd, &[]).is_some_and(|plain| plain.odd().is_empty()), "{cell}");
        for word in &odd {
            let kept: Vec<String> = odd.iter().filter(|w| *w != word).cloned().collect();
            if let Some(moved) = shape.without(std::slice::from_ref(word), &kept) {
                assert_eq!(moved.odd(), kept, "{cell}");
            }
        }
    }
}
