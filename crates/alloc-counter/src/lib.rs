//! Counting `#[global_allocator]` wrapper — the measurement device behind
//! allocation-budget tests.
//!
//! A test binary installs [`CountingAlloc`] as its global allocator and wraps a
//! region of work in [`measure`]; the result is the exact number of allocation
//! events and requested bytes that region performed. Unlike a CPU profile this
//! is **deterministic** — the same input yields the same count on every machine
//! and every run — so it can be asserted as a budget in the default test lane.
//!
//! ## Accounting
//!
//! - An **allocation event** is one allocator round-trip that hands back
//!   storage: `alloc`, `alloc_zeroed`, and `realloc` each count as one. A
//!   `realloc` counts because it is a real allocator call (usually a copy of the
//!   whole buffer) — it is the `finish_grow` / `do_reserve_and_handle` cost of a
//!   `Vec`/`String` that was not sized up front.
//! - **Bytes** are *requested* bytes, not resident bytes: `layout.size()` for a
//!   fresh allocation, and the growth delta (`new_size - old_size`) for a
//!   `realloc`. So a buffer that grows 8→16→32 charges 8 + 8 + 16 = 32 bytes,
//!   the total storage the operation asked the allocator for.
//! - The **largest** allocation is the biggest single block asked for: a fresh
//!   allocation's size, or a `realloc`'s new size. It bounds what one buffer
//!   held, whatever it grew through.
//! - Frees are not counted. A budget is about how much work the allocator is
//!   asked to do, and every transient a parse mints is freed anyway.
//!
//! ## Scope
//!
//! [`measure`]'s counters are process-wide, so its region must be the only thing
//! running, the threads it hands work to included. [`events_on_this_thread`]
//! counts the calling thread alone: work done entirely on it is held to an exact
//! count whatever the process's other threads allocate meanwhile (the test
//! runner's own do). Counting is a few relaxed adds per allocation — enough
//! to skew a wall-clock benchmark, which is why this is a *counting* device and
//! criterion remains the timing one.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Allocation events (`alloc` + `alloc_zeroed` + `realloc`) since process start.
static ALLOC_EVENTS: AtomicUsize = AtomicUsize::new(0);
/// Requested bytes since process start (fresh size, or growth delta on realloc).
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
/// The largest block asked for since the current [`measure`] began.
static ALLOC_LARGEST: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Allocation events of this thread. Const-initialised and without a
    /// destructor, so reading it inside the allocator allocates nothing.
    static THREAD_EVENTS: Cell<usize> = const { Cell::new(0) };
}

/// Tally one allocation event that asked for `bytes` more, in a block of
/// `block` bytes.
fn tally(bytes: usize, block: usize) {
    ALLOC_EVENTS.fetch_add(1, Ordering::Relaxed);
    ALLOC_BYTES.fetch_add(bytes, Ordering::Relaxed);
    ALLOC_LARGEST.fetch_max(block, Ordering::Relaxed);
    let _ = THREAD_EVENTS.try_with(|events| events.set(events.get() + 1));
}

/// A pass-through allocator over the system allocator that tallies every
/// allocation event and the bytes it requested. Install it in a test binary:
///
/// ```ignore
/// #[global_allocator]
/// static ALLOC: alloc_counter::CountingAlloc = alloc_counter::CountingAlloc;
/// ```
pub struct CountingAlloc;

// SAFETY: each method forwards to `System` unchanged; `tally` touches no allocation.
#[allow(unsafe_code)] // irreducible: GlobalAlloc's methods are unsafe by definition
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        tally(layout.size(), layout.size());
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        tally(layout.size(), layout.size());
        System.alloc_zeroed(layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        tally(new_size.saturating_sub(layout.size()), new_size);
        System.realloc(ptr, layout, new_size)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }
}

/// What one measured region cost the allocator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllocCost {
    /// Allocation events (`alloc` + `alloc_zeroed` + `realloc`).
    pub allocs: usize,
    /// Requested bytes (fresh size, or growth delta on `realloc`).
    pub bytes: usize,
    /// The largest single block asked for (fresh size, or new size on
    /// `realloc`).
    pub largest: usize,
}

impl AllocCost {
    /// This cost amortized over `n` operations, rounded to the nearest whole
    /// unit — the per-message figure a budget is stated in. The largest block
    /// is the region's, never divided.
    pub fn per(self, n: usize) -> AllocCost {
        let n = n.max(1);
        AllocCost {
            allocs: self.allocs.div_ceil(n),
            bytes: self.bytes.div_ceil(n),
            largest: self.largest,
        }
    }
}

/// Run `f` and report what it cost the allocator, alongside its result.
///
/// The result is returned rather than dropped inside the region, so storage the
/// operation *retains* is charged to it (a parse that owns its header strings
/// pays for them here) while the cost of freeing is charged to nobody. Regions
/// do not nest: the largest block is tracked from the start of the latest.
pub fn measure<T>(f: impl FnOnce() -> T) -> (T, AllocCost) {
    let allocs0 = ALLOC_EVENTS.load(Ordering::Relaxed);
    let bytes0 = ALLOC_BYTES.load(Ordering::Relaxed);
    ALLOC_LARGEST.store(0, Ordering::Relaxed);
    let out = f();
    let cost = AllocCost {
        allocs: ALLOC_EVENTS.load(Ordering::Relaxed) - allocs0,
        bytes: ALLOC_BYTES.load(Ordering::Relaxed) - bytes0,
        largest: ALLOC_LARGEST.load(Ordering::Relaxed),
    };
    (out, cost)
}

/// Run `f` and report the allocation events of the calling thread alone,
/// alongside its result: what `f` hands to another thread is not counted.
pub fn events_on_this_thread<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = THREAD_EVENTS.get();
    let out = f();
    (out, THREAD_EVENTS.get() - before)
}

#[cfg(test)]
mod tests {
    use std::hint::black_box;
    use std::sync::mpsc;

    use super::*;

    #[global_allocator]
    static ALLOC: CountingAlloc = CountingAlloc;

    /// Another thread's allocation inside the region is not this thread's; the
    /// region's own is.
    #[test]
    fn only_the_calling_thread_s_allocations_are_counted() {
        let (go, asked) = mpsc::sync_channel::<()>(1);
        let (done, allocated) = mpsc::sync_channel::<()>(1);
        let other = std::thread::spawn(move || {
            while asked.recv().is_ok() {
                drop(black_box(vec![0u8; 64]));
                let _ = done.send(());
            }
        });
        let round_trip = || {
            go.send(()).expect("the other thread runs");
            while allocated.try_recv().is_err() {
                std::hint::spin_loop();
            }
        };
        round_trip();
        let ((), elsewhere) = events_on_this_thread(round_trip);
        let ((), here) = events_on_this_thread(|| drop(black_box(vec![0u8; 64])));
        assert_eq!((elsewhere, here), (0, 1));
        drop(go);
        other.join().expect("the other thread ends");
    }
}
