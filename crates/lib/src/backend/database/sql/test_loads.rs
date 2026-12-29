//! SQL point and snapshot body reads, not page reads or frontier metadata.
//! A current-thread Tokio test includes its spawned server tasks but not other tests.

use std::cell::Cell;

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Loads {
    pub bodies: usize,
    pub bytes: usize,
    pub rejected_at: Option<usize>,
}

thread_local! {
    static LOADS: Cell<Loads> = Cell::default();
}

pub(super) fn body(size: usize) {
    let mut loads = LOADS.get();
    loads.bodies += 1;
    loads.bytes += size;
    LOADS.set(loads);
}

pub(super) fn rejected(remaining: usize) {
    LOADS.set(Loads {
        rejected_at: Some(remaining),
        ..LOADS.get()
    });
}

pub(crate) fn take() -> Loads {
    LOADS.take()
}
