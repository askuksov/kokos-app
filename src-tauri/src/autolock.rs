use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Duration;

/// Decide whether the vault should auto-lock now. Pure so it is unit-testable
/// without a running app: the background watcher computes the three
/// inputs each tick and calls this. `minutes == 0` means auto-lock disabled.
pub fn should_lock(vault_open: bool, elapsed: Duration, minutes: u32) -> bool {
    vault_open && minutes > 0 && elapsed >= Duration::from_secs(minutes as u64 * 60)
}

/// One watcher tick: locks when `due` says so. Never unwinds. A panic in `due`
/// or in `lock` counts as due and runs `lock` again (by then the registry is
/// poisoned if the panic held it, which `lock` handles without saving).
pub fn run_tick(due: impl Fn() -> bool, lock: impl Fn()) {
    let tick = catch_unwind(AssertUnwindSafe(|| {
        if due() {
            lock();
        }
    }));
    if tick.is_err() {
        let _ = catch_unwind(AssertUnwindSafe(|| lock()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test] fn locks_after_timeout_when_open() {
        assert!(should_lock(true, Duration::from_secs(16 * 60), 15));
    }
    #[test] fn not_before_timeout() {
        assert!(!should_lock(true, Duration::from_secs(14 * 60), 15));
    }
    #[test] fn never_when_disabled() { assert!(!should_lock(true, Duration::from_secs(999 * 60), 0)); }
    #[test] fn never_when_closed() { assert!(!should_lock(false, Duration::from_secs(999 * 60), 15)); }
    #[test] fn a_tick_locks_only_when_due() {
        let n = std::cell::Cell::new(0);
        run_tick(|| false, || n.set(n.get() + 1));
        assert_eq!(n.get(), 0);
        run_tick(|| true, || n.set(n.get() + 1));
        assert_eq!(n.get(), 1);
    }
    #[test] fn a_panicking_tick_is_contained_and_still_locks() {
        let n = std::cell::Cell::new(0);
        run_tick(|| panic!("due"), || n.set(n.get() + 1));
        assert_eq!(n.get(), 1);
        let calls = std::cell::Cell::new(0);
        run_tick(|| true, || {
            calls.set(calls.get() + 1);
            if calls.get() == 1 { panic!("lock") }
        });
        assert_eq!(calls.get(), 2, "the lock is retried");
        run_tick(|| true, || panic!("lock always fails"));
    }
}
