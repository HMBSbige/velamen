//! A thread-local marker for the one call a hook makes into the intercepted system API.
//!
//! It spans only that pass-through call, never an application callback, a `DllMain` or a whole
//! load transaction, so application code running inside the call is still intercepted.
//!
//! A call that must not be a scope, because it runs such code, can instead [`nest`] the one
//! intercepted call it makes for a key.

use std::cell::Cell;
use std::marker::PhantomData;

thread_local! {
    static INSIDE: Cell<bool> = const { Cell::new(false) };
    static NESTED: Cell<usize> = const { Cell::new(0) };
}

/// The guard returned by [`enter`].
#[derive(Debug)]
pub struct Scope {
    _thread: PhantomData<*const ()>,
}

/// `None` when the thread is already inside a pass-through call.
#[must_use]
pub fn enter() -> Option<Scope> {
    INSIDE
        .try_with(|inside| {
            if inside.replace(true) {
                None
            } else {
                Some(Scope {
                    _thread: PhantomData,
                })
            }
        })
        .ok()
        .flatten()
}

#[must_use]
pub fn is_active() -> bool {
    INSIDE.try_with(Cell::get).unwrap_or(false)
}

impl Drop for Scope {
    fn drop(&mut self) {
        let _ = INSIDE.try_with(|inside| inside.set(false));
    }
}

/// The guard returned by [`nest`].
#[derive(Debug)]
pub struct Nested {
    previous: usize,
    _thread: PhantomData<*const ()>,
}

/// Marks the intercepted call for `key` (nonzero, what its entry knows it by) that this thread
/// makes while the guard lives as part of the caller's own call: that entry [`claim`]s the mark
/// and passes the call through. Every other call, including what that one runs, is still
/// intercepted.
#[must_use]
pub fn nest(key: usize) -> Nested {
    let previous = NESTED.try_with(|nested| nested.replace(key)).unwrap_or(0);
    Nested {
        previous,
        _thread: PhantomData,
    }
}

/// Whether this thread [`nest`]ed the call for `key`; the first claim takes the mark.
#[must_use]
pub fn claim(key: usize) -> bool {
    key != 0
        && NESTED
            .try_with(|nested| {
                let nested_here = nested.get() == key;
                if nested_here {
                    nested.set(0);
                }
                nested_here
            })
            .unwrap_or(false)
}

impl Drop for Nested {
    fn drop(&mut self) {
        let _ = NESTED.try_with(|nested| nested.set(self.previous));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entering_twice_reports_the_inner_entry_as_nested() {
        assert!(!is_active());
        let outer = enter();
        assert!(outer.is_some());
        assert!(is_active());
        assert!(enter().is_none());
        assert!(is_active());
        drop(outer);
        assert!(!is_active());
        assert!(enter().is_some());
    }

    #[test]
    fn a_scope_ends_when_it_is_dropped_during_a_panic() {
        let result = std::panic::catch_unwind(|| {
            let _scope = enter().expect("the thread was not inside a call");
            assert!(is_active());
            panic!("unwinding out of a hook entry");
        });
        assert!(result.is_err());
        assert!(!is_active());
    }

    #[test]
    fn a_nested_call_is_claimed_once_while_its_guard_lives() {
        let outer = nest(1);
        {
            let _inner = nest(2);
            assert!(!claim(1));
            assert!(claim(2));
            assert!(!claim(2));
        }
        assert!(claim(1));
        drop(outer);
        drop(nest(3));
        assert!(!claim(3));
        assert!(!claim(0));
    }

    #[test]
    fn scopes_are_thread_local() {
        let outer = enter().expect("the thread was not inside a call");
        let seen = std::thread::spawn(is_active)
            .join()
            .expect("the thread panicked");
        assert!(!seen);
        assert!(is_active());
        drop(outer);
    }
}
