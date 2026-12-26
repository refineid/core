// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::DocumentReader;
use std::cell::{Cell, RefCell};

struct Probe<'a> {
    guard: &'a RefCell<()>,
    calls: &'a Cell<usize>,
    fail: bool,
}

impl DocumentReader for Probe<'_> {
    type Request = ();
    type Output = ();
    type Error = &'static str;

    fn execute(&mut self, (): ()) -> Result<(), Self::Error> {
        let _unlocked = self.guard.try_borrow_mut().expect("lock held during I/O");
        self.calls.set(self.calls.get() + 1);
        if self.fail { Err("reader") } else { Ok(()) }
    }
}

#[test]
fn guarded_dispatch_is_single_use_and_holds_only_the_publication_guard() {
    let guard = RefCell::new(());
    let calls = Cell::new(0);
    let operation = || {
        Probe {
            guard: &guard,
            calls: &calls,
            fail: false,
        }
        .bind(())
    };
    assert_eq!(
        operation().run_checked(|_| Err::<(), _>("stale")),
        Err("stale")
    );
    assert_eq!(calls.get(), 0);
    let (_, held) = operation()
        .run_checked(|_| Ok(guard.borrow_mut()))
        .expect("live");
    assert!(guard.try_borrow_mut().is_err());
    drop(held);
    assert_eq!(calls.get(), 1);
    calls.set(0);
    let lost = operation().run_checked(|_| {
        if calls.get() == 0 {
            Ok(())
        } else {
            Err("replaced")
        }
    });
    assert_eq!(lost, Err("replaced"));
    assert_eq!(calls.get(), 1);
    calls.set(0);
    let failed = Probe {
        guard: &guard,
        calls: &calls,
        fail: true,
    }
    .bind(())
    .run_checked(|_| Ok(()));
    assert_eq!(failed, Err("reader"));
    assert_eq!(calls.get(), 1);
}
