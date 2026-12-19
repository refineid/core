// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Process-lifetime PIN safety caches and POSIX `pthread_atfork` locking.

use alloc::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::ck::{CKR_DEVICE_ERROR, CkRv};
use crate::pin_cache::PinSafetyCache;
use crate::slot_kind::SlotCacheKey;

#[cfg(unix)]
use super::{MODULE, ModuleState};

/// Per-device rejection memory survives PKCS#11 finalize/reinitialize
/// for the lifetime of the hosting process. Keyed by
/// [`crate::slot_kind::SlotKind::cache_key`], so a local reader and a paired phone can
/// never share an entry. Finalize clears positive secrets; fork clears
/// every entry so a child process inherits no parent PIN state.
static PROCESS_PIN_CACHES: Mutex<BTreeMap<SlotCacheKey, Arc<Mutex<PinSafetyCache>>>> =
    Mutex::new(BTreeMap::new());

/// Look up or create the process-lifetime [`PinSafetyCache`] for `cache_key`.
pub(super) fn get_or_create_process_pin_cache(
    cache_key: SlotCacheKey,
) -> Result<Arc<Mutex<PinSafetyCache>>, CkRv> {
    let mut process_caches = PROCESS_PIN_CACHES.lock().map_err(|_| CKR_DEVICE_ERROR)?;
    let cache = if let Some(cache) = process_caches.get(&cache_key) {
        Arc::clone(cache)
    } else {
        let cache = Arc::new(Mutex::new(
            PinSafetyCache::new().map_err(|_| CKR_DEVICE_ERROR)?,
        ));
        process_caches.insert(cache_key, Arc::clone(&cache));
        cache
    };
    Ok(cache)
}

/// Zeroize and drop every process-level PIN cache entry (used when
/// detecting that the process has forked so a child never inherits a
/// parent's cached PIN 1 secrets).
pub(crate) fn clear_all_process_pin_caches() {
    let mut map = PROCESS_PIN_CACHES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for cache in map.values() {
        cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear_positive();
    }
    map.clear();
}

/// Register POSIX `pthread_atfork` handlers once so that if another thread
/// holds [`MODULE`], [`PROCESS_PIN_CACHES`], or [`crate::token::CARD_LANES`]
/// when `fork(2)` runs (as happens routinely in multi-threaded Firefox/NSS),
/// the child process never inherits a permanently locked mutex.
///
/// The `prepare` handler acquires all three mutexes in strict global lock
/// order (`MODULE` -> `PROCESS_PIN_CACHES` -> `CARD_LANES`) on the forking
/// thread before `fork(2)` snapshots memory; `parent` and `child` both drop
/// the held guards in reverse order without allocating or freeing heap
/// memory. Post-fork state teardown still runs safely in `lock_module()`
/// when the child next enters PKCS#11.
#[cfg(unix)]
pub(crate) fn register_fork_handlers() {
    use core::cell::UnsafeCell;
    use std::sync::{MutexGuard, Once};

    type ModuleGuard = MutexGuard<'static, Option<ModuleState>>;
    type PinCachesGuard = MutexGuard<'static, BTreeMap<SlotCacheKey, Arc<Mutex<PinSafetyCache>>>>;
    type CardLanesGuard = MutexGuard<'static, BTreeMap<String, Arc<Mutex<()>>>>;

    struct ForkGuards {
        module: UnsafeCell<Option<ModuleGuard>>,
        pin_caches: UnsafeCell<Option<PinCachesGuard>>,
        card_lanes: UnsafeCell<Option<CardLanesGuard>>,
    }

    // SAFETY: `pthread_atfork` guarantees `prepare` runs in the forking
    // thread before `fork(2)`, `parent` runs in that exact same thread after
    // `fork(2)`, and `child` runs single-threaded in the child process.
    // Holding `MODULE` in `prepare` also serializes concurrent `fork(2)` calls
    // from different threads, so `ForkGuards` cells are never accessed
    // concurrently.
    unsafe impl Sync for ForkGuards {}

    static FORK_GUARDS: ForkGuards = ForkGuards {
        module: UnsafeCell::new(None),
        pin_caches: UnsafeCell::new(None),
        card_lanes: UnsafeCell::new(None),
    };

    unsafe extern "C" {
        fn pthread_atfork(
            prepare: Option<unsafe extern "C" fn()>,
            parent: Option<unsafe extern "C" fn()>,
            child: Option<unsafe extern "C" fn()>,
        ) -> core::ffi::c_int;
    }

    unsafe extern "C" fn atfork_prepare() {
        let module = MODULE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pin_caches = PROCESS_PIN_CACHES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let card_lanes = crate::token::CARD_LANES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // SAFETY: `MODULE` is held by this thread, serializing access to
        // `FORK_GUARDS`.
        unsafe {
            *FORK_GUARDS.module.get() = Some(module);
            *FORK_GUARDS.pin_caches.get() = Some(pin_caches);
            *FORK_GUARDS.card_lanes.get() = Some(card_lanes);
        }
    }

    unsafe extern "C" fn atfork_release() {
        // SAFETY: Runs on the thread that acquired the guards in
        // `atfork_prepare` (in parent) or as the sole surviving thread (in
        // child). Dropping `MutexGuard` only unlocks the underlying mutex
        // with no heap allocation or deallocation.
        unsafe {
            let _ = (*FORK_GUARDS.card_lanes.get()).take();
            let _ = (*FORK_GUARDS.pin_caches.get()).take();
            let _ = (*FORK_GUARDS.module.get()).take();
        }
    }

    static REGISTER: Once = Once::new();
    REGISTER.call_once(|| {
        // SAFETY: All three callbacks are valid `extern "C"` functions with
        // static lifetimes and no Rust unwind across the C boundary.
        let _ = unsafe {
            pthread_atfork(
                Some(atfork_prepare),
                Some(atfork_release),
                Some(atfork_release),
            )
        };
    });
}

#[cfg(not(unix))]
pub(crate) fn register_fork_handlers() {}
