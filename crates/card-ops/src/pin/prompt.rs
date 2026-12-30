// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! One generation of outstanding maintenance prompts per local reader.
//! A dispatch retires its siblings even on an ambiguous transport failure.
//! No lock is held during I/O. Only live prompts retain reader identities.

use super::CardPinError;
use refineid_pcsc::ReaderId;
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
};

struct Registry {
    groups: Vec<Weak<Generation>>,
    unresolved: Option<Arc<()>>,
}

static PROMPTS: Mutex<Registry> = Mutex::new(Registry {
    groups: Vec::new(),
    unresolved: None,
});

/// Admission for a platform call that already carries credentials before
/// the session lock reveals its reader. No secret or reader is retained.
pub struct MaintenanceEntry(Arc<()>);

impl MaintenanceEntry {
    /// Start before copying caller credentials or waiting for the module lock.
    ///
    /// # Errors
    /// The prompt registry is unavailable.
    pub fn start() -> Result<Self, CardPinError> {
        let mut registry = PROMPTS.lock().map_err(|_| revoked())?;
        let epoch = registry.unresolved.get_or_insert_with(|| Arc::new(()));
        Ok(Self(Arc::clone(epoch)))
    }

    /// Bind an incoming request once the reader is known.
    ///
    /// # Errors
    /// Reject changes completed while the reader was unknown, and changes
    /// still in progress on the selected reader.
    pub fn bind(self, reader: &ReaderId) -> Result<Prompt, CardPinError> {
        let mut registry = PROMPTS.lock().map_err(|_| revoked())?;
        if !registry
            .unresolved
            .as_ref()
            .is_some_and(|epoch| Arc::ptr_eq(epoch, &self.0))
        {
            return Err(revoked());
        }
        Prompt::join(reader, &mut registry.groups)
    }
}

/// A submitted local request. The insertion and the prompt generation
/// must both survive copying the remaining inputs and waiting for a worker.
#[derive(Debug)]
pub struct DisplayedMaintenance {
    pub(super) prompt: Prompt,
    pub(super) insertion: refineid_pcsc::CardInsertion,
}

impl crate::document::DocumentRegistry {
    /// Bind an incoming request before accepting credentials or queuing work.
    ///
    /// # Errors
    /// The prompt has expired or the exact reader has no responsive card.
    pub fn capture_maintenance<B: crate::backend::CardOpsBackend>(
        &mut self,
        backend: &B,
        entry: MaintenanceEntry,
        reader: &ReaderId,
    ) -> Result<DisplayedMaintenance, CardPinError> {
        let prompt = entry.bind(reader)?;
        let readers = backend
            .enumerate()
            .inspect_err(|_| *self = Self::default())
            .map_err(B::map_error)?;
        self.observe(&readers);
        let insertion = self.insertion(reader).cloned().ok_or_else(revoked)?;
        let _scan = self.begin_local(&insertion).ok_or_else(revoked)?;
        prompt.check()?;
        Ok(DisplayedMaintenance { prompt, insertion })
    }
}

impl DisplayedMaintenance {
    pub(super) fn check<B: crate::backend::CardOpsBackend>(
        &self,
        backend: &B,
    ) -> Result<(), CardPinError> {
        self.prompt.check()?;
        if self
            .insertion
            .events_unchanged(backend)
            .map_err(B::map_error)?
        {
            Ok(())
        } else {
            Err(revoked())
        }
    }
}

#[derive(Debug)]
struct Generation {
    reader: ReaderId,
    dispatched: AtomicBool,
}

/// Single generation of pending credential changes for a local reader.
#[derive(Clone, Debug)]
pub struct Prompt(Arc<Generation>);

fn revoked() -> CardPinError {
    CardPinError::CardSessionRevoked {
        reason: "maintenance prompt superseded".to_owned(),
    }
}

impl Prompt {
    /// Join the current generation before accepting a maintenance entry.
    ///
    /// # Errors
    /// A mutation is in flight or the registry is unavailable.
    pub fn capture(reader: &ReaderId) -> Result<Self, CardPinError> {
        let mut registry = PROMPTS.lock().map_err(|_| revoked())?;
        Self::join(reader, &mut registry.groups)
    }

    fn join(reader: &ReaderId, prompts: &mut Vec<Weak<Generation>>) -> Result<Self, CardPinError> {
        prompts.retain(|entry| entry.strong_count() != 0);
        if let Some(group) = prompts
            .iter()
            .filter_map(Weak::upgrade)
            .find(|group| &group.reader == reader)
        {
            return if group.dispatched.load(Ordering::Acquire) {
                Err(revoked())
            } else {
                Ok(Self(group))
            };
        }
        let group = Arc::new(Generation {
            reader: reader.clone(),
            dispatched: AtomicBool::new(false),
        });
        prompts.push(Arc::downgrade(&group));
        Ok(Self(group))
    }

    pub(super) fn reader(&self) -> &ReaderId {
        &self.0.reader
    }

    pub(super) fn check(&self) -> Result<(), CardPinError> {
        if self.0.dispatched.load(Ordering::Acquire) {
            Err(revoked())
        } else {
            Ok(())
        }
    }

    /// Retire sibling prompts, including on failure, before invoking the platform.
    ///
    /// # Errors
    /// Returns an error without executing if another prompt already dispatched.
    pub fn run<R>(&self, action: impl FnOnce() -> R) -> Result<R, CardPinError> {
        let _dispatch = self.dispatch()?;
        Ok(action())
    }

    pub(super) fn dispatch(&self) -> Result<Dispatch<'_>, CardPinError> {
        if self.0.dispatched.swap(true, Ordering::AcqRel) {
            return Err(revoked());
        }
        Ok(Dispatch(&self.0))
    }
}

pub(super) struct Dispatch<'a>(&'a Arc<Generation>);

impl Drop for Dispatch<'_> {
    fn drop(&mut self) {
        let retired = Arc::downgrade(self.0);
        if let Ok(mut registry) = PROMPTS.lock() {
            // Callers without a reader yet cannot exclude this dispatch.
            registry.unresolved = None;
            registry.groups.retain(|entry| !entry.ptr_eq(&retired));
        }
    }
}
