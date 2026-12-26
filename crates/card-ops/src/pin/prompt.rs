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

static PROMPTS: Mutex<Vec<Weak<Generation>>> = Mutex::new(Vec::new());

#[derive(Debug)]
struct Generation {
    reader: ReaderId,
    dispatched: AtomicBool,
}

#[derive(Clone, Debug)]
/// Single generation of pending credential changes for a local reader.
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
        let mut prompts = PROMPTS.lock().map_err(|_| revoked())?;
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
        if let Ok(mut prompts) = PROMPTS.lock() {
            prompts.retain(|entry| !entry.ptr_eq(&retired));
        }
    }
}
