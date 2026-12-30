// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Structural roles of objects in a revision view.

use std::collections::HashSet;

use super::constants::{
    KEY_ACROFORM, KEY_ANNOTS, KEY_CERTS, KEY_CRLS, KEY_DSS, KEY_FIELDS, KEY_INFO, KEY_METADATA,
    KEY_OCSPS, KEY_VRI, KEY_VRI_TIMESTAMP, VRI_ARRAY_KEYS,
};
use super::snapshot::Snapshot;
use super::value::{Object, Value};
use crate::pades::index::PdfObjectReference;

/// The objects of one view that play a role a later revision may add
/// or rewrite.
#[derive(Default)]
pub(super) struct Roles {
    /// The `/DSS` dictionary, its category arrays and its `/VRI`
    /// dictionary, when indirect: these may grow.
    pub(super) store_containers: HashSet<PdfObjectReference>,
    /// The `/VRI` entries and their arrays, when indirect: these may
    /// only be new.
    pub(super) store_entries: HashSet<PdfObjectReference>,
    /// The streams the store's arrays and `/VRI` entries name.
    pub(super) store_streams: HashSet<PdfObjectReference>,
    /// The interactive form and its `/Fields` array, when indirect, and
    /// each page's `/Annots` array, when indirect: judged as a whole.
    pub(super) lists: HashSet<PdfObjectReference>,
    /// The trailer's `/Info` and the catalog's `/Metadata`.
    pub(super) metadata: HashSet<PdfObjectReference>,
    /// The nodes of the form's field tree; empty when it does not read.
    field_tree: HashSet<PdfObjectReference>,
}

impl Roles {
    /// The roles in `view`.
    pub(super) fn of(view: &Snapshot) -> Self {
        let mut roles = Self::default();
        let indirect = |value: Option<&Value>| match value {
            Some(Value::Reference(reference)) => Some(*reference),
            _ => None,
        };
        roles.metadata.extend(indirect(view.trailer.get(KEY_INFO)));
        let catalog = view.catalog();
        if let Some(catalog) = catalog {
            roles.metadata.extend(indirect(catalog.entry(KEY_METADATA)));
            roles.lists.extend(indirect(catalog.entry(KEY_ACROFORM)));
            roles.store(view, catalog.entry(KEY_DSS));
        }
        if let Some(form) = view.form() {
            roles.lists.extend(indirect(form.get(KEY_FIELDS)));
        }
        for (_, page) in view.pages() {
            roles.lists.extend(indirect(page.entry(KEY_ANNOTS)));
        }
        roles.field_tree = view.field_tree().unwrap_or_default();
        roles
    }

    /// The store's containers, entries and streams.
    fn store(&mut self, view: &Snapshot, value: Option<&Value>) {
        let Some(value) = value else {
            return;
        };
        if let Value::Reference(reference) = value {
            self.store_containers.insert(*reference);
        }
        let Some(store) = view.resolve(value).and_then(Value::dictionary) else {
            return;
        };
        for key in [KEY_CERTS, KEY_OCSPS, KEY_CRLS] {
            if let Some(list) = store.get(key) {
                if let Value::Reference(reference) = list {
                    self.store_containers.insert(*reference);
                }
                self.streams(view, view.list(Some(list)).unwrap_or_default());
            }
        }
        let Some(entries) = store.get(KEY_VRI) else {
            return;
        };
        if let Value::Reference(reference) = entries {
            self.store_containers.insert(*reference);
        }
        let Some(entries) = view.resolve(entries).and_then(Value::dictionary) else {
            return;
        };
        for entry in entries.values() {
            if let Value::Reference(reference) = entry {
                self.store_entries.insert(*reference);
            }
            let Some(entry) = view.resolve(entry).and_then(Value::dictionary) else {
                continue;
            };
            for &key in VRI_ARRAY_KEYS {
                if let Some(list) = entry.get(key) {
                    if let Value::Reference(reference) = list {
                        self.store_entries.insert(*reference);
                    }
                    self.streams(view, view.list(Some(list)).unwrap_or_default());
                }
            }
            if let Some(Value::Reference(stream)) = entry.get(KEY_VRI_TIMESTAMP) {
                self.streams(view, vec![*stream]);
            }
        }
    }

    /// The data streams among `references`.
    fn streams(&mut self, view: &Snapshot, references: Vec<PdfObjectReference>) {
        self.store_streams.extend(
            references
                .into_iter()
                .filter(|reference| view.object(*reference).is_some_and(Object::is_data_stream)),
        );
    }
}
