// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Revision comparison, DocMDP permissions check, and object-fate rules.

/// ISO 32000-1 section 12.8.2.2, DocMDP permission prohibiting all changes.
const NO_CHANGES: f64 = 1.0;

use std::collections::{BTreeMap, HashSet};

use super::DocumentChange;
use super::bindings::Bindings;
use super::constants::{
    KEY_ACROFORM, KEY_ANNOTATION_FLAGS, KEY_ANNOTS, KEY_APPEARANCE, KEY_APPEARANCE_STATE,
    KEY_CERTS, KEY_CRLS, KEY_DEFAULT_APPEARANCE, KEY_DOC_MDP, KEY_DSS, KEY_EXTENSIONS, KEY_FIELDS,
    KEY_ID, KEY_METADATA, KEY_MODIFICATION_DATE, KEY_OCSPS, KEY_PARENT, KEY_PERMISSION, KEY_PERMS,
    KEY_REFERENCE, KEY_SIG_FLAGS, KEY_TRANSFORM_METHOD, KEY_TRANSFORM_PARAMS, KEY_TYPE, KEY_VALUE,
    KEY_VRI, TYPE_PAGE,
};
use super::roles::Roles;
use super::snapshot::Snapshot;
use super::value::{FieldType, Object, Value};
use crate::pades::index::PdfObjectReference;

/// Whether the catalog's permissions forbid every later change
/// (`DocMDP` `/P 1`, ISO 32000-1 sec.12.8.2.2).
pub(super) fn refuses_changes(view: &Snapshot) -> bool {
    let Some(catalog) = view.catalog() else {
        return false;
    };
    let Some(permissions) = catalog
        .entry(KEY_PERMS)
        .and_then(|value| view.resolve(value))
        .and_then(Value::dictionary)
    else {
        return false;
    };
    let Some(doc_mdp) = permissions
        .get(KEY_DOC_MDP)
        .and_then(|value| view.resolve(value))
        .and_then(Value::dictionary)
    else {
        return false;
    };
    // Direct /P entry (synthetic / test form).
    if doc_mdp
        .get(KEY_PERMISSION)
        .and_then(|value| view.number(value))
        == Some(NO_CHANGES)
    {
        return true;
    }
    // Standard ISO 32000-1 Table 252 /Reference array on the certification signature dictionary.
    if let Some(references) = doc_mdp.get(KEY_REFERENCE) {
        let list = match view.resolve(references) {
            Some(Value::Array(items)) => items,
            _ => return false,
        };
        for item in list {
            let Some(ref_dict) = view.resolve(item).and_then(Value::dictionary) else {
                continue;
            };
            let is_doc_mdp = match ref_dict
                .get(KEY_TRANSFORM_METHOD)
                .and_then(|m| view.resolve(m))
            {
                Some(Value::Name(name)) => name.as_slice() == KEY_DOC_MDP,
                _ => false,
            };
            if !is_doc_mdp {
                continue;
            }
            let Some(params) = ref_dict
                .get(KEY_TRANSFORM_PARAMS)
                .and_then(|p| view.resolve(p))
                .and_then(Value::dictionary)
            else {
                continue;
            };
            if params.get(KEY_PERMISSION).and_then(|v| view.number(v)) == Some(NO_CHANGES) {
                return true;
            }
        }
    }
    false
}

/// How one object number fares between the two views.
enum Fate<'o> {
    /// New in a later revision.
    Added(&'o Object),
    /// Rewritten in a later revision, its generation risen or not.
    Replaced {
        /// The signed revision's body.
        older: &'o Object,
        /// The newest body.
        newer: &'o Object,
    },
}

/// The signed revision against the newest view.
pub(super) struct Comparison<'s> {
    /// The signed revision.
    pub(super) before: &'s Snapshot,
    /// The newest view.
    pub(super) after: &'s Snapshot,
    /// The roles in the newest view.
    pub(super) after_roles: Roles,
    /// The roles in the signed revision.
    pub(super) before_roles: Roles,
    /// The bindings the later revision's signature nodes make.
    pub(super) bindings: Bindings,
    /// Whether the signed revision's `DocMDP` forbids changes.
    pub(super) refuses_changes: bool,
}

impl Comparison<'_> {
    /// The change of highest precedence the later revisions make, or
    /// `None` when they only add what may follow a signature.
    pub(super) fn first_change(&self) -> Option<DocumentChange> {
        let mut changes = vec![
            self.trailer(),
            self.form(),
            self.annotations(),
            self.store(),
        ];
        for (number, (generation, newer)) in &self.after.objects {
            let reference = PdfObjectReference {
                number: *number,
                generation: *generation,
            };
            let fate = match self.before.objects.get(number) {
                None => Fate::Added(newer),
                Some((older_generation, older))
                    if older_generation == generation && older == newer =>
                {
                    continue;
                }
                Some((_, older)) => Fate::Replaced { older, newer },
            };
            changes.push(self.judge(reference, &fate));
        }
        for (number, (generation, older)) in &self.before.objects {
            if !self.after.objects.contains_key(number) {
                let reference = PdfObjectReference {
                    number: *number,
                    generation: *generation,
                };
                changes.push(Some(self.before.kind_of(reference, older)));
            }
        }
        changes.into_iter().flatten().min()
    }

    /// The trailer: `/Root` the same object, and the first `/ID`
    /// element, once present, kept.
    fn trailer(&self) -> Option<DocumentChange> {
        if self.before.root != self.after.root {
            return Some(DocumentChange::Trailer);
        }
        let permanent = |view: &Snapshot| match view.trailer.get(KEY_ID) {
            Some(Value::Array(items)) => items.first().cloned(),
            _ => None,
        };
        match (permanent(self.before), permanent(self.after)) {
            (Some(before), after) if after.as_ref() != Some(&before) => {
                Some(DocumentChange::Trailer)
            }
            _ => None,
        }
    }

    /// The interactive form: every entry but `/Fields` and `/SigFlags`
    /// unchanged; no node of the field tree removed; every node added a
    /// signed signature field or widget.
    fn form(&self) -> Option<DocumentChange> {
        let (Some(old), Some(new)) = (self.before.form(), self.after.form()) else {
            return Some(DocumentChange::FormField);
        };
        if changed_beyond(&old, &new, &[KEY_FIELDS, KEY_SIG_FLAGS]) {
            return Some(DocumentChange::FormField);
        }
        let (Some(old_tree), Some(new_tree)) = (self.before.field_tree(), self.after.field_tree())
        else {
            return Some(DocumentChange::FormField);
        };
        let removed = old_tree.iter().any(|node| !new_tree.contains(node));
        let foreign = new_tree
            .iter()
            .filter(|node| !old_tree.contains(*node))
            .any(|node| !self.bindings.node(*node));
        (removed || foreign || !self.bindings.valid).then_some(DocumentChange::FormField)
    }

    /// Each page's `/Annots`, resolved on both sides: the annotations
    /// already there kept in their order, and every one added a widget
    /// of a signed signature field of the field tree.
    fn annotations(&self) -> Option<DocumentChange> {
        let mut changes = Vec::new();
        for (reference, newer) in self.after.pages() {
            let Some(older) = self
                .before
                .object(reference)
                .filter(|older| older.names(KEY_TYPE, TYPE_PAGE))
            else {
                continue;
            };
            let (Some(old), Some(new)) = (
                self.before.list(older.entry(KEY_ANNOTS)),
                self.after.list(newer.entry(KEY_ANNOTS)),
            ) else {
                changes.push(DocumentChange::Annotation);
                continue;
            };
            let kept: Vec<PdfObjectReference> = new
                .iter()
                .copied()
                .filter(|annotation| old.contains(annotation))
                .collect();
            if kept != old {
                changes.push(DocumentChange::Annotation);
            }
            for added in new.iter().filter(|annotation| !old.contains(annotation)) {
                if !self.bindings.node(*added) {
                    changes.push(if self.after.field_type(*added).is_some() {
                        DocumentChange::FormField
                    } else {
                        DocumentChange::Annotation
                    });
                }
            }
        }
        if !self.bindings.valid {
            changes.push(DocumentChange::FormField);
        }
        changes.into_iter().min()
    }

    /// The `/DSS`: its category arrays only gaining entries, its `/VRI`
    /// entries kept, every other entry but `/Type` unchanged.
    fn store(&self) -> Option<DocumentChange> {
        let store = |view: &Snapshot| view.dictionary_of(view.catalog()?.entry(KEY_DSS));
        let (Some(old), Some(new)) = (store(self.before), store(self.after)) else {
            return Some(DocumentChange::Content);
        };
        if changed_beyond(
            &old,
            &new,
            &[KEY_TYPE, KEY_CERTS, KEY_OCSPS, KEY_CRLS, KEY_VRI],
        ) {
            return Some(DocumentChange::Content);
        }
        for key in [KEY_CERTS, KEY_OCSPS, KEY_CRLS] {
            let (Some(old_list), Some(new_list)) = (
                self.before.list(old.get(key)),
                self.after.list(new.get(key)),
            ) else {
                return Some(DocumentChange::Content);
            };
            if old_list.iter().any(|entry| !new_list.contains(entry)) {
                return Some(DocumentChange::Content);
            }
        }
        let (Some(old_vri), Some(new_vri)) = (
            self.before.dictionary_of(old.get(KEY_VRI)),
            self.after.dictionary_of(new.get(KEY_VRI)),
        ) else {
            return Some(DocumentChange::Content);
        };
        old_vri
            .iter()
            .any(|(key, entry)| new_vri.get(key) != Some(entry))
            .then_some(DocumentChange::Content)
    }

    /// What one object's fate touches; `None` when it may follow a
    /// signature.
    fn judge(&self, reference: PdfObjectReference, fate: &Fate<'_>) -> Option<DocumentChange> {
        let roles = &self.after_roles;
        match *fate {
            Fate::Added(newer) => {
                let kind = self.after.kind_of(reference, newer);
                let harmless = newer.is_structure_stream()
                    || roles.store_containers.contains(&reference)
                    || roles.store_entries.contains(&reference)
                    || roles.store_streams.contains(&reference)
                    || roles.lists.contains(&reference)
                    || self.bindings.node(reference)
                    || self.bindings.signature(reference)
                    || (kind == DocumentChange::Content
                        && (self.bindings.appearance_objects.contains(&reference)
                            || (!self.refuses_changes && roles.metadata.contains(&reference))));
                (!harmless).then_some(kind)
            }
            Fate::Replaced { older, newer } => {
                let kind = self.after.kind_of(reference, newer);
                if self.before.object(reference).is_none() {
                    // The generation rose: the object the signed
                    // revision's references named is freed.
                    return Some(kind);
                }
                let unchanged_role = |set: fn(&Roles) -> &HashSet<PdfObjectReference>| {
                    set(roles).contains(&reference) && set(&self.before_roles).contains(&reference)
                };
                if (older.is_structure_stream() && newer.is_structure_stream())
                    || unchanged_role(|roles| &roles.store_containers)
                    || unchanged_role(|roles| &roles.lists)
                    || (kind == DocumentChange::Content
                        && roles.metadata.contains(&reference)
                        && self.before_roles.metadata.contains(&reference))
                {
                    return None;
                }
                if reference.number == self.after.root.number {
                    return Self::catalog(older, newer, self.refuses_changes);
                }
                if older.names(KEY_TYPE, TYPE_PAGE) && newer.names(KEY_TYPE, TYPE_PAGE) {
                    return Self::page(older, newer);
                }
                if self.before.field_type(reference) == Some(FieldType::Signature) {
                    return self.signature_field(reference, older, newer);
                }
                Some(kind)
            }
        }
    }

    /// A rewritten catalog: every entry other than `/DSS`, `/AcroForm`,
    /// `/Extensions` and `/Metadata` unchanged; those are judged on
    /// their own.
    fn catalog(older: &Object, newer: &Object, refuses_changes: bool) -> Option<DocumentChange> {
        let (Some(old), Some(new)) = (older.dictionary(), newer.dictionary()) else {
            return Some(DocumentChange::Catalog);
        };
        if refuses_changes {
            changed_beyond(old, new, &[KEY_DSS, KEY_ACROFORM])
        } else {
            changed_beyond(
                old,
                new,
                &[KEY_DSS, KEY_ACROFORM, KEY_EXTENSIONS, KEY_METADATA],
            )
        }
        .then_some(DocumentChange::Catalog)
    }

    /// A rewritten page: every entry other than `/Annots` unchanged;
    /// `/Annots` is judged on its own.
    fn page(older: &Object, newer: &Object) -> Option<DocumentChange> {
        let (Some(old), Some(new)) = (older.dictionary(), newer.dictionary()) else {
            return Some(DocumentChange::Content);
        };
        if matches!(older, Object::Stream(..)) || matches!(newer, Object::Stream(..)) {
            return Some(DocumentChange::Content);
        }
        if old.get(KEY_PARENT) != new.get(KEY_PARENT) {
            return Some(DocumentChange::Pages);
        }
        changed_beyond(old, new, &[KEY_ANNOTS]).then_some(DocumentChange::Content)
    }

    /// A rewritten signature field or widget: its field carried no
    /// value before and carries one now, and only `/V`, `/AP` and `/AS`
    /// differ.
    fn signature_field(
        &self,
        reference: PdfObjectReference,
        older: &Object,
        newer: &Object,
    ) -> Option<DocumentChange> {
        let (Some(old), Some(new)) = (older.dictionary(), newer.dictionary()) else {
            return Some(DocumentChange::FormField);
        };
        let filled = !self.before.is_signed(reference) && self.after.is_signed(reference);
        (!filled
            || !self.bindings.node(reference)
            || changed_beyond(
                old,
                new,
                &[
                    KEY_VALUE,
                    KEY_APPEARANCE,
                    KEY_APPEARANCE_STATE,
                    KEY_MODIFICATION_DATE,
                    KEY_ANNOTATION_FLAGS,
                    KEY_DEFAULT_APPEARANCE,
                ],
            ))
        .then_some(DocumentChange::FormField)
    }
}

/// Whether `old` and `new` differ in an entry other than `free`.
fn changed_beyond(
    old: &BTreeMap<Vec<u8>, Value>,
    new: &BTreeMap<Vec<u8>, Value>,
    free: &[&[u8]],
) -> bool {
    old.keys()
        .chain(new.keys())
        .filter(|key| !free.contains(&key.as_slice()))
        .any(|key| old.get(key) != new.get(key))
}
