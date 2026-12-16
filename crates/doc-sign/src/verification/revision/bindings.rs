// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Signature field and widget bindings across revisions.

use std::collections::{HashMap, HashSet};

use super::constants::{
    BOX_CORNERS, FORBIDDEN_WIDGET_KEYS, KEY_APPEARANCE, KEY_BYTE_RANGE, KEY_KIDS, KEY_MK,
    KEY_PARENT, KEY_SUBTYPE, KEY_TYPE, KEY_VALUE, MAX_FIELD_DEPTH, MAX_REACHED_OBJECTS,
    MAX_WIDGET_PAGE_FRACTION, SUBTYPE_WIDGET, TYPE_DOCUMENT_TIMESTAMP,
};
use super::geometry::{fits_in_page, is_invisible, normalized_box};
use super::snapshot::Snapshot;
use super::value::{FieldType, Object, Value};
use crate::pades::index::PdfObjectReference;

/// The objects `value` references, and those they reference in turn,
/// each once, up to [`MAX_REACHED_OBJECTS`].
fn reached_from(view: &Snapshot, value: &Value) -> HashSet<PdfObjectReference> {
    let mut pending = Vec::new();
    value.references(&mut pending);
    let mut reached = HashSet::new();
    while let Some(reference) = pending.pop() {
        if reached.len() == MAX_REACHED_OBJECTS || !reached.insert(reference) {
            continue;
        }
        if let Some(value) = view.object(reference).and_then(Object::value) {
            value.references(&mut pending);
        }
    }
    reached
}

/// What the added or newly filled signature fields and widgets of a
/// later revision bind: one widget and one field per verified
/// signature.
#[derive(Default)]
pub(super) struct Bindings {
    /// Whether every added or filled node follows the rules.
    pub(super) valid: bool,
    /// The field and widget object numbers a later revision added or
    /// filled.
    nodes: HashSet<u32>,
    /// The verified signature objects they name as `/V`.
    signatures: HashSet<u32>,
    /// New objects an approved visible appearance draws from.
    pub(super) appearance_objects: HashSet<PdfObjectReference>,
    /// Cumulative visible widget area approved per page object number.
    cumulative_page_areas: HashMap<u32, f64>,
}

impl Bindings {
    /// Whether `reference` is a field or widget bound above.
    pub(super) fn node(&self, reference: PdfObjectReference) -> bool {
        self.nodes.contains(&reference.number)
    }

    /// Whether `reference` is a verified signature object bound above.
    pub(super) fn signature(&self, reference: PdfObjectReference) -> bool {
        reference.generation == 0 && self.signatures.contains(&reference.number)
    }
}

/// The bindings `after` makes for the signature objects `verified`
/// names, judged against `before`.
pub(super) fn bindings(
    before: &Snapshot,
    after: &Snapshot,
    verified: &HashSet<u32>,
    refuses_changes: bool,
) -> Bindings {
    let mut bound = Bindings {
        valid: true,
        ..Bindings::default()
    };
    let Some(tree) = after.field_tree() else {
        bound.valid = false;
        return bound;
    };
    let pages = after.page_annotations();

    // Collect each unique new or newly signed signature field.
    let mut fields: HashSet<PdfObjectReference> = HashSet::new();
    for node in &tree {
        if let Some((field, FieldType::Signature)) = after.field_node(*node)
            && is_new_signature_node(before, after, field)
        {
            fields.insert(field);
        }
    }

    for field in fields {
        let Some(field_object) = after.object(field) else {
            bound.valid = false;
            continue;
        };
        let Some(signature) =
            approved_signature(before, after, field_object, verified, refuses_changes)
        else {
            bound.valid = false;
            continue;
        };
        if !bound.signatures.insert(signature.number) {
            bound.valid = false;
            continue;
        }

        // Add the field and its parent chain up the tree to approved nodes.
        bound.nodes.insert(field.number);
        let mut ancestor = field;
        for _ in 0..MAX_FIELD_DEPTH {
            let Some(object) = after.object(ancestor) else {
                break;
            };
            bound.nodes.insert(ancestor.number);
            match object.entry(KEY_PARENT) {
                Some(Value::Reference(parent)) => ancestor = *parent,
                _ => break,
            }
        }

        let timestamp = after
            .object(signature)
            .is_some_and(|object| object.names(KEY_TYPE, TYPE_DOCUMENT_TIMESTAMP));

        // Collect the field's widget annotations.
        let mut widgets = Vec::new();
        if field_object.names(KEY_SUBTYPE, SUBTYPE_WIDGET) {
            widgets.push(field);
        }
        for kid in after.list(field_object.entry(KEY_KIDS)).unwrap_or_default() {
            if !widgets.contains(&kid)
                && after
                    .object(kid)
                    .is_some_and(|object| object.names(KEY_SUBTYPE, SUBTYPE_WIDGET))
            {
                widgets.push(kid);
            }
        }

        if !bind_widgets(
            &mut bound, before, after, signature, &widgets, &pages, timestamp,
        ) {
            bound.valid = false;
        }
    }
    bound
}

/// Whether `node` is a node a later revision added or filled with a
/// signature.
fn is_new_signature_node(before: &Snapshot, after: &Snapshot, node: PdfObjectReference) -> bool {
    match before.object(node) {
        None => after.is_signed_field_node(node),
        Some(_) => after.is_signed(node) && !before.is_signed(node),
    }
}

/// The signature `field`'s `/V` names, when it is a verified dictionary
/// new in `after` and the rules for `field` allow it.
fn approved_signature(
    before: &Snapshot,
    after: &Snapshot,
    field: &Object,
    verified: &HashSet<u32>,
    refuses_changes: bool,
) -> Option<PdfObjectReference> {
    if has_forbidden_keys(field) {
        return None;
    }
    let Some(Value::Reference(signature)) = field.entry(KEY_VALUE) else {
        return None;
    };
    if signature.generation != 0 || before.object(*signature).is_some() {
        return None;
    }
    let object = after.object(*signature)?;
    if !object.is_signature_value() || !defines_itself(after, *signature) {
        return None;
    }
    let timestamp = object.names(KEY_TYPE, TYPE_DOCUMENT_TIMESTAMP);
    if !timestamp && !verified.contains(&signature.number) {
        return None;
    }
    if !timestamp && refuses_changes {
        return None;
    }
    Some(*signature)
}

/// Binds `widgets` to `signature`, checking their geometry, appearance,
/// and cumulative page area. `false` when any is not allowed.
fn bind_widgets(
    bound: &mut Bindings,
    before: &Snapshot,
    after: &Snapshot,
    signature: PdfObjectReference,
    widgets: &[PdfObjectReference],
    pages: &HashMap<u32, (u32, [f64; BOX_CORNERS])>,
    timestamp: bool,
) -> bool {
    for widget in widgets {
        let Some(object) = after.object(*widget) else {
            return false;
        };
        if has_forbidden_keys(object) {
            return false;
        }
        if let Some(own) = object.entry(KEY_VALUE) {
            match own {
                Value::Reference(value) if value == &signature => {}
                _ => return false,
            }
        }
        bound.nodes.insert(widget.number);
        let appearance = object.entry(KEY_APPEARANCE);
        let invisible = appearance.is_none()
            && (after.rect(*widget).is_none() || is_invisible(after.rect(*widget)));
        if timestamp {
            if appearance.is_some() || !is_invisible(after.rect(*widget)) {
                return false;
            }
        } else if !invisible {
            let Some((page_id, page)) = pages.get(&widget.number) else {
                // A visible widget no page draws cannot be judged: refuse it.
                return false;
            };
            let Some(rect) = after.rect(*widget) else {
                return false;
            };
            if !fits_in_page(rect, *page) {
                return false;
            }
            let page_area = (page[1] - page[0]) * (page[3] - page[2]);
            let widget_box = normalized_box(rect);
            let widget_area = (widget_box[1] - widget_box[0]) * (widget_box[3] - widget_box[2]);
            let cumulative = bound.cumulative_page_areas.entry(*page_id).or_insert(0.0);
            *cumulative += widget_area;
            if *cumulative > page_area * MAX_WIDGET_PAGE_FRACTION {
                return false;
            }
        }
        if !timestamp {
            if let Some(appearance) = appearance {
                if let Value::Reference(reference) = appearance
                    && before.object(*reference).is_none()
                {
                    bound.appearance_objects.insert(*reference);
                }
                for object in reached_from(after, appearance) {
                    if before.object(object).is_none() {
                        bound.appearance_objects.insert(object);
                    }
                }
            }
            if let Some(mk) = object.entry(KEY_MK) {
                if let Value::Reference(reference) = mk
                    && before.object(*reference).is_none()
                {
                    bound.appearance_objects.insert(*reference);
                }
                for object in reached_from(after, mk) {
                    if before.object(object).is_none() {
                        bound.appearance_objects.insert(object);
                    }
                }
            }
        }
    }
    true
}

/// Whether the signature dictionary `signature` is written inside the
/// ranges its own `/ByteRange` covers. A copy of an older signature
/// dictionary appended in a later revision keeps the old range, so it
/// does not define itself and cannot pass for a new signature.
fn defines_itself(view: &Snapshot, signature: PdfObjectReference) -> bool {
    let Some(offset) = view.file_offset(signature) else {
        return false;
    };
    view.object(signature)
        .and_then(byte_range_spans)
        .is_some_and(|spans| {
            spans
                .iter()
                .any(|(start, end)| offset >= *start && offset < *end)
        })
}

/// The spans a signature dictionary's `/ByteRange` names: a start and
/// a length for each of two spans (ISO 32000-1 sec.12.8.1).
fn byte_range_spans(object: &Object) -> Option<[(usize, usize); 2]> {
    let Some(Value::Array(items)) = object.entry(KEY_BYTE_RANGE) else {
        return None;
    };
    let [start, length, second_start, second_length] = items.as_slice() else {
        return None;
    };
    let number = |value: &Value| match value {
        Value::Token(token) => core::str::from_utf8(token).ok()?.parse::<usize>().ok(),
        Value::Dictionary(_) | Value::Array(_) | Value::Name(_) | Value::Reference(_) => None,
    };
    let start = number(start)?;
    let length = number(length)?;
    let second_start = number(second_start)?;
    let second_length = number(second_length)?;
    if start != 0 || second_start <= length {
        return None;
    }
    let end = start.checked_add(length)?;
    let second_end = second_start.checked_add(second_length)?;
    Some([(start, end), (second_start, second_end)])
}

/// Whether `object` carries an action, script or hiding key.
fn has_forbidden_keys(object: &Object) -> bool {
    object.dictionary().is_some_and(|entries| {
        entries
            .keys()
            .any(|key| FORBIDDEN_WIDGET_KEYS.contains(&key.as_slice()))
    })
}
