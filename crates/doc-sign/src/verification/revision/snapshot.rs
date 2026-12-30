// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Snapshot of one PDF revision view for comparison.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::DocumentChange;
use super::constants::{
    FIELD_TYPE_SIGNATURE, KEY_ACROFORM, KEY_ANNOTS, KEY_CROP_BOX, KEY_FIELD_TYPE, KEY_FIELDS,
    KEY_KIDS, KEY_MEDIA_BOX, KEY_PARENT, KEY_RECT, KEY_ROOT, KEY_SUBTYPE, KEY_TYPE, KEY_VALUE,
    MAX_COMPARED_BYTES, MAX_COMPARED_OBJECTS, MAX_FIELD_DEPTH, SUBTYPE_WIDGET, TYPE_PAGE,
    TYPE_PAGES,
};
use super::geometry::parse_pdf_number;
use super::value::{FieldType, Object, Value};
use crate::pades::index::{PdfIndex, PdfObjectReference, PdfValueParser};
use crate::pdf_geometry::Rectangle;

/// One view of the document, the signed revision or the newest, every
/// live object read once.
pub(super) struct Snapshot {
    /// Each live object by number, with the generation that is live.
    pub(super) objects: HashMap<u32, (u16, Object)>,
    /// The trailer's entries.
    pub(super) trailer: BTreeMap<Vec<u8>, Value>,
    /// The catalog.
    pub(super) root: PdfObjectReference,
    /// The file offset of each object written directly, by number.
    offsets: HashMap<u32, usize>,
}

impl Snapshot {
    /// The view `index` gives; `None` without a readable trailer and
    /// catalog reference, or past the comparison bounds.
    pub(super) fn new(index: &PdfIndex<'_>) -> Option<Self> {
        let trailer = Value::read(&mut PdfValueParser::new(index.trailer()), 1)?
            .dictionary()?
            .clone();
        let Some(Value::Reference(root)) = trailer.get(KEY_ROOT) else {
            return None;
        };
        let root = *root;
        let live = index.live_references();
        if live.len() > MAX_COMPARED_OBJECTS {
            return None;
        }
        let mut objects = HashMap::new();
        let mut offsets = HashMap::new();
        let mut read = 0_usize;
        for reference in live {
            if let Some(offset) = index.object_offset(reference) {
                offsets.insert(reference.number, offset);
            }
            let Some(body) = index.object_body_reference(reference) else {
                continue;
            };
            read = read.saturating_add(body.len());
            if read > MAX_COMPARED_BYTES {
                return None;
            }
            objects.insert(
                reference.number,
                (reference.generation, Object::read(&body)),
            );
        }
        Some(Self {
            objects,
            trailer,
            root,
            offsets,
        })
    }

    /// The file offset the object `reference` is written at, when it is
    /// written directly rather than inside an object stream.
    pub(super) fn file_offset(&self, reference: PdfObjectReference) -> Option<usize> {
        self.offsets.get(&reference.number).copied()
    }

    /// The live object `reference` names, number and generation.
    pub(super) fn object(&self, reference: PdfObjectReference) -> Option<&Object> {
        self.objects
            .get(&reference.number)
            .filter(|(generation, _)| *generation == reference.generation)
            .map(|(_, object)| object)
    }

    /// The catalog.
    pub(super) fn catalog(&self) -> Option<&Object> {
        self.object(self.root)
    }

    /// `value`, or the value of the object it references.
    pub(super) fn resolve<'v>(&'v self, value: &'v Value) -> Option<&'v Value> {
        match value {
            Value::Reference(reference) => self.object(*reference)?.value(),
            Value::Dictionary(_) | Value::Array(_) | Value::Name(_) | Value::Token(_) => {
                Some(value)
            }
        }
    }

    /// The dictionary `value` is, inline or indirect; an absent value
    /// is an empty one. `None` when it is neither.
    pub(super) fn dictionary_of(&self, value: Option<&Value>) -> Option<BTreeMap<Vec<u8>, Value>> {
        match value {
            None => Some(BTreeMap::new()),
            Some(value) => self.resolve(value)?.dictionary().cloned(),
        }
    }

    /// The references a list value holds, inline or as an indirect
    /// array; an absent list is empty. `None` when it is neither, or an
    /// element is no reference.
    pub(super) fn list(&self, value: Option<&Value>) -> Option<Vec<PdfObjectReference>> {
        let Some(value) = value else {
            return Some(Vec::new());
        };
        let Value::Array(items) = self.resolve(value)? else {
            return None;
        };
        items
            .iter()
            .map(|item| match item {
                Value::Reference(reference) => Some(*reference),
                Value::Dictionary(_) | Value::Array(_) | Value::Name(_) | Value::Token(_) => None,
            })
            .collect()
    }

    /// The interactive form's dictionary; empty without one.
    pub(super) fn form(&self) -> Option<BTreeMap<Vec<u8>, Value>> {
        self.dictionary_of(self.catalog()?.entry(KEY_ACROFORM))
    }

    /// Every node of the form's field tree: the `/Fields` and their
    /// `/Kids`, walked once each, at most [`MAX_FIELD_DEPTH`] levels.
    /// `None` when a list does not read or the tree is deeper.
    pub(super) fn field_tree(&self) -> Option<HashSet<PdfObjectReference>> {
        let form = self.form()?;
        let mut tree = HashSet::new();
        let mut pending: Vec<(PdfObjectReference, usize)> = self
            .list(form.get(KEY_FIELDS))?
            .into_iter()
            .map(|reference| (reference, 0))
            .collect();
        while let Some((reference, depth)) = pending.pop() {
            if depth > MAX_FIELD_DEPTH || tree.len() >= MAX_COMPARED_OBJECTS {
                return None;
            }
            if !tree.insert(reference) {
                continue;
            }
            if let Some(object) = self.object(reference) {
                for kid in self.list(object.entry(KEY_KIDS))? {
                    pending.push((kid, depth.saturating_add(1)));
                }
            }
        }
        Some(tree)
    }

    /// The field node that `reference` is or belongs to, with its type:
    /// the object itself or the nearest one up its `/Parent` chain that
    /// carries `/FT`, at most [`MAX_FIELD_DEPTH`] links, never twice.
    pub(super) fn field_node(
        &self,
        reference: PdfObjectReference,
    ) -> Option<(PdfObjectReference, FieldType)> {
        let mut current = reference;
        let mut seen = HashSet::new();
        for _ in 0..MAX_FIELD_DEPTH {
            if !seen.insert(current) {
                return None;
            }
            let object = self.object(current)?;
            match object.entry(KEY_FIELD_TYPE) {
                Some(Value::Name(name)) if name == FIELD_TYPE_SIGNATURE => {
                    return Some((current, FieldType::Signature));
                }
                Some(_) => return Some((current, FieldType::Other)),
                None => {}
            }
            match object.entry(KEY_PARENT) {
                Some(Value::Reference(parent)) => current = *parent,
                _ => return None,
            }
        }
        None
    }

    /// The type of the field `reference` is or belongs to.
    pub(super) fn field_type(&self, reference: PdfObjectReference) -> Option<FieldType> {
        self.field_node(reference).map(|(_, kind)| kind)
    }

    /// Whether `reference` is a signature field or widget whose field
    /// carries a value.
    pub(super) fn is_signed(&self, reference: PdfObjectReference) -> bool {
        self.field_node(reference).is_some_and(|(node, kind)| {
            kind == FieldType::Signature
                && self
                    .object(node)
                    .is_some_and(|field| field.entry(KEY_VALUE).is_some())
        })
    }

    /// Whether `reference` is a signed signature field node: a field
    /// or a widget of type `/Sig` with a value, with no `/Subtype` or
    /// `/Subtype /Widget`.
    pub(super) fn is_signed_field_node(&self, reference: PdfObjectReference) -> bool {
        self.is_signed(reference)
            && self.object(reference).is_some_and(|object| {
                object.entry(KEY_SUBTYPE).is_none() || object.names(KEY_SUBTYPE, SUBTYPE_WIDGET)
            })
    }

    /// The pages of this view: every live `/Type /Page` object.
    pub(super) fn pages(&self) -> Vec<(PdfObjectReference, &Object)> {
        self.objects
            .iter()
            .filter(|(_, (_, object))| object.names(KEY_TYPE, TYPE_PAGE))
            .map(|(number, (generation, object))| {
                (
                    PdfObjectReference {
                        number: *number,
                        generation: *generation,
                    },
                    object,
                )
            })
            .collect()
    }

    /// The page box each annotation is drawn on and that box's area,
    /// by annotation object number, paired with the page's object
    /// number. An annotation listed on several pages gets the smallest,
    /// so a widget cannot hide a large one on a small page behind a
    /// large one elsewhere.
    pub(super) fn page_annotations(&self) -> HashMap<u32, (u32, Rectangle)> {
        let mut pages: HashMap<u32, (u32, Rectangle)> = HashMap::new();
        for (reference, page) in self.pages() {
            let Some(box_) = self.visible_page_box(reference) else {
                continue;
            };
            for annotation in self.list(page.entry(KEY_ANNOTS)).unwrap_or_default() {
                pages
                    .entry(annotation.number)
                    .and_modify(|(page_num, kept)| {
                        if box_.area() < kept.area() {
                            *page_num = reference.number;
                            *kept = box_;
                        }
                    })
                    .or_insert((reference.number, box_));
            }
        }
        pages
    }

    /// The part of a page a viewer shows: the media box clipped by the
    /// crop box (ISO 32000-1 sec.7.7.3.3), inherited through `/Parent`
    /// like either box. `None` when no media box is reachable within
    /// the inheritance bound, or the boxes do not overlap: a page whose
    /// area cannot be known cannot bound what a widget covers.
    pub(super) fn visible_page_box(&self, page: PdfObjectReference) -> Option<Rectangle> {
        let media = self.inherited_box(page, KEY_MEDIA_BOX).ok()??;
        match self.inherited_box(page, KEY_CROP_BOX).ok()? {
            Some(crop) => media.intersection(crop),
            None => Some(media),
        }
    }

    /// A page box, normalized, inherited through `/Parent` when the
    /// page states none. Only an absent entry on a complete ancestry
    /// chain can use the media box as a default. Invalid boxes, cycles
    /// and interrupted lookups make coverage indeterminate.
    fn inherited_box(&self, page: PdfObjectReference, key: &[u8]) -> Result<Option<Rectangle>, ()> {
        let mut current = page;
        let mut seen = HashSet::new();
        for _ in 0..MAX_FIELD_DEPTH {
            if !seen.insert(current) {
                return Err(());
            }
            let object = self.object(current).ok_or(())?;
            if let Some(value) = object.entry(key) {
                return self.box_array(value).map(Some).ok_or(());
            }
            match object.entry(KEY_PARENT) {
                Some(Value::Reference(parent)) => current = *parent,
                None => return Ok(None),
                Some(_) => return Err(()),
            }
        }
        Err(())
    }

    /// A rectangle or box of four numbers, inline or indirect.
    fn box_array(&self, value: &Value) -> Option<Rectangle> {
        let Value::Array(items) = self.resolve(value)? else {
            return None;
        };
        let [x, y, other_x, other_y] = items.as_slice() else {
            return None;
        };
        Rectangle::from_corners([
            self.number(x)?,
            self.number(y)?,
            self.number(other_x)?,
            self.number(other_y)?,
        ])
    }

    /// One number, inline or indirect, parsed according to PDF numeric
    /// syntax (ISO 32000-1 sec.7.3.3): optional sign, decimal digits,
    /// optional single decimal point, no exponents, finite f64.
    pub(super) fn number(&self, value: &Value) -> Option<f64> {
        let Value::Token(token) = self.resolve(value)? else {
            return None;
        };
        parse_pdf_number(token)
    }

    /// An annotation's `/Rect`.
    pub(super) fn rect(&self, reference: PdfObjectReference) -> Option<Rectangle> {
        self.box_array(self.object(reference)?.entry(KEY_RECT)?)
    }

    /// What a change to `object`, the object `reference` names in this
    /// view, touches, by what the object is.
    pub(super) fn kind_of(&self, reference: PdfObjectReference, object: &Object) -> DocumentChange {
        if object.names(KEY_TYPE, TYPE_PAGE) || object.names(KEY_TYPE, TYPE_PAGES) {
            DocumentChange::Pages
        } else if self.field_type(reference).is_some() {
            DocumentChange::FormField
        } else if object.is_annotation() {
            DocumentChange::Annotation
        } else if reference.number == self.root.number {
            DocumentChange::Catalog
        } else {
            DocumentChange::Content
        }
    }
}
