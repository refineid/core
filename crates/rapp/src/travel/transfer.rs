// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    Body, Error, IMAGE_BYTES, INVALID, RappTravelDocument, RappTravelField, ReadState,
    TravelDocument, TravelRequest, WireValue, number,
};
use crate::{CardOperationResult, OperationId, OperationResultMessage, TypedMessage};
use core::fmt;
use zeroize::Zeroizing;

/// RAPP §9.4 maximum chunk, exact except for the final fragment of each image.
const CHUNK_BYTES: usize = 8192;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Field {
    Portrait,
    Signature,
}

impl Field {
    const fn name(self) -> &'static str {
        match self {
            Self::Portrait => "portrait",
            Self::Signature => "signature",
        }
    }
}

/// A single authenticated image fragment. Opaque to the UI.
#[derive(Clone, Eq, PartialEq)]
pub struct TravelChunk {
    pub(crate) operation_id: OperationId,
    field: Field,
    offset: usize,
    total: usize,
    data: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for TravelChunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TravelChunk([redacted])")
    }
}

impl TravelChunk {
    pub(crate) fn parse(mut body: Body) -> Result<Self, Error> {
        let Some(WireValue::Bytes(id)) = body.remove("operation_id") else {
            return Err(INVALID);
        };
        let operation_id = OperationId::reconstruct(&id).map_err(|_| INVALID)?;
        let Some(WireValue::Text(field)) = body.remove("field") else {
            return Err(INVALID);
        };
        let field = match field.as_str() {
            "portrait" => Field::Portrait,
            "signature" => Field::Signature,
            _ => return Err(INVALID),
        };
        let offset = usize::try_from(number(&mut body, "offset")?).map_err(|_| INVALID)?;
        let total = usize::try_from(number(&mut body, "total")?).map_err(|_| INVALID)?;
        let Some(WireValue::Bytes(data)) = body.remove("data") else {
            return Err(INVALID);
        };
        if total > IMAGE_BYTES
            || offset >= total
            || data.len() != (total - offset).min(CHUNK_BYTES)
            || !body.is_empty()
        {
            return Err(INVALID);
        }
        Ok(Self {
            operation_id,
            field,
            offset,
            total,
            data: Zeroizing::new(data),
        })
    }

    pub(crate) fn body(&self) -> Body {
        Body::from([
            (
                "operation_id".into(),
                WireValue::Bytes(self.operation_id.as_bytes().to_vec()),
            ),
            ("field".into(), WireValue::Text(self.field.name().into())),
            ("offset".into(), WireValue::Unsigned(self.offset as u64)),
            ("total".into(), WireValue::Unsigned(self.total as u64)),
            ("data".into(), WireValue::Bytes(self.data.to_vec())),
        ])
    }
}

#[derive(Default)]
struct Image {
    total: usize,
    bytes: Zeroizing<Vec<u8>>,
}

impl Image {
    fn append(&mut self, chunk: &TravelChunk) -> Result<(), Error> {
        if self.bytes.len() != chunk.offset || (self.total != 0 && self.total != chunk.total) {
            return Err(INVALID);
        }
        if self.total == 0 {
            self.total = chunk.total;
            self.bytes.reserve_exact(chunk.total);
        }
        self.bytes.extend_from_slice(&chunk.data);
        Ok(())
    }

    fn finish(mut self) -> Result<Option<Vec<u8>>, Error> {
        if self.bytes.len() != self.total {
            return Err(INVALID);
        }
        Ok((self.total != 0).then(|| core::mem::take(&mut *self.bytes)))
    }
}

pub(crate) struct Incoming {
    pub(crate) read: ReadState,
    pub(crate) request: TravelRequest,
    portrait: Image,
    signature: Image,
}

impl fmt::Debug for Incoming {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Incoming([redacted])")
    }
}

impl Incoming {
    pub(crate) fn new(request: TravelRequest) -> Self {
        Self {
            request,
            read: ReadState::default(),
            portrait: Image::default(),
            signature: Image::default(),
        }
    }

    pub(crate) fn append(&mut self, chunk: &TravelChunk) -> Result<(), Error> {
        if !self.read.finished() {
            return Err(INVALID);
        }
        match chunk.field {
            Field::Portrait
                if self.request.wants(RappTravelField::Portrait) && self.signature.total == 0 =>
            {
                self.portrait.append(chunk)
            }
            Field::Signature
                if self.request.wants(RappTravelField::Signature)
                    && (!self.request.wants(RappTravelField::Portrait)
                        || self.portrait.total != 0
                            && self.portrait.bytes.len() == self.portrait.total) =>
            {
                self.signature.append(chunk)
            }
            _ => Err(INVALID),
        }
    }

    pub(crate) fn finish(self, body: &Body) -> Result<CardOperationResult, Error> {
        if !self.read.finished() {
            return Err(INVALID);
        }
        let signature_available = super::validate_manifest(self.request, body)?;
        for (field, length) in [
            ("portrait", self.portrait.total),
            ("signature", self.signature.total),
        ] {
            if let Some(WireValue::Unsigned(n)) = body.get(field) {
                if *n != length as u64 {
                    return Err(INVALID);
                }
            } else if length != 0 {
                return Err(INVALID);
            }
        }
        let text = |field| match body.get(field) {
            Some(WireValue::Text(value)) => Some(value.clone()),
            _ => None,
        };
        let document = TravelDocument::checked(
            self.request,
            RappTravelDocument {
                portrait: self.portrait.finish()?,
                signature: self.signature.finish()?,
                surname: text("surname"),
                given_names: text("given_names"),
                date_of_birth: text("date_of_birth"),
                sex: text("sex"),
                personal_number: text("personal_number"),
                nationality: text("nationality"),
                issuing_country: text("issuing_country"),
                document_type: text("document_type"),
                document_number: text("document_number"),
                date_of_expiry: text("date_of_expiry"),
                signature_available,
            },
        )?;
        Ok(CardOperationResult::TravelDocument(document))
    }
}

/// Advance only once the adapter is ready for another frame.
#[derive(Debug)]
pub(crate) struct Outgoing {
    document: TravelDocument,
    sent: usize,
}

impl Outgoing {
    pub(crate) fn new(request: TravelRequest, input: RappTravelDocument) -> Result<Self, Error> {
        Ok(Self {
            document: TravelDocument::checked(request, input)?,
            sent: 0,
        })
    }

    pub(crate) fn next(&mut self, operation_id: OperationId) -> TypedMessage {
        let fields = self.document.fields();
        let mut offset = self.sent;
        for (field, image) in [
            (Field::Portrait, &fields.portrait),
            (Field::Signature, &fields.signature),
        ] {
            if let Some(image) = image {
                if offset < image.len() {
                    let end = (offset + CHUNK_BYTES).min(image.len());
                    self.sent += end - offset;
                    return TypedMessage::TravelChunk(TravelChunk {
                        operation_id,
                        field,
                        offset,
                        total: image.len(),
                        data: Zeroizing::new(image[offset..end].to_vec()),
                    });
                }
                offset -= image.len();
            }
        }
        TypedMessage::OperationResult(OperationResultMessage::travel(
            operation_id,
            self.document.manifest(),
        ))
    }
}
