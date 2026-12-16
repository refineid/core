// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Holder personal-code extraction from X.509 certificate subjects.

/// Length of the Estonian isikukood: eleven ASCII digits.
const ISIKUKOOD_CHARS: usize = 11;
/// Length of the Finnish SATU/PEUIN: eight digits and a check character.
const PEUIN_CHARS: usize = 9;
/// Digits the Finnish SATU/PEUIN carries before its check character.
const PEUIN_DIGITS: usize = 8;
/// Prefix ETSI EN 319 412-1 section 5.1.3 gives a natural person's
/// `serialNumber`: `PNO` (personal number), the ISO 3166-1 country code
/// `EE`, and a hyphen (NAT-5.1.3-02, NAT-5.1.3-03).
const SERIAL_NUMBER_PREFIX_ESTONIA: &str = "PNOEE-";

/// The holder's personal code, as the certificate subject states it.
///
/// A value exists only as the result of
/// [`PersonalCode::from_serial_number`] or
/// [`PersonalCode::from_subject_common_name`], so the predicate is
/// checked once at the certificate border.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PersonalCode(String);

impl PersonalCode {
    /// Take the code from the subject `serialNumber` attribute, the
    /// authoritative carrier: Estonian certificates write `PNOEE-` and
    /// the eleven-digit isikukood, Finnish certificates write the
    /// nine-character SATU/PEUIN directly. A `PNOEE-` prefix admits
    /// only an eleven-digit isikukood; returns `None` for any other
    /// shape, so the common name remains the fallback.
    pub(super) fn from_serial_number(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if let Some(code) = trimmed.strip_prefix(SERIAL_NUMBER_PREFIX_ESTONIA) {
            Self::is_isikukood(code).then(|| Self(code.to_owned()))
        } else {
            Self::from_code(trimmed)
        }
    }

    /// Take the last identifier of the subject common name, for a
    /// certificate whose `serialNumber` carries no holder code.
    ///
    /// The Estonian form separates surname, given names and code with
    /// commas (`SN,GN,CODE`, GED24035 section 9); the FINEID form uses
    /// spaces (`SN GN CODE`, DVV S1 v4.0). Its code is the SATU/PEUIN,
    /// not the eleven-character HETU (PIC).
    pub(super) fn from_subject_common_name(common_name: &str) -> Option<Self> {
        let trimmed = common_name.trim_end_matches([',', ' ']);
        Self::from_code(trimmed.rsplit([',', ' ']).next()?)
    }

    /// Eleven ASCII digits (Estonian isikukood).
    fn is_isikukood(code: &str) -> bool {
        let bytes = code.as_bytes();
        bytes.len() == ISIKUKOOD_CHARS && bytes.iter().all(u8::is_ascii_digit)
    }

    /// Eight ASCII digits followed by one ASCII alphanumeric check
    /// character (Finnish SATU/PEUIN).
    fn is_peuin(code: &str) -> bool {
        let bytes = code.as_bytes();
        match bytes.split_last() {
            Some((check, digits)) => {
                bytes.len() == PEUIN_CHARS
                    && digits.len() == PEUIN_DIGITS
                    && digits.iter().all(u8::is_ascii_digit)
                    && check.is_ascii_alphanumeric()
            }
            None => false,
        }
    }

    /// The two printed forms: eleven ASCII digits (Estonian isikukood)
    /// or eight digits and an ASCII alphanumeric check character
    /// (Finnish SATU/PEUIN).
    fn from_code(code: &str) -> Option<Self> {
        (Self::is_isikukood(code) || Self::is_peuin(code)).then(|| Self(code.to_owned()))
    }

    /// The code as the subject writes it.
    pub(super) fn into_string(self) -> String {
        self.0
    }
}
