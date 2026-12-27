// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Decode the native descriptor once, before selecting a reader or login.

use super::abi::ulong_from_usize;
use crate::ck::{
    CKG_MGF1_SHA256, CKM_ECDSA, CKM_RSA_PKCS, CKM_RSA_PKCS_PSS, CKM_SHA256, CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID, CkMechanism, CkRsaPkcsPssParams, CkRv,
};
use crate::sign::Mechanism;

/// # Safety
/// A non-null PSS parameter pointer with the advertised native size must
/// point to that many readable bytes for the duration of this call.
pub(super) unsafe fn admit(raw: CkMechanism) -> Result<Mechanism, CkRv> {
    match raw.mechanism {
        CKM_RSA_PKCS_PSS => {
            if raw.p_parameter.is_null()
                || raw.ul_parameter_len != ulong_from_usize(size_of::<CkRsaPkcsPssParams>())
            {
                return Err(CKR_MECHANISM_PARAM_INVALID);
            }
            // SAFETY: the caller supplies the checked size. NSS may pack
            // the fields. Copy now and never retain the parameter pointer.
            let p = unsafe {
                raw.p_parameter
                    .cast::<CkRsaPkcsPssParams>()
                    .read_unaligned()
            };
            // RFC 8446 §4.2.3 requires the same hash in MGF1 and a digest-sized salt.
            if p.hash_alg != CKM_SHA256
                || p.mgf != CKG_MGF1_SHA256
                || p.salt_len != ulong_from_usize(refineid_digest::SHA256_LEN)
            {
                return Err(CKR_MECHANISM_PARAM_INVALID);
            }
            Ok(Mechanism::RsaPssSha256)
        }
        CKM_RSA_PKCS | CKM_ECDSA if !raw.p_parameter.is_null() || raw.ul_parameter_len != 0 => {
            Err(CKR_MECHANISM_PARAM_INVALID)
        }
        CKM_RSA_PKCS => Ok(Mechanism::RsaPkcs),
        CKM_ECDSA => Ok(Mechanism::Ecdsa),
        _ => Err(CKR_MECHANISM_INVALID),
    }
}
