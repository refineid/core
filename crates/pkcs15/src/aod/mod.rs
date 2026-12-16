// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! EF.AOD parsing: authentication-object links, flags, length bounds,
//! stored lengths, references, and pad octets.
//!
//! EF.AOD (Authentication Object Directory) lists the card's
//! authentication objects as ISO/IEC 7816-15 `AuthenticationObjectChoice`
//! values (PKCS#15 v1.1 section 6.8; FINEID S4-1 v4.2 section 8.1.5;
//! FINEID S4-2 v4.0 sections 4.6.10 and 4.7.10). A password object
//! carries `CommonObjectAttributes`, `CommonAuthenticationObjectAttributes`,
//! and `PasswordAttributes`:
//!
//! ```text
//! PasswordAttributes ::= SEQUENCE {
//!     pwdFlags      PasswordFlags,        -- BIT STRING
//!     pwdType       PasswordType,         -- ENUMERATED
//!     minLength     INTEGER,
//!     storedLength  INTEGER,
//!     maxLength     INTEGER OPTIONAL,
//!     pwdReference  [0] Reference DEFAULT 0,
//!     padChar       OCTET STRING (SIZE(1)) OPTIONAL,
//!     ... }
//! ```

mod parse;
mod password;

pub use parse::{
    AuthenticationObjects, AuthenticationObjectsError, AuthenticationObjectsRead, EF_AOD_FID,
};
#[cfg(test)]
use parse::{
    END_OF_CONTENTS_OCTET, ENUMERATED_TAG, PASSWORD_TYPE_ASCII_NUMERIC, PWD_REFERENCE_DEFAULT,
    PWD_REFERENCE_TAG, TYPE_ATTRIBUTES_TAG,
};
pub use password::{PasswordFlags, PasswordLengthRange, PasswordObject};

#[cfg(test)]
mod tests;
