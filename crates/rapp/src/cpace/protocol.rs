// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use core::fmt;

use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::Identity,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{
    BinaryFrame, CPACE_POINT_SIZE, CPACE_PSK_SIZE, CPACE_RANDOM_SIZE, CPACE_STEP2_MSG_SIZE,
    CPACE_TAG_SIZE, CpaceError, OFFER_ID_SIZE, OfferId, PairingCode, PairingSecret,
    calculate_generator_kc2, calculate_isk, calculate_transcript_hash_v2, derive_kc2_keys,
    sample_scalar_wide, verify_tag_constant_time,
};

/// Ephemeral state for the CPace KC2 Initiator (Requester) after Step 1.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CpaceKc2Initiator {
    pub(super) scalar: Scalar,
    my_public: [u8; CPACE_POINT_SIZE],
    sid: [u8; OFFER_ID_SIZE],
    context: Vec<u8>,
}

impl CpaceKc2Initiator {
    /// Initializes the CPace KC2 Initiator using 64 random bytes (Option B wide reduction).
    ///
    /// Generates $x_A \leftarrow \text{Scalar} \setminus \{0\}$ and computes $Y_A = x_A \cdot G$.
    ///
    /// # Errors
    /// [`CpaceError`] if the code is invalid, scalar is zero, or generator derivation fails.
    pub fn new(
        pairing_code: &PairingCode,
        context: &[u8],
        offer_id: &OfferId,
        random_bytes_64: &[u8; CPACE_RANDOM_SIZE],
    ) -> Result<(Self, [u8; CPACE_POINT_SIZE]), CpaceError> {
        let scalar = sample_scalar_wide(random_bytes_64)?;
        Self::new_with_scalar(pairing_code, context, offer_id, scalar)
    }

    /// Initializes the CPace KC2 Initiator with an explicit non-zero scalar.
    ///
    /// # Errors
    /// [`CpaceError`] if the code is invalid, scalar is zero, or generator derivation fails.
    pub fn new_with_scalar(
        pairing_code: &PairingCode,
        context: &[u8],
        offer_id: &OfferId,
        scalar: Scalar,
    ) -> Result<(Self, [u8; CPACE_POINT_SIZE]), CpaceError> {
        if scalar == Scalar::ZERO {
            return Err(CpaceError::InvalidScalar);
        }
        let mut sid_bytes = [0_u8; OFFER_ID_SIZE];
        sid_bytes.copy_from_slice(offer_id.as_bytes());

        let generator = calculate_generator_kc2(pairing_code.as_prs(), context, &sid_bytes)?;
        let my_point = generator * scalar;
        let my_public = my_point.compress().to_bytes();

        let state = Self {
            scalar,
            my_public,
            sid: sid_bytes,
            context: context.to_vec(),
        };
        Ok((state, my_public))
    }

    /// Public ephemeral point $Y_A$ (32 bytes).
    #[must_use]
    pub const fn public_point(&self) -> &[u8; CPACE_POINT_SIZE] {
        &self.my_public
    }

    /// Process Responder's Step 2 message ($Y_B \parallel T_B$, 64 bytes).
    ///
    /// Decompresses $Y_B$, computes shared point $K$, derives keys, and verifies $T_B$ in constant time.
    /// Returns the Initiator's Step 3 authenticator $T_A$ (32 bytes) and the final [`PairingSecret`].
    ///
    /// # Errors
    /// [`CpaceError::InvalidPoint`] if $Y_B$ is invalid or identity.
    /// [`CpaceError::IdentitySharedPoint`] if $K$ is identity.
    /// [`CpaceError::ConfirmationTagMismatch`] if $T_B$ fails constant-time verification.
    pub fn process_step2(
        self,
        step2_bytes: &[u8; CPACE_STEP2_MSG_SIZE],
    ) -> Result<([u8; CPACE_TAG_SIZE], PairingSecret), CpaceError> {
        let mut yb_bytes = [0_u8; CPACE_POINT_SIZE];
        let mut tb_bytes = [0_u8; CPACE_TAG_SIZE];
        yb_bytes.copy_from_slice(&step2_bytes[..CPACE_POINT_SIZE]);
        tb_bytes.copy_from_slice(&step2_bytes[CPACE_POINT_SIZE..]);

        let compressed = CompressedRistretto(yb_bytes);
        let peer_point = compressed.decompress().ok_or(CpaceError::InvalidPoint)?;
        if peer_point == RistrettoPoint::identity() {
            return Err(CpaceError::InvalidPoint);
        }

        let shared_point = peer_point * self.scalar;
        if shared_point == RistrettoPoint::identity() {
            return Err(CpaceError::IdentitySharedPoint);
        }
        let shared_point_bytes = shared_point.compress().to_bytes();

        let isk = calculate_isk(
            &self.sid,
            &shared_point_bytes,
            &self.my_public,
            &[],
            &yb_bytes,
            &[],
        );
        let th = calculate_transcript_hash_v2(&self.sid, &self.context, &self.my_public, &yb_bytes);
        let keys = derive_kc2_keys(&isk, &th);

        verify_tag_constant_time(keys.tag_b(), &tb_bytes)?;

        let tag_a = *keys.tag_a();
        let pairing_secret = keys.into_pairing_secret();
        Ok((tag_a, pairing_secret))
    }

    /// Process Responder's Step 2 message from a byte slice ($Y_B \parallel T_B$, 64 bytes).
    ///
    /// # Errors
    /// [`CpaceError::MalformedFrame`] if slice is not 64 bytes.
    /// [`CpaceError`] if verification fails.
    pub fn process_step2_slice(
        self,
        slice: &[u8],
    ) -> Result<([u8; CPACE_TAG_SIZE], PairingSecret), CpaceError> {
        let step2_bytes: [u8; CPACE_STEP2_MSG_SIZE] =
            slice.try_into().map_err(|_| CpaceError::MalformedFrame)?;
        self.process_step2(&step2_bytes)
    }

    /// Process Responder's Step 2 message from a [`BinaryFrame`].
    ///
    /// # Errors
    /// [`CpaceError`] if frame is invalid or verification fails.
    pub fn process_step2_frame(
        self,
        frame: &BinaryFrame,
    ) -> Result<(BinaryFrame, PairingSecret), CpaceError> {
        let (tag_a, secret) = self.process_step2_slice(frame.as_bytes())?;
        let frame_a = encode_kc2_step3_frame(&tag_a)?;
        Ok((frame_a, secret))
    }
}

impl fmt::Debug for CpaceKc2Initiator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CpaceKc2Initiator([redacted])")
    }
}

/// Responder (Custodian) handler for CPace KC2.
pub struct CpaceKc2Responder;

impl CpaceKc2Responder {
    /// Process Initiator's Step 1 message ($Y_A$, 32 bytes) using 64 random bytes (Option B).
    ///
    /// # Errors
    /// [`CpaceError`] if inputs are invalid or peer point is invalid/identity.
    pub fn process_step1(
        pairing_code: &PairingCode,
        context: &[u8],
        offer_id: &OfferId,
        ya_bytes: &[u8; CPACE_POINT_SIZE],
        random_bytes_64: &[u8; CPACE_RANDOM_SIZE],
    ) -> Result<([u8; CPACE_STEP2_MSG_SIZE], CpaceKc2ResponderWaiting), CpaceError> {
        let scalar = sample_scalar_wide(random_bytes_64)?;
        Self::process_step1_with_scalar(pairing_code, context, offer_id, ya_bytes, scalar)
    }

    /// Process Initiator's Step 1 message ($Y_A$, 32 bytes) with an explicit scalar.
    ///
    /// Computes $Y_B = x_B \cdot G$, shared point $K = x_B \cdot Y_A$, derives keys, and emits $Y_B \parallel T_B$ (64 bytes).
    ///
    /// # Errors
    /// [`CpaceError::InvalidScalar`] if scalar is zero.
    /// [`CpaceError::InvalidPoint`] if $Y_A$ is invalid or identity.
    /// [`CpaceError::IdentitySharedPoint`] if $K$ is identity.
    pub fn process_step1_with_scalar(
        pairing_code: &PairingCode,
        context: &[u8],
        offer_id: &OfferId,
        ya_bytes: &[u8; CPACE_POINT_SIZE],
        scalar: Scalar,
    ) -> Result<([u8; CPACE_STEP2_MSG_SIZE], CpaceKc2ResponderWaiting), CpaceError> {
        if scalar == Scalar::ZERO {
            return Err(CpaceError::InvalidScalar);
        }
        let compressed = CompressedRistretto(*ya_bytes);
        let peer_point = compressed.decompress().ok_or(CpaceError::InvalidPoint)?;
        if peer_point == RistrettoPoint::identity() {
            return Err(CpaceError::InvalidPoint);
        }

        let mut sid_bytes = [0_u8; OFFER_ID_SIZE];
        sid_bytes.copy_from_slice(offer_id.as_bytes());

        let generator = calculate_generator_kc2(pairing_code.as_prs(), context, &sid_bytes)?;
        let my_point = generator * scalar;
        let yb_bytes = my_point.compress().to_bytes();

        let shared_point = peer_point * scalar;
        if shared_point == RistrettoPoint::identity() {
            return Err(CpaceError::IdentitySharedPoint);
        }
        let shared_point_bytes = shared_point.compress().to_bytes();

        let isk = calculate_isk(
            &sid_bytes,
            &shared_point_bytes,
            ya_bytes,
            &[],
            &yb_bytes,
            &[],
        );
        let th = calculate_transcript_hash_v2(&sid_bytes, context, ya_bytes, &yb_bytes);
        let keys = derive_kc2_keys(&isk, &th);

        let mut step2_msg = [0_u8; CPACE_STEP2_MSG_SIZE];
        step2_msg[..CPACE_POINT_SIZE].copy_from_slice(&yb_bytes);
        step2_msg[CPACE_POINT_SIZE..].copy_from_slice(keys.tag_b());

        let waiting = CpaceKc2ResponderWaiting {
            expected_tag_a: *keys.tag_a(),
            psk: *keys.psk(),
        };

        Ok((step2_msg, waiting))
    }

    /// Process Initiator's Step 1 message from a byte slice ($Y_A$, 32 bytes).
    ///
    /// # Errors
    /// [`CpaceError::MalformedFrame`] if slice is not 32 bytes.
    /// [`CpaceError`] if step 1 processing fails.
    pub fn process_step1_slice(
        pairing_code: &PairingCode,
        context: &[u8],
        offer_id: &OfferId,
        ya_slice: &[u8],
        random_bytes_64: &[u8; CPACE_RANDOM_SIZE],
    ) -> Result<([u8; CPACE_STEP2_MSG_SIZE], CpaceKc2ResponderWaiting), CpaceError> {
        let ya_bytes: [u8; CPACE_POINT_SIZE] = ya_slice
            .try_into()
            .map_err(|_| CpaceError::MalformedFrame)?;
        Self::process_step1(pairing_code, context, offer_id, &ya_bytes, random_bytes_64)
    }

    /// Process Initiator's Step 1 message from a [`BinaryFrame`].
    ///
    /// # Errors
    /// [`CpaceError`] if frame is invalid or step 1 processing fails.
    pub fn process_step1_frame(
        pairing_code: &PairingCode,
        context: &[u8],
        offer_id: &OfferId,
        frame: &BinaryFrame,
        random_bytes_64: &[u8; CPACE_RANDOM_SIZE],
    ) -> Result<(BinaryFrame, CpaceKc2ResponderWaiting), CpaceError> {
        let (step2_bytes, waiting) = Self::process_step1_slice(
            pairing_code,
            context,
            offer_id,
            frame.as_bytes(),
            random_bytes_64,
        )?;
        let frame_b = encode_kc2_step2_frame(&step2_bytes)?;
        Ok((frame_b, waiting))
    }
}

/// Ephemeral state for the CPace KC2 Responder (Custodian) awaiting Initiator's Step 3 ($T_A$).
pub struct CpaceKc2ResponderWaiting {
    expected_tag_a: [u8; CPACE_TAG_SIZE],
    psk: [u8; CPACE_PSK_SIZE],
}

impl Drop for CpaceKc2ResponderWaiting {
    fn drop(&mut self) {
        self.psk.zeroize();
    }
}

impl fmt::Debug for CpaceKc2ResponderWaiting {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CpaceKc2ResponderWaiting([redacted])")
    }
}

impl CpaceKc2ResponderWaiting {
    /// Expected Initiator confirmation tag ($T_A$, 32 bytes).
    #[must_use]
    pub const fn expected_tag_a(&self) -> &[u8; CPACE_TAG_SIZE] {
        &self.expected_tag_a
    }

    /// Process Initiator's Step 3 message ($T_A$, 32 bytes).
    ///
    /// Verifies $T_A$ in constant time and returns the established [`PairingSecret`].
    ///
    /// # Errors
    /// [`CpaceError::ConfirmationTagMismatch`] if $T_A$ does not match.
    pub fn process_step3(
        self,
        ta_bytes: &[u8; CPACE_TAG_SIZE],
    ) -> Result<PairingSecret, CpaceError> {
        verify_tag_constant_time(&self.expected_tag_a, ta_bytes)?;
        Ok(PairingSecret::from_random_bytes(self.psk))
    }

    /// Process Initiator's Step 3 message from a byte slice ($T_A$, 32 bytes).
    ///
    /// # Errors
    /// [`CpaceError::MalformedFrame`] if slice is not 32 bytes.
    /// [`CpaceError`] if tag verification fails.
    pub fn process_step3_slice(self, slice: &[u8]) -> Result<PairingSecret, CpaceError> {
        let ta_bytes: [u8; CPACE_TAG_SIZE] =
            slice.try_into().map_err(|_| CpaceError::MalformedFrame)?;
        self.process_step3(&ta_bytes)
    }

    /// Process Initiator's Step 3 message from a [`BinaryFrame`].
    ///
    /// # Errors
    /// [`CpaceError`] if frame is malformed or tag verification fails.
    pub fn process_step3_frame(self, frame: &BinaryFrame) -> Result<PairingSecret, CpaceError> {
        self.process_step3_slice(frame.as_bytes())
    }
}

/// Encodes Step 1 message ($Y_A$, 32 bytes) as a [`BinaryFrame`].
///
/// # Errors
/// [`CpaceError::MalformedFrame`] if frame reconstruction fails.
pub fn encode_kc2_step1_frame(ya: &[u8; CPACE_POINT_SIZE]) -> Result<BinaryFrame, CpaceError> {
    BinaryFrame::reconstruct(ya.to_vec()).map_err(|_| CpaceError::MalformedFrame)
}

/// Decodes Step 1 message ($Y_A$, 32 bytes) from a [`BinaryFrame`].
///
/// # Errors
/// [`CpaceError::MalformedFrame`] if the frame is not exactly 32 bytes.
pub fn decode_kc2_step1_frame(frame: &BinaryFrame) -> Result<[u8; CPACE_POINT_SIZE], CpaceError> {
    frame
        .as_bytes()
        .try_into()
        .map_err(|_| CpaceError::MalformedFrame)
}

/// Encodes Step 2 message ($Y_B \parallel T_B$, 64 bytes) as a [`BinaryFrame`].
///
/// # Errors
/// [`CpaceError::MalformedFrame`] if frame reconstruction fails.
pub fn encode_kc2_step2_frame(
    step2_bytes: &[u8; CPACE_STEP2_MSG_SIZE],
) -> Result<BinaryFrame, CpaceError> {
    BinaryFrame::reconstruct(step2_bytes.to_vec()).map_err(|_| CpaceError::MalformedFrame)
}

/// Decodes Step 2 message ($Y_B \parallel T_B$, 64 bytes) from a [`BinaryFrame`].
///
/// # Errors
/// [`CpaceError::MalformedFrame`] if the frame is not exactly 64 bytes.
pub fn decode_kc2_step2_frame(
    frame: &BinaryFrame,
) -> Result<[u8; CPACE_STEP2_MSG_SIZE], CpaceError> {
    frame
        .as_bytes()
        .try_into()
        .map_err(|_| CpaceError::MalformedFrame)
}

/// Encodes Step 3 message ($T_A$, 32 bytes) as a [`BinaryFrame`].
///
/// # Errors
/// [`CpaceError::MalformedFrame`] if frame reconstruction fails.
pub fn encode_kc2_step3_frame(ta: &[u8; CPACE_TAG_SIZE]) -> Result<BinaryFrame, CpaceError> {
    BinaryFrame::reconstruct(ta.to_vec()).map_err(|_| CpaceError::MalformedFrame)
}

/// Decodes Step 3 message ($T_A$, 32 bytes) from a [`BinaryFrame`].
///
/// # Errors
/// [`CpaceError::MalformedFrame`] if the frame is not exactly 32 bytes.
pub fn decode_kc2_step3_frame(frame: &BinaryFrame) -> Result<[u8; CPACE_TAG_SIZE], CpaceError> {
    frame
        .as_bytes()
        .try_into()
        .map_err(|_| CpaceError::MalformedFrame)
}
