// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Pairing discovery, `CPace` verification, `Noise_XXpsk3` handshake,
//! confirmation, and storage ceremony.

use std::time::{Duration, Instant};

use refineid_rapp::{
    ActivePairing, EndpointRole, NextCandidate, NextEndpoint, PairingCandidates, PairingCode,
    PairingHandshake, PairingStorage, ProfileName, TransportProfile, generate_pair_key_material,
};
use zeroize::Zeroizing;

use crate::ids::PairId;
use crate::offer::{BootstrapAnswer, OfferError, PairingBusy, PairingOffer};
use crate::store::{PairingRecord, PairingStore, PeerIntroduction};
use crate::transport::{BinaryFrame, FrameTransport, TransportError};

use super::pairing_types::{
    CodeConfirmed, PairingCandidateSource, PairingConnection, PairingError, PairingSearchError,
    StepTwoAnswer,
};
use super::{PhaseDeadline, Requester};

/// The wait of a Custodian that refused `CPace` step 1 and then served its
/// offer again: it counts as busy with no wait (section 4.2, "Busy Refusal"
/// item 2).
const OFFER_AFTER_REFUSAL_WAIT_MS: u64 = 0;

/// Uniform bytes drawn for the `CPace` initiator's scalar (RAPP
/// v26.12.28 section 6.1.1: 64 uniform bytes reduced modulo the group
/// order).
const CPACE_SCALAR_ENTROPY_BYTES: usize = 64;

/// How long a custodian's `CPace` step 2 may take to arrive after step 1:
/// the attempt deadline (section 3.3 item 3; section 4.2, "Trying Each
/// Custodian in Pairing Mode" item 4).
const CPACE_STEP_TWO_WAIT: Duration = Duration::from_millis(refineid_rapp::CPACE_ATTEMPT_WINDOW_MS);

impl<Store: PairingStore> Requester<Store> {
    /// Pairs with the custodian showing `code`, trying in turn each
    /// custodian `source` finds in pairing mode (RAPP v26.12.28 sections 3,
    /// 4.2 and 6), and returns the pairing with the endpoint it was made
    /// on.
    ///
    /// One pairing connection is open at a time, each endpoint is opened
    /// once unless it answers busy, and at most [`refineid_rapp::PAIRING_CANDIDATES_MAX`] are
    /// opened. A custodian that answers `pairing-busy`, at bootstrap or in
    /// place of `CPace` step 2, is not tried: its endpoint is opened again
    /// after every other endpoint waiting to be opened and no sooner than
    /// the wait it asked for, which the search sleeps through when nothing
    /// else is left to open. The offer a connection serves is admitted before `CPace` step
    /// 1, so a custodian found on two endpoints receives one guess. On an
    /// admitted offer the requester binds the entry for the connection's
    /// transport profile, sends `Y_A`, and verifies the custodian's
    /// `Y_B || T_B`. A connection that serves no usable offer, closes,
    /// sends no step 2 within the attempt deadline, or whose `T_B` does not
    /// verify moves the search on; a custodian still busy at the
    /// connection limit counts as one that refused the code. A verified `T_B` ends it: the requester
    /// answers with `T_A` and hands the `CPace` key to `Noise_XXpsk3`, and
    /// the pairing hello and confirmation follow inside that channel.
    /// `confirm` sees the custodian's introduction and returns the profiles
    /// to grant, or `None` to refuse.
    ///
    /// # Errors
    /// [`PairingSearchError::InvalidCode`] for input that is not a pairing
    /// code, [`PairingSearchError::NoneInPairingMode`] when the search ends
    /// without any usable answer, [`PairingSearchError::VersionMismatch`]
    /// if only incompatible versions were identified,
    /// [`PairingSearchError::NotAccepted`] when every custodian tried
    /// refused the code or one answered busy, and
    /// [`PairingSearchError::Ceremony`] when the custodian holding the code
    /// fails the handshake, a deadline, the grants, or the storage.
    pub fn pair_with_code<Source: PairingCandidateSource>(
        &mut self,
        code: &str,
        source: &mut Source,
        confirm: impl FnOnce(&PeerIntroduction, &[ProfileName]) -> Option<Vec<ProfileName>>,
    ) -> Result<(PairId, Source::Endpoint), PairingSearchError> {
        let code = PairingCode::parse(code).map_err(|_| PairingSearchError::InvalidCode)?;
        let mut candidates = PairingCandidates::<Source::Endpoint>::new();
        let mut untried = PairingSearchError::NoneInPairingMode;
        let started = Instant::now();
        let now_ms = || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        loop {
            let now = now_ms();
            let endpoint = match candidates.next_endpoint(now) {
                Ok(NextEndpoint::Open(endpoint)) => endpoint.clone(),
                Ok(NextEndpoint::NotBefore(not_before_ms)) => {
                    std::thread::sleep(Duration::from_millis(not_before_ms.saturating_sub(now)));
                    continue;
                }
                Ok(NextEndpoint::Exhausted) | Err(_) => {
                    let found = source.discover().ok_or(untried)?;
                    for endpoint in found {
                        candidates.found(endpoint);
                    }
                    continue;
                }
            };
            let busy_wait_ms = match source.open(&endpoint) {
                Some(PairingConnection::VersionMismatch) => {
                    untried = PairingSearchError::VersionMismatch;
                    None
                }
                Some(PairingConnection::Busy(busy)) => Some(busy.retry_after_ms()),
                Some(PairingConnection::Offer(mut transport, offer))
                    if candidates.begin_try(&offer).is_ok() =>
                {
                    match Self::offer_code(&code, &offer, &mut transport) {
                        Ok(StepTwoAnswer::Confirmed(confirmed)) => {
                            let _ = candidates.accepted();
                            return self
                                .finish_pairing(offer, confirmed, transport, confirm)
                                .map(|pair_id| (pair_id, endpoint))
                                .map_err(PairingSearchError::Ceremony);
                        }
                        Ok(StepTwoAnswer::Busy(busy)) => Some(busy.retry_after_ms()),
                        Ok(StepTwoAnswer::StepOneRefused) => {
                            match source.bootstrap_again(&mut transport) {
                                Some(BootstrapAnswer::Busy(busy)) => Some(busy.retry_after_ms()),
                                Some(BootstrapAnswer::Offer(_)) => {
                                    Some(OFFER_AFTER_REFUSAL_WAIT_MS)
                                }
                                None => None,
                            }
                        }
                        Err(_) => None,
                    }
                }
                Some(PairingConnection::Offer(..)) | None => None,
            };
            let next = match busy_wait_ms {
                Some(wait_ms) => candidates.busy(wait_ms, now_ms()),
                None => candidates.closed(),
            };
            if next == Ok(NextCandidate::NotAccepted) {
                return Err(PairingSearchError::NotAccepted);
            }
        }
    }

    /// Runs `CPace` with `code` on `offer` up to the custodian's proof that
    /// it holds the code: binds the offer's entry for the connection's
    /// transport profile, sends `Y_A`, and verifies the custodian's
    /// `Y_B || T_B`, which must arrive within the attempt deadline, or the
    /// custodian's `pairing-busy` in its place.
    fn offer_code<Transport: FrameTransport>(
        code: &PairingCode,
        offer: &PairingOffer,
        transport: &mut Transport,
    ) -> Result<StepTwoAnswer, PairingError> {
        let profile = TransportProfile::parse(transport.profile())
            .ok_or(PairingError::Offer(OfferError::InvalidTransport))?;
        let candidate_id = offer
            .entry(profile)
            .map(|entry| entry.candidate_id.clone())
            .ok_or(PairingError::Offer(OfferError::TransportNotOffered))?;
        let offer_hash = offer
            .offer_hash()
            .map_err(|_| PairingError::HandshakeFailed)?;
        let context =
            refineid_rapp::standard_pairing_context_v2(&offer_hash, profile.name(), &candidate_id)
                .map_err(|_| PairingError::HandshakeFailed)?;
        let mut entropy = Zeroizing::new([0_u8; CPACE_SCALAR_ENTROPY_BYTES]);
        getrandom::fill(entropy.as_mut()).map_err(|_| PairingError::KeyGeneration)?;
        let (initiator, step_one) =
            refineid_rapp::CpaceKc2Initiator::new(code, &context, &offer.offer_id, &entropy)
                .map_err(|_| PairingError::HandshakeFailed)?;
        drop(entropy);

        let step_one_frame = refineid_rapp::encode_kc2_step1_frame(&step_one)
            .map_err(|_| PairingError::HandshakeFailed)?;
        match transport.send_frame(step_one_frame.as_bytes()) {
            Ok(()) => {}
            Err(TransportError::Refused) => return Ok(StepTwoAnswer::StepOneRefused),
            Err(error) => return Err(PairingError::Transport(error)),
        }
        let waited = transport
            .set_receive_deadline(CPACE_STEP_TWO_WAIT)
            .map_err(PairingError::Transport)?;
        let step_two = transport.receive_frame();
        transport
            .set_receive_deadline(waited)
            .map_err(PairingError::Transport)?;
        let step_two = step_two.map_err(PairingError::Transport)?;
        if let Ok(busy) = PairingBusy::from_cbor(&step_two) {
            return Ok(StepTwoAnswer::Busy(busy));
        }
        let step_two =
            BinaryFrame::reconstruct(step_two).map_err(|_| PairingError::HandshakeFailed)?;
        let (step_three, pairing_secret) =
            initiator
                .process_step2_frame(&step_two)
                .map_err(|error| match error {
                    refineid_rapp::CpaceError::ConfirmationTagMismatch => {
                        PairingError::CodeMismatch
                    }
                    _ => PairingError::HandshakeFailed,
                })?;
        Ok(StepTwoAnswer::Confirmed(CodeConfirmed {
            candidate_id,
            step_three,
            pairing_secret,
        }))
    }

    /// Answers the custodian that proved it holds the code with `T_A`, then
    /// runs the pairing to its stored record.
    fn finish_pairing<Transport: FrameTransport>(
        &mut self,
        offer: PairingOffer,
        confirmed: CodeConfirmed,
        mut transport: Transport,
        confirm: impl FnOnce(&PeerIntroduction, &[ProfileName]) -> Option<Vec<ProfileName>>,
    ) -> Result<PairId, PairingError> {
        transport
            .send_frame(confirmed.step_three.as_bytes())
            .map_err(PairingError::Transport)?;
        let handshake_deadline = PhaseDeadline::after(refineid_rapp::POST_PAKE_HANDSHAKE_MS);

        let requested: Vec<ProfileName> = offer.profiles.clone();
        self.complete_pairing(
            offer,
            confirmed,
            &requested,
            transport,
            handshake_deadline,
            confirm,
        )
    }

    /// Runs `Noise_XXpsk3` under the `CPace` key and returns the pairing
    /// confirmation channel once the handshake finishes within `deadline`.
    fn run_pairing_noise<Transport: FrameTransport>(
        offer: PairingOffer,
        confirmed: CodeConfirmed,
        transport: &mut Transport,
        deadline: PhaseDeadline,
    ) -> Result<refineid_rapp::PairingConfirmation, PairingError> {
        let local_keys = generate_pair_key_material().map_err(|_| PairingError::KeyGeneration)?;
        let CodeConfirmed {
            candidate_id,
            pairing_secret,
            ..
        } = confirmed;
        let mut handshake = match PairingHandshake::begin(
            EndpointRole::Requester,
            offer,
            &candidate_id,
            local_keys,
            &pairing_secret,
        ) {
            Ok(h) => h,
            Err(fail) => {
                let (err, _offer) = fail.into_parts();
                return Err(match err {
                    refineid_rapp::PairingError::Offer(e) => PairingError::Offer(e),
                    refineid_rapp::PairingError::CandidateNotUnique => {
                        PairingError::Offer(refineid_rapp::PairingOfferError::InvalidTransport)
                    }
                    _ => PairingError::HandshakeFailed,
                });
            }
        };

        let m1 = handshake
            .write_message()
            .map_err(|_| PairingError::HandshakeFailed)?;
        transport
            .send_frame(m1.as_bytes())
            .map_err(PairingError::Transport)?;

        let m2_bytes = transport.receive_frame().map_err(PairingError::Transport)?;
        let m2 = BinaryFrame::reconstruct(m2_bytes).map_err(|_| PairingError::HandshakeFailed)?;
        handshake
            .read_message(&m2)
            .map_err(|_| PairingError::HandshakeFailed)?;

        let m3 = handshake
            .write_message()
            .map_err(|_| PairingError::HandshakeFailed)?;
        transport
            .send_frame(m3.as_bytes())
            .map_err(PairingError::Transport)?;

        if !handshake.is_complete() {
            return Err(PairingError::HandshakeFailed);
        }
        deadline.check()?;
        handshake
            .into_confirmation()
            .map_err(|_| PairingError::HandshakeFailed)
    }

    /// Runs `Noise_XXpsk3` under the `CPace` key, then the pairing hello and
    /// confirmation, and stores the resulting record.
    fn complete_pairing<Transport: FrameTransport>(
        &mut self,
        offer: PairingOffer,
        confirmed: CodeConfirmed,
        requested_profiles: &[ProfileName],
        mut transport: Transport,
        handshake_deadline: PhaseDeadline,
        confirm: impl FnOnce(&PeerIntroduction, &[ProfileName]) -> Option<Vec<ProfileName>>,
    ) -> Result<PairId, PairingError> {
        let mut confirmation =
            Self::run_pairing_noise(offer, confirmed, &mut transport, handshake_deadline)?;
        let confirmation_deadline = PhaseDeadline::after(refineid_rapp::POST_PAKE_CONFIRMATION_MS);
        let pair_id = confirmation.pair_id();

        let platform = refineid_rapp::DisplayText::reconstruct(self.config.platform.clone())
            .map_err(|_| PairingError::Channel)?;
        let hello_frame = confirmation
            .send_hello(self.config.display_name.clone(), platform)
            .map_err(|_| PairingError::Channel)?;
        transport
            .send_frame(hello_frame.as_bytes())
            .map_err(PairingError::Transport)?;

        let peer_hello_bytes = transport.receive_frame().map_err(PairingError::Transport)?;
        confirmation_deadline.check()?;
        let peer_hello_frame =
            BinaryFrame::reconstruct(peer_hello_bytes).map_err(|_| PairingError::Channel)?;
        let now_ms = crate::clock::unix_time_ms();
        let peer_hello = confirmation
            .receive_hello(&peer_hello_frame, now_ms)
            .map_err(|err| match err {
                refineid_rapp::PairingError::ParameterMismatch => PairingError::ParameterMismatch,
                _ => PairingError::ProtocolViolation,
            })?;
        let intro = PeerIntroduction {
            display_name: peer_hello.display_name.clone(),
            platform: peer_hello.platform.as_str().to_owned(),
        };

        let Some(granted_profiles) = confirm(&intro, requested_profiles) else {
            return Err(PairingError::DeniedLocally);
        };
        if granted_profiles.is_empty()
            || !granted_profiles
                .iter()
                .all(|granted| requested_profiles.contains(granted))
        {
            return Err(PairingError::GrantsNotSubset);
        }

        let confirm_frame = confirmation
            .send_confirmation(granted_profiles)
            .map_err(|err| match err {
                refineid_rapp::PairingError::GrantMismatch => PairingError::GrantsMismatch,
                refineid_rapp::PairingError::InvalidGrantSet => PairingError::GrantsNotSubset,
                _ => PairingError::Channel,
            })?;
        transport
            .send_frame(confirm_frame.as_bytes())
            .map_err(PairingError::Transport)?;

        let peer_confirm_bytes = transport.receive_frame().map_err(PairingError::Transport)?;
        confirmation_deadline.check()?;
        let peer_confirm_frame =
            BinaryFrame::reconstruct(peer_confirm_bytes).map_err(|_| PairingError::Channel)?;
        confirmation
            .receive_confirmation(&peer_confirm_frame, now_ms)
            .map_err(|err| match err {
                refineid_rapp::PairingError::GrantMismatch => PairingError::GrantsMismatch,
                _ => PairingError::ProtocolViolation,
            })?;

        let (pair_record, storage) = confirmation
            .into_storage(now_ms)
            .map_err(|_| PairingError::Channel)?;
        let local_record =
            PairingRecord::new(pair_record, intro.platform).map_err(PairingError::Record)?;
        confirmation_deadline.check()?;
        self.store
            .insert(local_record)
            .map_err(PairingError::Store)?;
        let confirmed = Self::confirm_storage(&mut transport, storage, confirmation_deadline)
            .and_then(|active| {
                let mut active = Some(active);
                let mut refused = None;
                self.store
                    .update(pair_id, &mut |record| {
                        let active = active.take()?;
                        record
                            .confirmed(active)
                            .map_err(|error| refused = Some(error))
                            .ok()
                    })
                    .map_err(PairingError::Store)?;
                refused.map_or(Ok(()), |error| Err(PairingError::Record(error)))
            });
        if confirmed.is_err() {
            let _ = self.store.remove(pair_id);
        }
        confirmed.map(|()| pair_id)
    }

    /// Sends this side's `pairing.stored`, receives the peer's, and proves
    /// the pairing active; the channel closes with the storage value.
    fn confirm_storage<Transport: FrameTransport>(
        transport: &mut Transport,
        mut storage: PairingStorage,
        confirmation_deadline: PhaseDeadline,
    ) -> Result<ActivePairing, PairingError> {
        let stored_frame = storage.send_stored().map_err(|_| PairingError::Channel)?;
        transport
            .send_frame(stored_frame.as_bytes())
            .map_err(PairingError::Transport)?;
        // Whatever ends the wait, the peer did not confirm: the record
        // stored here is revoked by the caller.
        let peer_stored_bytes = transport
            .receive_frame()
            .map_err(|_| PairingError::StorageUnconfirmed)?;
        confirmation_deadline
            .check()
            .map_err(|_| PairingError::StorageUnconfirmed)?;
        let peer_stored_frame =
            BinaryFrame::reconstruct(peer_stored_bytes).map_err(|_| PairingError::Channel)?;
        storage
            .receive_stored(&peer_stored_frame, crate::clock::unix_time_ms())
            .map_err(|err| match err {
                refineid_rapp::PairingError::PairIdMismatch => PairingError::ProtocolViolation,
                _ => PairingError::Channel,
            })?;
        storage
            .into_active()
            .map_err(|_| PairingError::StorageUnconfirmed)
    }
}
