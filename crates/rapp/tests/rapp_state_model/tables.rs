// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Formal state, event, and action name mapping tables for RAPP conformance tests.

use refineid_rapp::{
    Action, OperationEvent, OperationState, PairingEvent, PairingState, SessionEvent, SessionState,
};

pub(crate) const PAIRING_STATES: &[(&str, PairingState)] = &[
    ("unpaired", PairingState::Unpaired),
    ("offering", PairingState::Offering),
    ("exchanging", PairingState::Exchanging),
    ("handshaking", PairingState::Handshaking),
    ("confirming", PairingState::Confirming),
    ("storage_confirming", PairingState::StorageConfirming),
    ("paired_disconnected", PairingState::PairedDisconnected),
    ("paired_connected", PairingState::PairedConnected),
    ("revoked", PairingState::Revoked),
];

pub(crate) const SESSION_STATES: &[(&str, SessionState)] = &[
    ("absent", SessionState::Absent),
    ("connecting", SessionState::Connecting),
    ("authenticating", SessionState::Authenticating),
    ("healthy", SessionState::Healthy),
    ("closing", SessionState::Closing),
    ("closed", SessionState::Closed),
];

pub(crate) const OPERATION_STATES: &[(&str, OperationState)] = &[
    ("none", OperationState::None),
    ("requested", OperationState::Requested),
    ("queued", OperationState::Queued),
    ("awaiting_consent", OperationState::AwaitingConsent),
    ("executing", OperationState::Executing),
    ("completed", OperationState::Completed),
    ("rejected", OperationState::Rejected),
    ("cancelled", OperationState::Cancelled),
];

pub(crate) const PAIRING_EVENTS: &[(&str, PairingEvent)] = &[
    ("start_pairing", PairingEvent::StartPairing),
    (
        "offer_expired_or_cancelled",
        PairingEvent::OfferExpiredOrCancelled,
    ),
    ("attempt_started", PairingEvent::AttemptStarted),
    ("code_entered", PairingEvent::CodeEntered),
    ("attempt_failed", PairingEvent::AttemptFailed),
    ("attempt_refused", PairingEvent::AttemptRefused),
    ("candidate_busy", PairingEvent::CandidateBusy),
    ("last_candidate_failed", PairingEvent::LastCandidateFailed),
    ("no_custodian_tried", PairingEvent::NoCustodianTried),
    ("search_interrupted", PairingEvent::SearchInterrupted),
    ("key_confirmed", PairingEvent::KeyConfirmed),
    (
        "handshake_authenticated",
        PairingEvent::HandshakeAuthenticated,
    ),
    ("handshake_failed", PairingEvent::HandshakeFailed),
    ("hello_verified", PairingEvent::HelloVerified),
    ("both_confirmed", PairingEvent::BothConfirmed),
    (
        "denied_aborted_or_timed_out",
        PairingEvent::DeniedAbortedOrTimedOut,
    ),
    ("peer_storage_confirmed", PairingEvent::PeerStorageConfirmed),
    ("session_healthy", PairingEvent::SessionHealthy),
    ("session_closed", PairingEvent::SessionClosed),
    ("forget_pairing", PairingEvent::ForgetPairing),
    (
        "pair_record_store_failed",
        PairingEvent::PairRecordStoreFailed,
    ),
    ("peer_revocation_notice", PairingEvent::PeerRevocationNotice),
    ("peer_withdrawal_notice", PairingEvent::PeerWithdrawalNotice),
];

pub(crate) const SESSION_EVENTS: &[(&str, SessionEvent)] = &[
    ("connect", SessionEvent::Connect),
    ("preamble_received", SessionEvent::PreambleReceived),
    ("transport_connected", SessionEvent::TransportConnected),
    ("transport_failed", SessionEvent::TransportFailed),
    ("handshake_complete", SessionEvent::HandshakeComplete),
    ("ready_verified", SessionEvent::ReadyVerified),
    ("candidate_failure", SessionEvent::CandidateFailure),
    (
        "authenticated_protocol_violation",
        SessionEvent::AuthenticatedProtocolViolation,
    ),
    ("session_hello_received", SessionEvent::SessionHelloReceived),
    ("peer_silent", SessionEvent::PeerSilent),
    ("silence_limit_reached", SessionEvent::SilenceLimitReached),
    ("user_disconnect", SessionEvent::UserDisconnect),
    ("local_close_requested", SessionEvent::LocalCloseRequested),
    ("service_withdrawn", SessionEvent::ServiceWithdrawn),
    ("card_unavailable", SessionEvent::CardUnavailable),
    ("peer_close_received", SessionEvent::PeerCloseReceived),
    (
        "session_integrity_failed",
        SessionEvent::SessionIntegrityFailed,
    ),
    (
        "close_requested_by_pairing",
        SessionEvent::CloseRequestedByPairing,
    ),
    (
        "close_complete_or_deadline",
        SessionEvent::CloseCompleteOrDeadline,
    ),
];

pub(crate) const OPERATION_EVENTS: &[(&str, OperationEvent)] = &[
    ("request_received", OperationEvent::RequestReceived),
    ("request_duplicate", OperationEvent::RequestDuplicate),
    ("request_while_busy", OperationEvent::RequestWhileBusy),
    ("request_unauthorized", OperationEvent::RequestUnauthorized),
    ("request_unsupported", OperationEvent::RequestUnsupported),
    ("card_held_elsewhere", OperationEvent::CardHeldElsewhere),
    (
        "card_acquired_for_consent",
        OperationEvent::CardAcquiredForConsent,
    ),
    (
        "card_acquired_for_read",
        OperationEvent::CardAcquiredForRead,
    ),
    ("user_denied", OperationEvent::UserDenied),
    ("user_approved", OperationEvent::UserApproved),
    ("travel_approved", OperationEvent::TravelApproved),
    ("travel_progress", OperationEvent::TravelProgress),
    ("travel_chunk_ready", OperationEvent::TravelChunkReady),
    ("travel_expired", OperationEvent::TravelExpired),
    ("travel_chunk_received", OperationEvent::TravelChunkReceived),
    ("waiting_for_card", OperationEvent::WaitingForCard),
    ("card_found", OperationEvent::CardFound),
    ("wrong_pin", OperationEvent::WrongPin),
    ("retry_floor_refused", OperationEvent::RetryFloorRefused),
    ("card_success", OperationEvent::CardSuccess),
    ("card_error", OperationEvent::CardError),
    ("request_expired", OperationEvent::RequestExpired),
    ("session_closed", OperationEvent::SessionClosed),
    ("request_sent", OperationEvent::RequestSent),
    ("progress_received", OperationEvent::ProgressReceived),
    (
        "result_completed_received",
        OperationEvent::ResultCompletedReceived,
    ),
    (
        "result_rejected_received",
        OperationEvent::ResultRejectedReceived,
    ),
    (
        "result_cancelled_received",
        OperationEvent::ResultCancelledReceived,
    ),
];

pub(crate) fn pairing_state(value: &str) -> PairingState {
    PAIRING_STATES
        .iter()
        .find(|(name, _)| *name == value)
        .map(|(_, state)| *state)
        .expect("known pairing state")
}

pub(crate) fn pairing_event(value: &str) -> PairingEvent {
    PAIRING_EVENTS
        .iter()
        .find(|(name, _)| *name == value)
        .map(|(_, event)| *event)
        .expect("known pairing event")
}

pub(crate) fn session_state(value: &str) -> SessionState {
    SESSION_STATES
        .iter()
        .find(|(name, _)| *name == value)
        .map(|(_, state)| *state)
        .expect("known session state")
}

pub(crate) fn session_event(value: &str) -> SessionEvent {
    SESSION_EVENTS
        .iter()
        .find(|(name, _)| *name == value)
        .map(|(_, event)| *event)
        .expect("known session event")
}

pub(crate) fn operation_state(value: &str) -> OperationState {
    OPERATION_STATES
        .iter()
        .find(|(name, _)| *name == value)
        .map(|(_, state)| *state)
        .expect("known operation state")
}

pub(crate) fn operation_event(value: &str) -> OperationEvent {
    OPERATION_EVENTS
        .iter()
        .find(|(name, _)| *name == value)
        .map(|(_, event)| *event)
        .expect("known operation event")
}

#[allow(
    clippy::too_many_lines,
    reason = "the match is the complete formal action name table"
)]
pub(crate) const fn formal_action_name(action: Action) -> &'static str {
    match action {
        Action::GenerateOffer => "generate_offer",
        Action::GeneratePairingCode => "generate_pairing_code",
        Action::AdvertisePairingMode => "advertise_pairing_mode",
        Action::DisplayPairingCode => "display_pairing_code",
        Action::HidePairingCode => "hide_pairing_code",
        Action::DestroyOffer => "destroy_offer",
        Action::ReadOffer => "read_offer",
        Action::BeginCpaceInitiator => "begin_cpace_initiator",
        Action::TryNextCandidate => "try_next_candidate",
        Action::AdmitAttempt => "admit_attempt",
        Action::EndFailedAttempt => "end_failed_attempt",
        Action::AnswerBusy => "answer_busy",
        Action::DeferCandidate => "defer_candidate",
        Action::ShowWrongCode => "show_wrong_code",
        Action::ShowNoneInPairingMode => "show_none_in_pairing_mode",
        Action::ConsumeOffer => "consume_offer",
        Action::DerivePairingSecret => "derive_pairing_secret",
        Action::BeginPairingHandshake => "begin_pairing_handshake",
        Action::DeriveChannelIdentifiers => "derive_channel_identifiers",
        Action::DestroyPairingSecret => "destroy_pairing_secret",
        Action::SendPairingHello => "send_pairing_hello",
        Action::SendPairingConfirm => "send_pairing_confirm",
        Action::SendPairingAbortBestEffort => "send_pairing_abort_best_effort",
        Action::DestroyCandidateKeys => "destroy_candidate_keys",
        Action::CloseCandidate => "close_candidate",
        Action::StorePairRecordAtomically => "store_pair_record_atomically",
        Action::SendPairingStored => "send_pairing_stored",
        Action::MarkRecordConfirmed => "mark_record_confirmed",
        Action::ClosePairingChannel => "close_pairing_channel",
        Action::RevokeUnconfirmedPairRecord => "revoke_unconfirmed_pair_record",
        Action::SendClosePairingRevoked => "send_close_pairing_revoked",
        Action::CloseSession => "close_session",
        Action::DestroyPairKeys => "destroy_pair_keys",
        Action::WithdrawIdentity => "withdraw_identity",
        Action::ShowConnected => "show_connected",
        Action::ShowPairedDisconnected => "show_paired_disconnected",
        Action::ShowForgotten => "show_forgotten",
        Action::ShowPeerForgot => "show_peer_forgot",
        Action::ShowPeerWithdrawn => "show_peer_withdrawn",
        Action::ShowPairingNotStored => "show_pairing_not_stored",
        Action::SendSessionHello => "send_session_hello",
        Action::RecordPeerDisplayName => "record_peer_display_name",
        Action::ClearResidualPairRecord => "clear_residual_pair_record",
        Action::OpenTransport => "open_transport",
        Action::SendSessionPreamble => "send_session_preamble",
        Action::BeginKkInitiator => "begin_kk_initiator",
        Action::BeginKkResponder => "begin_kk_responder",
        Action::DeriveSessionIdentifiers => "derive_session_identifiers",
        Action::SendSessionReady => "send_session_ready",
        Action::SendCardStatus => "send_card_status",
        Action::StartLiveness => "start_liveness",
        Action::SendLivenessPing => "send_liveness_ping",
        Action::RecordPeerCloseReason => "record_peer_close_reason",
        Action::EchoPeerClose => "echo_peer_close",
        Action::SendCloseUserDisconnect => "send_close_user_disconnect",
        Action::SendCloseNormal => "send_close_normal",
        Action::SendCloseProtocolViolation => "send_close_protocol_violation",
        Action::SendCloseServiceWithdrawn => "send_close_service_withdrawn",
        Action::SendCloseCardUnavailable => "send_close_card_unavailable",
        Action::NoteCloseNoticeImpossible => "note_close_notice_impossible",
        Action::ProceedWithoutCloseNotice => "proceed_without_close_notice",
        Action::DestroySessionMaterial => "destroy_session_material",
        Action::DestroyCredentialBuffers => "destroy_credential_buffers",
        Action::ShowDisconnecting => "show_disconnecting",
        Action::ShowConnectionStopped => "show_connection_stopped",
        Action::StartExpiryClock => "start_expiry_clock",
        Action::SendErrorBusy => "send_error_busy",
        Action::SendErrorDuplicateOperation => "send_error_duplicate_operation",
        Action::SendResultUnauthorized => "send_result_unauthorized",
        Action::SendResultUnsupportedParameter => "send_result_unsupported_parameter",
        Action::SendTravelProgress => "send_travel_progress",
        Action::SendTravelChunk => "send_travel_chunk",
        Action::BufferTravelChunk => "buffer_travel_chunk",
        Action::DiscardTravel => "discard_travel",
        Action::SendProgressQueued => "send_progress_queued",
        Action::PresentConsent => "present_consent",
        Action::SendProgressConsentShown => "send_progress_consent_shown",
        Action::DismissConsent => "dismiss_consent",
        Action::ExecuteRead => "execute_read",
        Action::CheckRetryFloor => "check_retry_floor",
        Action::ConsumeCardCommand => "consume_card_command",
        Action::SendProgressWaitingForCard => "send_progress_waiting_for_card",
        Action::SendProgressCardWaitEnded => "send_progress_card_wait_ended",
        Action::PromptPinAgain => "prompt_pin_again",
        Action::SendResultCompleted => "send_result_completed",
        Action::SendResultUserCancelled => "send_result_user_cancelled",
        Action::SendResultRetryFloor => "send_result_retry_floor",
        Action::SendResultCardError => "send_result_card_error",
        Action::SendResultOperationExpired => "send_result_operation_expired",
        Action::ClearOperationCredentials => "clear_operation_credentials",
        Action::ContinueCardExchangeLocally => "continue_card_exchange_locally",
        Action::DiscardAnswer => "discard_answer",
        Action::ReleaseCard => "release_card",
        Action::ShowProgress => "show_progress",
        Action::ReleaseResult => "release_result",
        Action::ReleaseFailure => "release_failure",
        Action::ReportOperationLost => "report_operation_lost",
    }
}
