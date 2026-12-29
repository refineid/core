// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Ordered effects emitted by RAPP state-machine transitions.

/// Effect a transition asks the endpoint to carry out, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Create the offer with a fresh random offer_id and offer_ttl_ms.
    GenerateOffer,
    /// Draw the 6-character pairing code.
    GeneratePairingCode,
    /// Publish the mode=pairing record.
    AdvertisePairingMode,
    /// Show the pairing code on the custodian.
    DisplayPairingCode,
    /// Remove the pairing code from the screen.
    HidePairingCode,
    /// Erase the offer and its pairing code and stop advertising it.
    DestroyOffer,
    /// Obtain the offer over the pairing connection and validate it.
    ReadOffer,
    /// Send CPace step 1 from the typed pairing code.
    BeginCpaceInitiator,
    /// Open a pairing connection to the next endpoint found in pairing mode
    /// and not yet opened for the typed code, or waiting out a busy answer
    /// whose retry-after has passed.
    TryNextCandidate,
    /// Admit the attempt before sending CPace step 2 and arm its deadline.
    AdmitAttempt,
    /// End the failed attempt; the offer stays as it was.
    EndFailedAttempt,
    /// Send pairing-busy with the time until an attempt can be admitted,
    /// and close the connection.
    AnswerBusy,
    /// Keep the endpoint for another opening no sooner than its
    /// retry-after, after the other endpoints waiting.
    DeferCandidate,
    /// Tell the user the pairing code was not accepted, naming no custodian.
    ShowWrongCode,
    /// Tell the user that no custodian in pairing mode was found.
    ShowNoneInPairingMode,
    /// Mark the offer consumed once T_A verified.
    ConsumeOffer,
    /// Derive the PSK for the pairing handshake from the CPace key schedule.
    DerivePairingSecret,
    /// Run Noise_XXpsk3 with the PSK.
    BeginPairingHandshake,
    /// Derive session_id and pair_id from the handshake hash.
    DeriveChannelIdentifiers,
    /// Erase the PSK and the CPace intermediate values.
    DestroyPairingSecret,
    /// Send pairing.hello with the negotiated-parameter echo.
    SendPairingHello,
    /// Grant the requested profiles the offer allows and send pairing.confirm.
    SendPairingConfirm,
    /// Send pairing.abort if the channel is usable.
    SendPairingAbortBestEffort,
    /// Erase unstored static and ephemeral keys.
    DestroyCandidateKeys,
    /// Close the candidate connection.
    CloseCandidate,
    /// Store pair keys, pair_id, grants, grants_hash and the unconfirmed mark in one commit.
    StorePairRecordAtomically,
    /// Send pairing.stored carrying the derived pair_id.
    SendPairingStored,
    /// Rewrite the stored record as confirmed.
    MarkRecordConfirmed,
    /// Close the authenticated pairing channel.
    ClosePairingChannel,
    /// Revoke the stored record the peer never confirmed.
    RevokeUnconfirmedPairRecord,
    /// Send session.close with reason pairing_revoked on the open session.
    SendClosePairingRevoked,
    /// Raise close_requested_by_pairing for the live session.
    CloseSession,
    /// Erase the pairing's record and static private key.
    DestroyPairKeys,
    /// Stop offering the pairing's credentials to local consumers.
    WithdrawIdentity,
    /// Show that the paired peer is connected.
    ShowConnected,
    /// Show that the paired peer is not connected.
    ShowPairedDisconnected,
    /// Show that this endpoint forgot the peer.
    ShowForgotten,
    /// Show that the peer forgot this endpoint.
    ShowPeerForgot,
    /// Show the paired computer as off, not merely disconnected, until the
    /// pairing's next session.
    ShowPeerWithdrawn,
    /// Erase the revoked record.
    ClearResidualPairRecord,
    /// Send session.hello with the requester's current display name as the
    /// session's first message.
    SendSessionHello,
    /// Check the peer's display name as at pairing and, where it differs
    /// from the pair record's, replace the record's name; a failed store
    /// keeps the old name and the session goes on.
    RecordPeerDisplayName,
    /// Tell the user the pairing failed because the record could not be
    /// stored, with the platform's cause.
    ShowPairingNotStored,
    /// Connect to the custodian's advertised endpoint or peripheral.
    OpenTransport,
    /// Send the session routing preamble with a fresh routing tag.
    SendSessionPreamble,
    /// Start the session handshake in the initiator role.
    BeginKkInitiator,
    /// Start the session handshake in the responder role.
    BeginKkResponder,
    /// Derive session_id from the handshake hash.
    DeriveSessionIdentifiers,
    /// Send session.ready with the session-parameter echo.
    SendSessionReady,
    /// Send card.status with presence, reader attachment and the certificate
    /// fingerprint.
    SendCardStatus,
    /// Start the 5-second silence ping and the 30-second silence limit.
    StartLiveness,
    /// Send liveness.ping with a fresh challenge.
    SendLivenessPing,
    /// Keep the received close reason for the user.
    RecordPeerCloseReason,
    /// Answer the received session.close with a session.close carrying the
    /// same reason, the echo that acknowledges it (section 7.1 item 7).
    EchoPeerClose,
    /// Send session.close with reason user_disconnect.
    SendCloseUserDisconnect,
    /// Send session.close with reason normal.
    SendCloseNormal,
    /// Send session.close with reason protocol_violation.
    SendCloseProtocolViolation,
    /// Send session.close with reason service_withdrawn.
    SendCloseServiceWithdrawn,
    /// Send session.close with reason card_unavailable.
    SendCloseCardUnavailable,
    /// Record that no close notice can be sent.
    NoteCloseNoticeImpossible,
    /// Continue closing without further sends.
    ProceedWithoutCloseNotice,
    /// Erase session keys, handshake state and buffers.
    DestroySessionMaterial,
    /// Erase credential buffers tied to the session.
    DestroyCredentialBuffers,
    /// Show that the session is closing.
    ShowDisconnecting,
    /// Show that the session ended.
    ShowConnectionStopped,
    /// Take the deadline on the continuous clock.
    StartExpiryClock,
    /// Send error busy naming the operation.
    SendErrorBusy,
    /// Send error duplicate_operation naming the operation.
    SendErrorDuplicateOperation,
    /// Send operation.result rejected with unauthorized.
    SendResultUnauthorized,
    /// Send operation.result rejected with unsupported_parameter or invalid_lifetime.
    SendResultUnsupportedParameter,
    /// Send operation.progress queued, once.
    SendProgressQueued,
    /// Show the PIN prompt or evaluate travel authorization under §9.4.
    PresentConsent,
    /// Send operation.progress consent_shown at the prompt or automatic travel authorization.
    SendProgressConsentShown,
    /// Remove the consent prompt.
    DismissConsent,
    /// Run the read-only card commands.
    ExecuteRead,
    /// Send fixed-denominator travel progress.
    SendTravelProgress,
    /// Send the next approved image fragment.
    SendTravelChunk,
    /// Buffer the next checked travel fragment without releasing any field.
    BufferTravelChunk,
    /// Discard all unfinished travel data.
    DiscardTravel,
    /// Read the remaining attempts of the PIN the command needs.
    CheckRetryFloor,
    /// Consume the one-shot card command.
    ConsumeCardCommand,
    /// Send operation.progress waiting_for_card.
    SendProgressWaitingForCard,
    /// Send operation.progress card_wait_ended.
    SendProgressCardWaitEnded,
    /// Tell the holder the PIN was wrong, with the attempts left, and prompt again.
    PromptPinAgain,
    /// Send operation.result completed with the response.
    SendResultCompleted,
    /// Send operation.result rejected with user_cancelled.
    SendResultUserCancelled,
    /// Send operation.result rejected with retry_floor.
    SendResultRetryFloor,
    /// Send operation.result rejected with card_error.
    SendResultCardError,
    /// Send operation.result cancelled with operation_expired.
    SendResultOperationExpired,
    /// Zeroize credentials collected for the operation.
    ClearOperationCredentials,
    /// Let the card command finish; never interrupt or repeat it.
    ContinueCardExchangeLocally,
    /// Drop the card's answer; no session carries it.
    DiscardAnswer,
    /// Let the next queued operation take the card.
    ReleaseCard,
    /// Show the operation's progress to the user.
    ShowProgress,
    /// Hand the response to the requesting application.
    ReleaseResult,
    /// Tell the requesting application why the operation ended.
    ReleaseFailure,
    /// Tell the requesting application that the operation ended with its session.
    ReportOperationLost,
}
