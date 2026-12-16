// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Session state machine: states, events, and transition table.

use super::{Action, EndpointRole, Guards, Transition, TransitionError, require, require_role};

/// Session component state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// No session instance exists.
    Absent,
    /// The requester connects to the custodian.
    Connecting,
    /// The Noise_KK handshake and the session.ready echo are running.
    Authenticating,
    /// The session carries operations.
    Healthy,
    /// The session is closing.
    Closing,
    /// The session ended.
    Closed,
}

/// Session-machine input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEvent {
    /// The requester dials the custodian.
    Connect,
    /// The custodian received a session routing preamble.
    PreambleReceived,
    /// The requester's connection is up.
    TransportConnected,
    /// The connection was lost or could not be made.
    TransportFailed,
    /// The Noise_KK handshake completed.
    HandshakeComplete,
    /// The requester verified session.ready.
    ReadyVerified,
    /// Input before authentication was invalid.
    CandidateFailure,
    /// An authenticated message violated the protocol.
    AuthenticatedProtocolViolation,
    /// The requester's session.hello arrived with its current display name.
    SessionHelloReceived,
    /// Nothing arrived for the liveness ping interval.
    PeerSilent,
    /// Nothing arrived for the session silence limit.
    SilenceLimitReached,
    /// The local user disconnected.
    UserDisconnect,
    /// The endpoint closes the session in order.
    LocalCloseRequested,
    /// The endpoint withdraws (section 4.5): a custodian's user turned
    /// remote access off, a card in a reader attached to a requester
    /// suspends its remote use, or the user quit the application.
    ServiceWithdrawn,
    /// The custodian can no longer serve any card.
    CardUnavailable,
    /// An authenticated session.close arrived.
    PeerCloseReceived,
    /// A frame failed authenticated decryption or framing.
    SessionIntegrityFailed,
    /// The pairing machine asked the session to close.
    CloseRequestedByPairing,
    /// The close finished or its deadline passed.
    CloseCompleteOrDeadline,
}

impl SessionState {
    /// Apply one transition of the session machine.
    ///
    /// # Errors
    /// [`TransitionError`] on a wrong role, a failed guard, or input with no
    /// transition.
    #[allow(
        clippy::too_many_lines,
        reason = "the match is the session machine's transition table and reads best whole"
    )]
    #[allow(
        clippy::match_same_arms,
        reason = "arms mirror the formal transition table; distinct transitions stay distinct"
    )]
    pub fn transition(
        self,
        role: EndpointRole,
        event: SessionEvent,
        guards: Guards,
    ) -> Result<Transition<Self>, TransitionError> {
        use Action as A;
        use SessionEvent as E;

        let transition = match (self, event) {
            (Self::Absent, E::Connect) => {
                require_role(role, EndpointRole::Requester)?;
                require(guards.initiation_permitted)?;
                Transition {
                    state: Self::Connecting,
                    actions: &[A::OpenTransport],
                }
            }
            (Self::Absent, E::PreambleReceived) => {
                require_role(role, EndpointRole::Proxy)?;
                require(guards.pairing_routed)?;
                Transition {
                    state: Self::Authenticating,
                    actions: &[A::BeginKkResponder],
                }
            }
            (Self::Connecting, E::TransportConnected) => {
                require_role(role, EndpointRole::Requester)?;
                Transition {
                    state: Self::Authenticating,
                    actions: &[A::SendSessionPreamble, A::BeginKkInitiator],
                }
            }
            (Self::Connecting, E::TransportFailed) => {
                require_role(role, EndpointRole::Requester)?;
                Transition {
                    state: Self::Closed,
                    actions: &[A::DestroySessionMaterial, A::ShowConnectionStopped],
                }
            }
            (Self::Authenticating, E::HandshakeComplete) => match role {
                EndpointRole::Proxy => Transition {
                    state: Self::Healthy,
                    actions: &[
                        A::DeriveSessionIdentifiers,
                        A::SendSessionReady,
                        A::SendCardStatus,
                        A::StartLiveness,
                    ],
                },
                EndpointRole::Requester => Transition {
                    state: Self::Authenticating,
                    actions: &[A::DeriveSessionIdentifiers],
                },
            },
            (Self::Authenticating, E::PeerCloseReceived) => {
                require_role(role, EndpointRole::Requester)?;
                Transition {
                    state: Self::Closed,
                    actions: &[
                        A::RecordPeerCloseReason,
                        A::EchoPeerClose,
                        A::DestroySessionMaterial,
                    ],
                }
            }
            (Self::Authenticating, E::ReadyVerified) => {
                require_role(role, EndpointRole::Requester)?;
                require(guards.ready_parameters_match)?;
                Transition {
                    state: Self::Healthy,
                    actions: &[
                        A::RecordPeerDisplayName,
                        A::SendSessionHello,
                        A::StartLiveness,
                        A::ShowConnected,
                    ],
                }
            }
            (Self::Authenticating, E::CandidateFailure) => Transition {
                state: Self::Closed,
                actions: &[A::DestroySessionMaterial, A::CloseCandidate],
            },
            (Self::Authenticating, E::TransportFailed) => Transition {
                state: Self::Closed,
                actions: &[A::DestroySessionMaterial, A::ShowConnectionStopped],
            },
            (Self::Authenticating, E::AuthenticatedProtocolViolation) => Transition {
                state: Self::Closing,
                actions: &[A::SendCloseProtocolViolation, A::ShowDisconnecting],
            },
            (Self::Healthy, E::SessionHelloReceived) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Healthy,
                    actions: &[A::RecordPeerDisplayName],
                }
            }
            (Self::Healthy, E::PeerSilent) => Transition {
                state: Self::Healthy,
                actions: &[A::SendLivenessPing],
            },
            (Self::Healthy, E::SilenceLimitReached) => Transition {
                state: Self::Closing,
                actions: &[A::NoteCloseNoticeImpossible, A::ShowDisconnecting],
            },
            (Self::Healthy, E::UserDisconnect) => Transition {
                state: Self::Closing,
                actions: &[A::SendCloseUserDisconnect, A::ShowDisconnecting],
            },
            (Self::Healthy, E::LocalCloseRequested) => Transition {
                state: Self::Closing,
                actions: &[A::SendCloseNormal, A::ShowDisconnecting],
            },
            (Self::Healthy, E::ServiceWithdrawn) => Transition {
                state: Self::Closing,
                actions: &[A::SendCloseServiceWithdrawn, A::ShowDisconnecting],
            },
            (Self::Connecting | Self::Authenticating, E::ServiceWithdrawn) => {
                require_role(role, EndpointRole::Requester)?;
                Transition {
                    state: Self::Closed,
                    actions: &[
                        A::DestroySessionMaterial,
                        A::CloseCandidate,
                        A::ShowConnectionStopped,
                    ],
                }
            }
            (Self::Healthy, E::CardUnavailable) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Closing,
                    actions: &[A::SendCloseCardUnavailable, A::ShowDisconnecting],
                }
            }
            (Self::Healthy, E::PeerCloseReceived) => Transition {
                state: Self::Closing,
                actions: &[
                    A::RecordPeerCloseReason,
                    A::EchoPeerClose,
                    A::ShowDisconnecting,
                ],
            },
            (Self::Healthy, E::TransportFailed) => Transition {
                state: Self::Closing,
                actions: &[A::NoteCloseNoticeImpossible, A::ShowDisconnecting],
            },
            (Self::Healthy, E::SessionIntegrityFailed) => Transition {
                state: Self::Closing,
                actions: &[A::NoteCloseNoticeImpossible, A::ShowDisconnecting],
            },
            (Self::Healthy, E::AuthenticatedProtocolViolation) => Transition {
                state: Self::Closing,
                actions: &[A::SendCloseProtocolViolation, A::ShowDisconnecting],
            },
            (Self::Healthy, E::CloseRequestedByPairing) => Transition {
                state: Self::Closing,
                actions: &[A::ShowDisconnecting],
            },
            (Self::Connecting, E::CloseRequestedByPairing) => Transition {
                state: Self::Closed,
                actions: &[
                    A::DestroySessionMaterial,
                    A::CloseCandidate,
                    A::ShowConnectionStopped,
                ],
            },
            (Self::Authenticating, E::CloseRequestedByPairing) => Transition {
                state: Self::Closed,
                actions: &[
                    A::DestroySessionMaterial,
                    A::CloseCandidate,
                    A::ShowConnectionStopped,
                ],
            },
            (Self::Closing, E::PeerCloseReceived) => Transition {
                state: Self::Closed,
                actions: &[
                    A::RecordPeerCloseReason,
                    A::DestroySessionMaterial,
                    A::DestroyCredentialBuffers,
                    A::ShowConnectionStopped,
                ],
            },
            (Self::Closing, E::TransportFailed) => Transition {
                state: Self::Closing,
                actions: &[A::ProceedWithoutCloseNotice],
            },
            (Self::Closing, E::CloseCompleteOrDeadline) => Transition {
                state: Self::Closed,
                actions: &[
                    A::DestroySessionMaterial,
                    A::DestroyCredentialBuffers,
                    A::ShowConnectionStopped,
                ],
            },
            _ => return Err(TransitionError::UnexpectedInput),
        };
        Ok(transition)
    }
}
