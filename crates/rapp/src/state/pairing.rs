// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Pairing state machine: states, events, and transition table.

use super::{Action, EndpointRole, Guards, Transition, TransitionError, require, require_role};

/// Pairing component state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingState {
    /// No pairing exists.
    Unpaired,
    /// The custodian shows the pairing code and accepts attempts.
    Offering,
    /// A CPace attempt is running.
    Exchanging,
    /// The Noise_XXpsk3 pairing handshake is running.
    Handshaking,
    /// The endpoints exchange pairing.hello and pairing.confirm.
    Confirming,
    /// The record is stored and awaits the peer's pairing.stored.
    StorageConfirming,
    /// The pairing is active and no session is healthy.
    PairedDisconnected,
    /// The pairing is active and a session is healthy.
    PairedConnected,
    /// The record is revoked and its key destroyed.
    Revoked,
}

/// Pairing-machine input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingEvent {
    /// The holder starts a pairing on the custodian.
    StartPairing,
    /// The offer lived out its lifetime or was cancelled.
    OfferExpiredOrCancelled,
    /// A requester began a CPace attempt.
    AttemptStarted,
    /// The user typed the pairing code on the requester.
    CodeEntered,
    /// A CPace attempt failed to confirm the key. On the requester: the
    /// endpoint opened did not take the code, because its custodian refused
    /// it or it served no offer the requester could try.
    AttemptFailed,
    /// A pairing connection the custodian cannot admit: an attempt is
    /// active, or the 500 ms spacing has not passed.
    AttemptRefused,
    /// The endpoint the requester opened answered `pairing-busy`.
    CandidateBusy,
    /// Every custodian the requester tried refused the code, or answered
    /// busy at the connection limit, and no endpoint is left to open.
    LastCandidateFailed,
    /// No endpoint served an offer the requester could try, and its search
    /// ended.
    NoCustodianTried,
    /// Remote use stopped being available during the requester's search: a
    /// card in a reader attached to it, or the holder turned remote use off.
    /// The search ends; the code entry is offered again once remote use
    /// resumes.
    SearchInterrupted,
    /// Both CPace confirmation tags verified.
    KeyConfirmed,
    /// The pairing handshake completed.
    HandshakeAuthenticated,
    /// The pairing handshake failed.
    HandshakeFailed,
    /// The custodian verified pairing.hello against its offer.
    HelloVerified,
    /// Both pairing.confirm messages arrived.
    BothConfirmed,
    /// The pairing was aborted, denied, or missed its deadline.
    DeniedAbortedOrTimedOut,
    /// Both pairing.confirm messages arrived and the atomic store of the
    /// pair record failed: nothing is stored and no pairing.stored is sent.
    PairRecordStoreFailed,
    /// The peer's pairing.stored arrived.
    PeerStorageConfirmed,
    /// A session of the pairing became healthy.
    SessionHealthy,
    /// The session closed.
    SessionClosed,
    /// The local user forgot the pairing; on a requester, by turning remote
    /// use off or by pairing another phone, which forgets the one pairing it
    /// holds. With a session open, sends a best-effort `pairing_revoked` close
    /// and destroys the record and keys immediately; with no session open,
    /// destroys the record and keys immediately.
    ForgetPairing,
    /// A session.close with reason pairing_revoked arrived.
    PeerRevocationNotice,
    /// The requester closed the session with reason service_withdrawn: the
    /// computer withdrew (section 4.5 item 9).
    PeerWithdrawalNotice,
}

impl PairingState {
    /// Apply one transition of the pairing machine.
    ///
    /// # Errors
    /// [`TransitionError`] on a wrong role, a failed guard, or input with no
    /// transition.
    #[allow(
        clippy::too_many_lines,
        reason = "the match is the pairing machine's transition table and reads best whole"
    )]
    #[allow(
        clippy::match_same_arms,
        reason = "arms mirror the formal transition table; distinct transitions stay distinct"
    )]
    pub fn transition(
        self,
        role: EndpointRole,
        event: PairingEvent,
        guards: Guards,
    ) -> Result<Transition<Self>, TransitionError> {
        use Action as A;
        use PairingEvent as E;

        let transition = match (self, event) {
            (Self::Unpaired, E::StartPairing) => {
                require_role(role, EndpointRole::Proxy)?;
                require(guards.user_initiated)?;
                Transition {
                    state: Self::Offering,
                    actions: &[
                        A::GenerateOffer,
                        A::GeneratePairingCode,
                        A::AdvertisePairingMode,
                        A::DisplayPairingCode,
                    ],
                }
            }
            (Self::Offering, E::OfferExpiredOrCancelled) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Unpaired,
                    actions: &[A::DestroyOffer, A::HidePairingCode],
                }
            }
            (Self::Offering, E::AttemptStarted) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Exchanging,
                    actions: &[A::AdmitAttempt],
                }
            }
            (Self::Unpaired, E::CodeEntered) => {
                require_role(role, EndpointRole::Requester)?;
                require(guards.user_initiated)?;
                Transition {
                    state: Self::Exchanging,
                    actions: &[A::ReadOffer, A::BeginCpaceInitiator],
                }
            }
            (Self::Exchanging, E::AttemptFailed) => match role {
                EndpointRole::Proxy => Transition {
                    state: Self::Offering,
                    actions: &[A::EndFailedAttempt],
                },
                EndpointRole::Requester => {
                    require(guards.untried_pairing_candidate)?;
                    Transition {
                        state: Self::Exchanging,
                        actions: &[
                            A::CloseCandidate,
                            A::TryNextCandidate,
                            A::ReadOffer,
                            A::BeginCpaceInitiator,
                        ],
                    }
                }
            },
            (Self::Offering | Self::Exchanging, E::AttemptRefused) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: self,
                    actions: &[A::AnswerBusy],
                }
            }
            (Self::Exchanging, E::CandidateBusy) => {
                require_role(role, EndpointRole::Requester)?;
                require(guards.untried_pairing_candidate)?;
                Transition {
                    state: Self::Exchanging,
                    actions: &[
                        A::CloseCandidate,
                        A::DeferCandidate,
                        A::TryNextCandidate,
                        A::ReadOffer,
                        A::BeginCpaceInitiator,
                    ],
                }
            }
            (Self::Exchanging, E::LastCandidateFailed) => {
                require_role(role, EndpointRole::Requester)?;
                Transition {
                    state: Self::Unpaired,
                    actions: &[A::CloseCandidate, A::ShowWrongCode],
                }
            }
            (Self::Exchanging, E::NoCustodianTried) => {
                require_role(role, EndpointRole::Requester)?;
                Transition {
                    state: Self::Unpaired,
                    actions: &[A::CloseCandidate, A::ShowNoneInPairingMode],
                }
            }
            (Self::Exchanging, E::SearchInterrupted) => {
                require_role(role, EndpointRole::Requester)?;
                Transition {
                    state: Self::Unpaired,
                    actions: &[A::CloseCandidate],
                }
            }
            (Self::Exchanging, E::OfferExpiredOrCancelled) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Unpaired,
                    actions: &[A::DestroyOffer, A::HidePairingCode, A::CloseCandidate],
                }
            }
            (Self::Exchanging, E::KeyConfirmed) => match role {
                EndpointRole::Proxy => Transition {
                    state: Self::Handshaking,
                    actions: &[
                        A::ConsumeOffer,
                        A::HidePairingCode,
                        A::DerivePairingSecret,
                        A::BeginPairingHandshake,
                    ],
                },
                EndpointRole::Requester => Transition {
                    state: Self::Handshaking,
                    actions: &[A::DerivePairingSecret, A::BeginPairingHandshake],
                },
            },
            (Self::Handshaking, E::HandshakeAuthenticated) => match role {
                EndpointRole::Requester => {
                    require(guards.transcript_matches)?;
                    Transition {
                        state: Self::Confirming,
                        actions: &[
                            A::DeriveChannelIdentifiers,
                            A::DestroyPairingSecret,
                            A::SendPairingHello,
                        ],
                    }
                }
                EndpointRole::Proxy => {
                    require(guards.transcript_matches)?;
                    Transition {
                        state: Self::Confirming,
                        actions: &[A::DeriveChannelIdentifiers, A::DestroyPairingSecret],
                    }
                }
            },
            (Self::Handshaking, E::HandshakeFailed) => Transition {
                state: Self::Unpaired,
                actions: &[
                    A::DestroyPairingSecret,
                    A::DestroyCandidateKeys,
                    A::CloseCandidate,
                ],
            },
            (Self::Confirming, E::HelloVerified) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Confirming,
                    actions: &[A::SendPairingConfirm],
                }
            }
            (Self::Confirming, E::BothConfirmed) => {
                require(guards.granted_sets_equal)?;
                Transition {
                    state: Self::StorageConfirming,
                    actions: &[A::StorePairRecordAtomically, A::SendPairingStored],
                }
            }
            (Self::Confirming, E::DeniedAbortedOrTimedOut) => Transition {
                state: Self::Unpaired,
                actions: &[
                    A::SendPairingAbortBestEffort,
                    A::DestroyCandidateKeys,
                    A::CloseCandidate,
                ],
            },
            (Self::Confirming, E::PairRecordStoreFailed) => Transition {
                state: Self::Unpaired,
                actions: &[
                    A::SendPairingAbortBestEffort,
                    A::DestroyCandidateKeys,
                    A::CloseCandidate,
                    A::ShowPairingNotStored,
                ],
            },
            (Self::StorageConfirming, E::PeerStorageConfirmed) => Transition {
                state: Self::PairedDisconnected,
                actions: &[A::MarkRecordConfirmed, A::ClosePairingChannel],
            },
            (Self::StorageConfirming, E::DeniedAbortedOrTimedOut) => Transition {
                state: Self::Unpaired,
                actions: &[
                    A::RevokeUnconfirmedPairRecord,
                    A::DestroyPairKeys,
                    A::CloseCandidate,
                ],
            },
            (Self::PairedDisconnected, E::SessionHealthy) => Transition {
                state: Self::PairedConnected,
                actions: &[A::ShowConnected],
            },
            (Self::PairedConnected, E::SessionClosed) => Transition {
                state: Self::PairedDisconnected,
                actions: &[A::ShowPairedDisconnected],
            },
            (Self::PairedConnected, E::PeerWithdrawalNotice) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::PairedDisconnected,
                    actions: &[A::ShowPeerWithdrawn],
                }
            }
            (Self::PairedConnected, E::ForgetPairing) => {
                require(guards.local_user_action)?;
                Transition {
                    state: Self::Revoked,
                    actions: &[
                        A::SendClosePairingRevoked,
                        A::CloseSession,
                        A::DestroyPairKeys,
                        A::WithdrawIdentity,
                        A::ShowForgotten,
                    ],
                }
            }
            (Self::PairedDisconnected, E::ForgetPairing) => {
                require(guards.local_user_action)?;
                Transition {
                    state: Self::Revoked,
                    actions: &[A::DestroyPairKeys, A::WithdrawIdentity, A::ShowForgotten],
                }
            }
            (Self::PairedDisconnected, E::PeerRevocationNotice) => Transition {
                state: Self::Revoked,
                actions: &[
                    A::CloseSession,
                    A::DestroyPairKeys,
                    A::WithdrawIdentity,
                    A::ShowPeerForgot,
                ],
            },
            (Self::PairedConnected, E::PeerRevocationNotice) => Transition {
                state: Self::Revoked,
                actions: &[
                    A::CloseSession,
                    A::DestroyPairKeys,
                    A::WithdrawIdentity,
                    A::ShowPeerForgot,
                ],
            },
            (Self::Revoked, E::ForgetPairing) => {
                require(guards.local_user_action)?;
                Transition {
                    state: Self::Unpaired,
                    actions: &[A::ClearResidualPairRecord],
                }
            }
            _ => return Err(TransitionError::UnexpectedInput),
        };
        Ok(transition)
    }
}
