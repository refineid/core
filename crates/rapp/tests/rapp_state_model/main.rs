// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Executable conformance against the normative RAPP state-machine grammar.

#![expect(
    clippy::expect_used,
    reason = "integration test helpers panic on setup failure"
)]

mod properties;
mod tables;

use refineid_rapp::{
    Action, EndpointRole, Guards, IDENTITY_OFFER_GRACE_MS, LIVENESS_PING_AFTER_SILENCE_MS,
    MINIMUM_REMAINING_ATTEMPTS, OFFER_TTL_MS, PAIRING_CANDIDATES_MAX, QUIT_WITHDRAWAL_BOUND_MS,
    REDIAL_WINDOW_MS, SESSION_SILENCE_LIMIT_MS,
};
use serde::Deserialize;
use std::{collections::BTreeMap, fs, path::PathBuf};

use tables::{
    OPERATION_EVENTS, OPERATION_STATES, PAIRING_EVENTS, PAIRING_STATES, SESSION_EVENTS,
    SESSION_STATES, formal_action_name, operation_event, operation_state, pairing_event,
    pairing_state, session_event, session_state,
};

const MODEL_REL_PATH: &str = "../../Documentation/protocols/rapp-state-machine-v26.12.25.yaml";

#[derive(Deserialize)]
pub(crate) struct Model {
    document_version: String,
    constants: Constants,
    pub(crate) guards: BTreeMap<String, String>,
    pub(crate) pairing: Machine,
    pub(crate) session: Machine,
    operation: Machine,
}

/// The model's named numbers that the engine mirrors.
#[derive(Deserialize)]
struct Constants {
    pairing_candidates_max: u64,
    minimum_remaining_attempts: u64,
    offer_ttl_ms: u64,
    liveness_ping_after_silence_ms: u64,
    session_silence_limit_ms: u64,
    identity_offer_grace_ms: u64,
    quit_withdrawal_bound_ms: u64,
    redial_window_ms: u64,
}

#[derive(Deserialize)]
pub(crate) struct Machine {
    initial: String,
    states: Vec<String>,
    pub(crate) transitions: Vec<Rule>,
}

#[derive(Deserialize)]
pub(crate) struct Rule {
    pub(crate) from: OneOrMany,
    pub(crate) event: String,
    role: String,
    guard: Option<String>,
    pub(crate) to: String,
    pub(crate) actions: Vec<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    pub(crate) fn values(&self) -> Box<dyn Iterator<Item = &str> + '_> {
        match self {
            Self::One(value) => Box::new(core::iter::once(value.as_str())),
            Self::Many(values) => Box::new(values.iter().map(String::as_str)),
        }
    }
}

pub(crate) fn model() -> Model {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(MODEL_REL_PATH);
    let raw = fs::read_to_string(path).expect("read normative RAPP state model");
    serde_saphyr::from_str(&raw).expect("normative RAPP state model must parse")
}

pub(crate) const fn all_guards() -> Guards {
    Guards {
        user_initiated: true,
        local_user_action: true,
        transcript_matches: true,
        granted_sets_equal: true,
        initiation_permitted: true,
        pairing_routed: true,
        ready_parameters_match: true,
        untried_pairing_candidate: true,
    }
}

fn roles(rule: &Rule) -> &'static [EndpointRole] {
    match rule.role.as_str() {
        "requester" => Some(&[EndpointRole::Requester][..]),
        "custodian" => Some(&[EndpointRole::Proxy][..]),
        "both" => Some(&[EndpointRole::Requester, EndpointRole::Proxy][..]),
        _ => None,
    }
    .expect("known formal role")
}

fn guard_is_registered(guard: &str) -> bool {
    matches!(
        guard,
        "user_initiated"
            | "local_user_action"
            | "transcript_matches"
            | "granted_sets_equal"
            | "initiation_permitted"
            | "pairing_routed"
            | "ready_parameters_match"
            | "untried_pairing_candidate"
    )
}

#[test]
fn formal_document_version_is_the_reviewed_revision() {
    assert_eq!(model().document_version, "26.12.25");
}

#[test]
fn formal_constants_are_the_engine_constants() {
    let constants = model().constants;
    let pairing_candidates_max =
        u64::try_from(PAIRING_CANDIDATES_MAX).expect("the candidate limit fits in u64");
    assert_eq!(constants.pairing_candidates_max, pairing_candidates_max);
    assert_eq!(
        constants.minimum_remaining_attempts,
        u64::from(MINIMUM_REMAINING_ATTEMPTS)
    );
    assert_eq!(constants.offer_ttl_ms, OFFER_TTL_MS);
    assert_eq!(
        constants.liveness_ping_after_silence_ms,
        LIVENESS_PING_AFTER_SILENCE_MS
    );
    assert_eq!(constants.session_silence_limit_ms, SESSION_SILENCE_LIMIT_MS);
    assert_eq!(constants.identity_offer_grace_ms, IDENTITY_OFFER_GRACE_MS);
    assert_eq!(constants.quit_withdrawal_bound_ms, QUIT_WITHDRAWAL_BOUND_MS);
    assert_eq!(constants.redial_window_ms, REDIAL_WINDOW_MS);
}

#[test]
fn every_formal_transition_is_implemented() {
    let model = model();
    assert_pairing_rules(&model.pairing);
    assert_session_rules(&model.session);
    assert_operation_rules(&model.operation);
}

#[test]
fn rust_defines_no_transition_absent_from_the_formal_model() {
    let model = model();
    assert_no_extra_pairing_transitions(&model.pairing);
    assert_no_extra_session_transitions(&model.session);
    assert_no_extra_operation_transitions(&model.operation);
}

fn assert_pairing_rules(machine: &Machine) {
    assert_eq!(machine.initial, "unpaired");
    assert_eq!(machine.states.len(), PAIRING_STATES.len());
    for rule in &machine.transitions {
        if let Some(guard) = &rule.guard {
            assert!(guard_is_registered(guard), "unknown pairing guard {guard}");
        }
        for from in rule.from.values() {
            for &role in roles(rule) {
                let transition = pairing_state(from)
                    .transition(role, pairing_event(&rule.event), all_guards())
                    .expect("formal pairing rule accepted");
                assert_eq!(transition.state, pairing_state(&rule.to));
                assert_actions(transition.actions, rule, from, role);
            }
        }
    }
}

fn assert_session_rules(machine: &Machine) {
    assert_eq!(machine.initial, "absent");
    assert_eq!(machine.states.len(), SESSION_STATES.len());
    for rule in &machine.transitions {
        if let Some(guard) = &rule.guard {
            assert!(guard_is_registered(guard), "unknown session guard {guard}");
        }
        for from in rule.from.values() {
            for &role in roles(rule) {
                let transition = session_state(from)
                    .transition(role, session_event(&rule.event), all_guards())
                    .expect("formal session rule accepted");
                assert_eq!(transition.state, session_state(&rule.to));
                assert_actions(transition.actions, rule, from, role);
            }
        }
    }
}

fn assert_operation_rules(machine: &Machine) {
    assert_eq!(machine.initial, "none");
    assert_eq!(machine.states.len(), OPERATION_STATES.len());
    for rule in &machine.transitions {
        if let Some(guard) = &rule.guard {
            assert!(
                guard_is_registered(guard),
                "unknown operation guard {guard}"
            );
        }
        for from in rule.from.values() {
            for &role in roles(rule) {
                let transition = operation_state(from)
                    .transition(role, operation_event(&rule.event), all_guards())
                    .expect("formal operation rule accepted");
                assert_eq!(transition.state, operation_state(&rule.to));
                assert_actions(transition.actions, rule, from, role);
            }
        }
    }
}

fn assert_actions(actual: &[Action], rule: &Rule, from: &str, endpoint_role: EndpointRole) {
    let actual = actual
        .iter()
        .copied()
        .map(formal_action_name)
        .collect::<Vec<_>>();
    let expected = rule.actions.iter().map(String::as_str).collect::<Vec<_>>();
    assert_eq!(
        actual, expected,
        "formal action drift: {from} / {} / {endpoint_role:?}",
        rule.event
    );
}

fn assert_no_extra_pairing_transitions(machine: &Machine) {
    for &(state_name, state) in PAIRING_STATES {
        for &(event_name, event) in PAIRING_EVENTS {
            for role in [EndpointRole::Requester, EndpointRole::Proxy] {
                if state.transition(role, event, all_guards()).is_ok() {
                    assert!(
                        has_rule(machine, state_name, event_name, role),
                        "Rust-only pairing transition: {state_name} / {event_name} / {role:?}"
                    );
                }
            }
        }
    }
}

fn assert_no_extra_session_transitions(machine: &Machine) {
    for &(state_name, state) in SESSION_STATES {
        for &(event_name, event) in SESSION_EVENTS {
            for role in [EndpointRole::Requester, EndpointRole::Proxy] {
                if state.transition(role, event, all_guards()).is_ok() {
                    assert!(
                        has_rule(machine, state_name, event_name, role),
                        "Rust-only session transition: {state_name} / {event_name} / {role:?}"
                    );
                }
            }
        }
    }
}

fn assert_no_extra_operation_transitions(machine: &Machine) {
    for &(state_name, state) in OPERATION_STATES {
        for &(event_name, event) in OPERATION_EVENTS {
            for role in [EndpointRole::Requester, EndpointRole::Proxy] {
                if state.transition(role, event, all_guards()).is_ok() {
                    assert!(
                        has_rule(machine, state_name, event_name, role),
                        "Rust-only operation transition: {state_name} / {event_name} / {role:?}"
                    );
                }
            }
        }
    }
}

fn has_rule(machine: &Machine, from: &str, event: &str, role: EndpointRole) -> bool {
    machine.transitions.iter().any(|rule| {
        rule.event == event
            && rule.from.values().any(|value| value == from)
            && roles(rule).contains(&role)
    })
}
