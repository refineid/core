// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use refineid_apdu::PinRetries;

pub(super) use refineid_auth::PinStatus;

pub(super) use super::{
    FUNCTION_LIST, KeyGate, c_get_info, c_sign, describe_template, padded_field, token_info_value,
    user_pin_status_flags,
};

pub(super) use crate::ck::{
    CKA_ID, CKF_USER_PIN_COUNT_LOW, CKF_USER_PIN_FINAL_TRY, CKF_USER_PIN_LOCKED, CKR_OK, CkBytePtr,
    CkInfo, CkRv, CkSessionHandle, CkUlong, CkUlongPtr, CkUtf8Char, CkVersion,
};

mod authentication;
mod issuers;
mod part_1;
mod pin_change;
mod pss;

mod part_2;

mod part_3;

/// Serialises the tests that install a [`ModuleState`] as the
/// process-global module.
static MODULE_TESTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The process-global module, installed for one test and cleared
/// when the test ends.
struct InstalledModule {
    _turn: std::sync::MutexGuard<'static, ()>,
}

impl Drop for InstalledModule {
    fn drop(&mut self) {
        if let Ok(mut module) = crate::state::MODULE.lock() {
            *module = None;
        }
    }
}

/// Installs `state` as the process-global module, with the test
/// phone as the process's source offering nothing and the wake gate
/// open.
fn installed_module(state: crate::state::ModuleState) -> InstalledModule {
    let turn = MODULE_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    install_test_phone();
    script_phone(PhoneScript::default());
    crate::remote::reset_wake_gate_for_test();
    *crate::state::MODULE.lock().expect("module lock") = Some(state);
    InstalledModule { _turn: turn }
}

/// The signature every request to the test source is answered
/// with.
const PHONE_SIGNATURE_BYTE: u8 = 7;

/// Requests the test phone has been handed in this process.
static PHONE_REQUESTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How the test phone answers a reading.
#[derive(Default)]
struct PhoneScript {
    /// What it offers while it raises nothing.
    offer: Option<crate::remote::RemoteOffer>,
    /// When a reading may wait: how long into the wait a session
    /// confirms the card, and the offer that then stands. `None` is
    /// a phone out of reach, which holds every wait to its end.
    answer: Option<(core::time::Duration, crate::remote::RemoteOffer)>,
    /// The wait each reading was granted, in order.
    waits: Vec<core::time::Duration>,
    /// Whether the test phone reports requiring OS threads.
    requires_os_threads: bool,
    /// Count of `reset_after_fork` notifications observed.
    fork_resets: usize,
    /// Whether `offered` should trigger a panic to test FFI panic catching.
    panic_on_read: bool,
    /// Simulate a change between receiving a request and returning its answer.
    on_sign: Option<fn()>,
}

/// The test phone's script, shared by every module test in turn.
static PHONE_SCRIPT: std::sync::Mutex<Option<PhoneScript>> = std::sync::Mutex::new(None);

fn script_phone(script: PhoneScript) {
    *PHONE_SCRIPT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(script);
}

/// The waits the test phone was granted since it was scripted.
fn phone_waits() -> Vec<core::time::Duration> {
    PHONE_SCRIPT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .map(|script| script.waits.clone())
        .unwrap_or_default()
}

/// A phone that offers as [`PHONE_SCRIPT`] says, honours the wait
/// it is given as a source must, and answers every signature
/// request with a signature, counting them in [`PHONE_REQUESTS`].
struct TestPhone;

impl crate::remote::RemoteTokenSource for TestPhone {
    fn offered(&self, wait: core::time::Duration) -> Option<crate::remote::RemoteOffer> {
        let (should_panic, offer, hold) = {
            let mut guard = PHONE_SCRIPT
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let script = guard.get_or_insert_with(PhoneScript::default);
            script.waits.push(wait);
            if script.panic_on_read {
                (true, None, core::time::Duration::ZERO)
            } else {
                let tokenless = script
                    .offer
                    .as_ref()
                    .is_none_or(|offer| offer.certificate().is_none());
                if wait.is_zero() || !tokenless {
                    (false, script.offer.clone(), core::time::Duration::ZERO)
                } else {
                    match script.answer.take() {
                        Some((after, raised)) if after <= wait => {
                            script.offer = Some(raised);
                            (false, script.offer.clone(), after)
                        }
                        unanswered => {
                            script.answer = unanswered;
                            (false, script.offer.clone(), wait)
                        }
                    }
                }
            }
        };
        assert!(!should_panic, "simulated panic inside remote token source");
        std::thread::sleep(hold);
        offer
    }

    fn sign(
        &self,
        _pair_id: &crate::slot_kind::RemoteSlotId,
        request: &refineid_remote::SignatureRequest,
        _context: &refineid_remote::DisplayText,
        _deadline: core::time::Duration,
    ) -> Result<Vec<u8>, crate::remote::RemoteSignError> {
        PHONE_REQUESTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let change = PHONE_SCRIPT
            .lock()
            .expect("script")
            .as_mut()
            .and_then(|script| script.on_sign.take());
        if let Some(change) = change {
            change();
        }
        if request.scheme() == refineid_remote::SignatureScheme::RsaPssSha256 {
            assert_eq!(request.digest(), pss::fixture_digest().as_bytes());
            return Ok(pss::pss_signature());
        }
        Ok(vec![
            PHONE_SIGNATURE_BYTE;
            crate::sign::ECDSA_P384_SIGNATURE_BYTES
        ])
    }

    fn stop(&self) {}

    fn requires_os_threads(&self) -> bool {
        PHONE_SCRIPT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(|script| script.requires_os_threads)
    }

    fn reset_after_fork(&self) {
        let mut guard = PHONE_SCRIPT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(script) = guard.as_mut() {
            script.fork_resets = script.fork_resets.saturating_add(1);
        }
    }
}

/// Install the test phone as the process's source, once.
fn install_test_phone() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        crate::remote::install_remote_source(Box::new(TestPhone))
            .expect("the first source installed in this process");
    });
}

fn phone_requests() -> usize {
    PHONE_REQUESTS.load(std::sync::atomic::Ordering::SeqCst)
}

/// The pairing the module tests' phone serves.
fn test_pair_id() -> crate::slot_kind::RemoteSlotId {
    crate::slot_kind::RemoteSlotId::parse(&"a5".repeat(crate::slot_kind::PAIR_ID_SIZE))
        .expect("valid pair id")
}

/// The test phone's offer for [`test_pair_id`], with `certificate`
/// confirmed on a session or with none.
fn phone_offer(certificate: Option<&[u8]>) -> crate::remote::RemoteOffer {
    crate::remote::RemoteOffer::new(
        test_pair_id(),
        "Alpha Phone".to_owned(),
        refineid_remote::DisplayText::new("alpha-desk".to_owned()).expect("bounded text"),
        certificate.map(|der| {
            crate::remote::SessionCertificate::new(der).expect("valid test certificate")
        }),
    )
}

/// A P-384 certificate as a phone's session would confirm it.
fn phone_cert_der() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/test-certs/fineid-intermediate-01-citizen-g4e.der"
    ))
    .expect("read test certificate fixture")
}

/// How long into a wait the test phone's session confirms the
/// card: well inside [`crate::remote::REMOTE_WAKE_WAIT`].
const PHONE_ANSWERS_AFTER: core::time::Duration = core::time::Duration::from_millis(100);

/// What the scheduler may add to a call beyond the waits it was
/// granted.
const SCHEDULING_SLACK: core::time::Duration = core::time::Duration::from_millis(500);

/// The waits the test phone was granted that were not zero.
fn granted_waits() -> Vec<core::time::Duration> {
    phone_waits()
        .into_iter()
        .filter(|wait| !wait.is_zero())
        .collect()
}

/// `C_GetSlotInfo` on the phone's slot, as NSS's presence check
/// makes it: whether the token is present, and how long the call
/// took.
fn phone_slot_present(slot_id: crate::ck::CkSlotId) -> (bool, core::time::Duration) {
    use crate::ck::{CKF_TOKEN_PRESENT, CkSlotInfo};
    let started = std::time::Instant::now();
    let mut info: CkSlotInfo = unsafe { core::mem::zeroed() };
    assert_eq!(
        unsafe { super::c_get_slot_info(slot_id, &mut info) },
        CKR_OK
    );
    (info.flags & CKF_TOKEN_PRESENT != 0, started.elapsed())
}

fn ulong_of(value: usize) -> CkUlong {
    CkUlong::try_from(value).expect("a length fits CK_ULONG")
}
