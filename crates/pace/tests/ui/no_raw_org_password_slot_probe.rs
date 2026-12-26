use refineid_apdu::CardTransport;
use refineid_pace::{CardAccess, probe_organizational_password_status};

/// Organizational PIN 1 reference (FINEID S4-2 v4.0 section 4.2).
const RAW_PIN1_REF: u8 = 0x03;

fn reject_raw_slot<T: CardTransport>(transport: &mut T, card_access: &CardAccess) {
    let _ = probe_organizational_password_status(transport, card_access, RAW_PIN1_REF);
}

fn main() {}
