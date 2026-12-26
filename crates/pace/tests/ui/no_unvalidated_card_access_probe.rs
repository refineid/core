use refineid_apdu::CardTransport;
use refineid_pace::{
    OrganizationalPasswordSlot, UnvalidatedCardAccess, classify_contactless_card,
    probe_organizational_password_status,
};

fn reject_unvalidated_access<T: CardTransport>(
    transport: &mut T,
    raw_access: &UnvalidatedCardAccess,
) {
    let _ = classify_contactless_card(transport, raw_access);
    let _ = probe_organizational_password_status(
        transport,
        raw_access,
        OrganizationalPasswordSlot::Pin1,
    );
}

fn main() {}
