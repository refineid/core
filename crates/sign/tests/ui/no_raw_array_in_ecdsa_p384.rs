use refineid_apdu::CardTransport;
use refineid_digest::SHA384_LEN;
use refineid_sign::SigningKey;

fn misuse<T: CardTransport>(key: SigningKey<'_, T>, raw: [u8; SHA384_LEN]) {
    let _ = key.sign_prehashed_ecdsa_p384(raw);
}

fn main() {}
