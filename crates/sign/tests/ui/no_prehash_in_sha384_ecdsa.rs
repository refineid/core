use refineid_apdu::CardTransport;
use refineid_digest::EcdsaPrehash;
use refineid_sign::SigningKey;

fn misuse<T: CardTransport>(key: SigningKey<'_, T>, prehash: EcdsaPrehash<'_>) {
    let _ = key.sign_prehashed_sha384_ecdsa(prehash);
}

fn main() {}
