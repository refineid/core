use refineid_apdu::CardTransport;
use refineid_sign::{P384PrehashInt, SigningKey};

fn misuse<T: CardTransport>(key: SigningKey<'_, T>, prehash: P384PrehashInt) {
    let _ = key.sign_prehashed_sha384_ecdsa(prehash);
}

fn main() {}
