use refineid_apdu::CardTransport;
use refineid_digest::Sha256;
use refineid_sign::SigningKey;

fn misuse<T: CardTransport>(key: SigningKey<'_, T>, digest: Sha256) {
    let _ = key.sign_prehashed_sha384_ecdsa(digest);
}

fn main() {}
