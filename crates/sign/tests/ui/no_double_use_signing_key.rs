use refineid_apdu::CardTransport;
use refineid_digest::Sha384;
use refineid_sign::SigningKey;

fn misuse<T: CardTransport>(key: SigningKey<'_, T>, digest: Sha384) {
    let _ = key.sign_prehashed_sha384_ecdsa(digest);
    let _ = key.sign_prehashed_sha384_ecdsa(digest);
}

fn main() {}
