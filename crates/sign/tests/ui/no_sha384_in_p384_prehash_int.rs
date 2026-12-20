use refineid_digest::Sha384;
use refineid_sign::P384PrehashInt;

fn misuse(digest: Sha384) {
    let _ = P384PrehashInt::from_ecdsa_prehash(digest);
}

fn main() {}
