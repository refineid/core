use refineid_auth::{Pin1, UnvalidatedSecret};
const FIXTURE_PIN1: &[u8] = b"1234";
fn main() {
    let pin = Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(FIXTURE_PIN1.to_vec()))
        .expect("valid PIN1 fixture");
    let _ = pin.as_bytes();
}
