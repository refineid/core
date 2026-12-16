use refineid_auth::{Pin2, UnvalidatedSecret};
const FIXTURE_PIN2: &[u8] = b"123456";
fn main() {
    let pin = Pin2::reconstruct(UnvalidatedSecret::from_owned_bytes(FIXTURE_PIN2.to_vec()))
        .expect("valid PIN2 fixture");
    let _ = pin.as_bytes();
}
