use refineid_pace::{Can, UnvalidatedCan};
const FIXTURE_CAN: &str = "123456";
fn main() {
    let can = Can::reconstruct(UnvalidatedCan::from_owned_text(FIXTURE_CAN.to_owned()))
        .expect("valid CAN fixture");
    let _ = can.as_bytes();
}
