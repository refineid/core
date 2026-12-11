use refineid_doc_sign::pin::CardPin;

fn duplicate(pin: &CardPin) -> CardPin {
    pin.clone()
}

fn main() {
    let _ = duplicate;
}
