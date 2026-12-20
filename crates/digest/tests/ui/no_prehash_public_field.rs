use refineid_digest::EcdsaPrehash;

fn misuse() -> EcdsaPrehash<'static> {
    EcdsaPrehash(&[])
}

fn main() {}
