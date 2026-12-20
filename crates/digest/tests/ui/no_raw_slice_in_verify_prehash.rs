use refineid_digest::{EcdsaVerifyPrehash, EmptyPrehash};

fn misuse(raw: &[u8]) -> Result<EcdsaVerifyPrehash<'_>, EmptyPrehash> {
    EcdsaVerifyPrehash::from_unvalidated(raw)
}

fn main() {}
