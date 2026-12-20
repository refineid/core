use refineid_sign::{P384_ORDER_BYTES, P384PrehashInt};

fn misuse(raw: [u8; P384_ORDER_BYTES]) -> P384PrehashInt {
    P384PrehashInt(raw)
}

fn main() {}
