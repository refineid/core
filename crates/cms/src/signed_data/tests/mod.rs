// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::{
    Asn1ContentExplicit0, CmsError, CmsHelpers, HashAlgorithm, OwnedSignedData, RevocationInfo,
    RevocationInfoChoice, SignatureScheme, SignedData, SignerIdentifier,
};

pub(super) use crate::oid::{Oid, known};

pub(super) use crate::testkit::{self, CertificateSpec, CmsParts, TestCurve, TestKey};

pub(super) use crate::x509::{Certificate, SpkiDer};

pub(super) use refineid_ber::{
    BerTag, BerTlv, BerTlvIter, Integer, OctetString, Oid as BerOid, Sequence, Set,
};

pub(super) use refineid_digest::{SHA256_LEN, SHA384_LEN, SHA512_LEN};

mod part_1;

mod part_2;

mod part_3;

/// Infallible fixture encoder: test values stay far below the DER
/// length bound, so the encode error cannot occur here.
fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    refineid_ber::tlv(tag, value).expect("fixture tlv encodes")
}

/// The single identifier octet of the typed tag `T` -- fixtures
/// are assembled from the same named `BerTag::TAG` constants the
/// parser trusts. Every tag these fixtures use is in X.690
/// low-tag-number form, so the high byte is always zero.
fn tag_byte<T: BerTag>() -> u8 {
    let [high, low] = <T as BerTag>::TAG.to_be_bytes();
    assert_eq!(high, 0, "fixture tags are single-byte");
    low
}

// ----- Named fixture values (RFC 5652 / ICAO 9303 spec numbers) -----

/// `SignedData.version` INTEGER body: v1 -- RFC 5652 sec.5.1's
/// value when eContentType is id-data and every signerInfo is
/// version 1, the shape `minimal_signed_data` builds.
const SIGNED_DATA_VERSION_V1: [u8; 1] = [1];

/// `SignedData.version` INTEGER body: v3 -- RFC 5652 sec.5.1's
/// value when eContentType is not id-data (as with
/// [`FIXTURE_ECONTENT_TYPE`]).
const SIGNED_DATA_VERSION_V3: [u8; 1] = [3];

/// `2.23.136.1.1.1` -- id-icao-mrtd-security-ldsSecurityObject
/// (ICAO Doc 9303-10), the eContentType the committed CMS
/// fixtures were signed with (`openssl cms -econtent_type`).
const FIXTURE_ECONTENT_TYPE: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.23.136.1.1.1").as_bytes());

/// `SignerInfo.version` INTEGER body: 1, mandated by RFC 5652
/// sec.5.3 for the issuerAndSerialNumber sid choice.
const SIGNER_INFO_VERSION_V1: [u8; 1] = [1];

/// Two signerInfos -- the smallest count the exactly-one-signer
/// rule must reject (RFC 5652 permits many; this crate does not).
const TWO_SIGNER_INFOS: usize = 2;

/// Bytes that are no supported hash-algorithm OID body --
/// `HashAlgorithm::from_oid` must map them to `None`.
const NOT_AN_OID: &[u8] = &[0x01, 0x02, 0x03];

/// Filler bytes with no BER structure at all --
/// `OwnedSignedData` must reject them at construction.
const NOT_CMS_DER: &[u8] = &[0xDE, 0xAD, 0xBE, 0xEF];

// Committed CMS / SPKI fixtures. Generated offline with OpenSSL
// 3.x (refineid-cms never generates keys; the verifier is
// verify-only by design). The signed eContent is a minimal eMRTD
// LDSSecurityObject carrying two DataGroupHash entries (DG1, DG2):
//
//   # lds.der: version 0, SHA-256, DG1 = SHA256("refineid-test-DG1"),
//   #          DG2 = SHA256("refineid-test-DG2")
//   openssl genrsa -out k.pem 2048
//   openssl req -x509 -new -key k.pem -out c.pem -sha256 -subj /CN=...
//   openssl cms -sign -in lds.der -signer c.pem -inkey k.pem \
//       -outform DER -nodetach -binary -md sha256 \
//       -econtent_type 2.23.136.1.1.1 -out cms.der
//   openssl x509 -in c.pem -noout -pubkey | openssl pkey -pubin -outform DER
//
// The EC fixture is the same flow over prime256v1; the -noattr
// fixture drops signedAttrs so the signature is over eContent
// directly (signatureAlgorithm = rsaEncryption).
// RSA-2048/SHA-256 CMS SignedData, signedAttrs present; eContent is the LDSSecurityObject (1549 bytes).
const RSA_CMS_HEX: &str = "\
    3082060906092a864886f70d010702a08205fa308205f6020103310d300b0609\
    60864801650304020130700606678108010101a06604643062020100300d0609\
    6086480165030402010500304e3025020101042040d486fedd456ab92c4d02b2\
    704362570c096df55f421fee53945e70c6831bfd3025020102042072fc7341e3\
    f5f8935e96be104329ea083e88d8f009bcb46a340be9968902c008a082032530\
    82032130820209a00302010202141abbaecfaf492906d7fc069b27857f73ee21\
    0b4b300d06092a864886f70d01010b05003020311e301c06035504030c155265\
    46696e65494420546573742044534320525341301e170d323630363238313532\
    3834385a170d3336303632353135323834385a3020311e301c06035504030c15\
    526546696e6549442054657374204453432052534130820122300d06092a8648\
    86f70d01010105000382010f003082010a0282010100ed28349290c82f3dd487\
    1eff7b2ec12d057a9d2dc9ba566cd8ce23a0b5fc559ce4456738e2b69b57fd56\
    f84d0f6a5ca91f22d36a3a64864c0c3c50f0d96af2a18ecd5a7c1f934c2f3638\
    5264d867982f70487004cd5105d16cd47a7ec61c204a37d947c5d997ebf8e1ef\
    f6581823b15d753123991b308669ec5633214e7d75b35fbbdb937c6782f6e406\
    aed8edca9b5a028297891acad926fecb3adaa806daaf0bf886bb16c667762269\
    c9ecf3f6edd3398d151cbbe8f1b50ba6b4f4365451ad21fbc4804ff2bc406d61\
    db7041239b7bf53c4bfc5724302c2b392530e9b56c57c4d6072528fa2b3f95ed\
    90d6144869d5c5e9f48f74da2b1babed1d9d2bb2ef130203010001a353305130\
    1d0603551d0e04160414e5c676464f2bbed52b1298910619a21cde4f372a301f\
    0603551d23041830168014e5c676464f2bbed52b1298910619a21cde4f372a30\
    0f0603551d130101ff040530030101ff300d06092a864886f70d01010b050003\
    82010100773ea57116db9ed8a192ce9c79faa1f6628b1d948f8d98aebb1a14fe\
    c50c931d89afbf74fd8f7890461231d1c29dfae7b4abfe71e7414a6b09191f69\
    608d940b9735fb3064152349f793ef0acc89a30bdf41383762cba983f0d4248a\
    67867cb7fce688a0a34454a2653648eeedd9b20b03bc73cd19df061cf3e045e1\
    26c3eb25aa529c872134bfa1c4057f3fd4177983ea2a7608d8ea413846d3c9f0\
    c0bb2f304246bbaaeb99c77fb761a711d630dea9dd37b8619a3030b47cdcc948\
    15f4baa7bf471fe4c5371ebe77e7e99d161eb5bf3a16802622899c8a3c07f45c\
    e1f9bded56c3e3b14e9201be3d585573af6a3441c0dbe94378e6fd9a984cbc3d\
    f865f8f1318202453082024102010130383020311e301c06035504030c155265\
    46696e6549442054657374204453432052534102141abbaecfaf492906d7fc06\
    9b27857f73ee210b4b300b0609608648016503040201a081e1301506092a8648\
    86f70d01090331080606678108010101301c06092a864886f70d010905310f17\
    0d3236303632383135323834385a302f06092a864886f70d01090431220420b4\
    f0af7f043f5d2153918add8d1aeee3214894d7d086ddec9332a3a6524989d230\
    7906092a864886f70d01090f316c306a300b060960864801650304012a300b06\
    09608648016503040116300b0609608648016503040102300a06082a864886f7\
    0d0307300e06082a864886f70d030202020080300d06082a864886f70d030202\
    0140300706052b0e030207300d06082a864886f70d0302020128300d06092a86\
    4886f70d010101050004820100515a1e751b91741f1c30ee975c3c7c84b94a2d\
    6b7f44bbd7edacaba05e39f7a116905c4d0c097ca694119542f43b3e9c28e84a\
    c4ded455743185b90122ad8b9e802b2cdf80f6c4f8be4dc9eeefcd72a679688d\
    9a6e0de0c0401d4a71f2b36edb763ab42b7cc8738b52f92a3b2f8f69b318d44e\
    0a53df2a5afead31394a89419a535a3656e0b4dfdbf585d0bceb04fdc258987a\
    afa1d3e2f49273c257dcb638b78c106ed077554742a2450a04a610f0e9104510\
    bec7224c82b5d65442376ff4a746ccd879056ee3347e02ceadf2f89cecc7d2b2\
    6613fd61ac2e60db8d4039844238e15e5e76de70305e2624d429ecf66c193b99\
    dda4b5a213bde6bd9e531be4d8";

// SubjectPublicKeyInfo of the RSA signer that signed RSA_CMS_HEX (294 bytes).
const RSA_SPKI_HEX: &str = "\
    30820122300d06092a864886f70d01010105000382010f003082010a02820101\
    00ed28349290c82f3dd4871eff7b2ec12d057a9d2dc9ba566cd8ce23a0b5fc55\
    9ce4456738e2b69b57fd56f84d0f6a5ca91f22d36a3a64864c0c3c50f0d96af2\
    a18ecd5a7c1f934c2f36385264d867982f70487004cd5105d16cd47a7ec61c20\
    4a37d947c5d997ebf8e1eff6581823b15d753123991b308669ec5633214e7d75\
    b35fbbdb937c6782f6e406aed8edca9b5a028297891acad926fecb3adaa806da\
    af0bf886bb16c667762269c9ecf3f6edd3398d151cbbe8f1b50ba6b4f4365451\
    ad21fbc4804ff2bc406d61db7041239b7bf53c4bfc5724302c2b392530e9b56c\
    57c4d6072528fa2b3f95ed90d6144869d5c5e9f48f74da2b1babed1d9d2bb2ef\
    130203010001";

// RSA CMS with NO signedAttrs (signature over eContent; sig-alg = rsaEncryption) (1321 bytes).
const RSA_CMS_NOATTR_HEX: &str = "\
    3082052506092a864886f70d010702a082051630820512020103310d300b0609\
    60864801650304020130700606678108010101a06604643062020100300d0609\
    6086480165030402010500304e3025020101042040d486fedd456ab92c4d02b2\
    704362570c096df55f421fee53945e70c6831bfd3025020102042072fc7341e3\
    f5f8935e96be104329ea083e88d8f009bcb46a340be9968902c008a082032530\
    82032130820209a00302010202141abbaecfaf492906d7fc069b27857f73ee21\
    0b4b300d06092a864886f70d01010b05003020311e301c06035504030c155265\
    46696e65494420546573742044534320525341301e170d323630363238313532\
    3834385a170d3336303632353135323834385a3020311e301c06035504030c15\
    526546696e6549442054657374204453432052534130820122300d06092a8648\
    86f70d01010105000382010f003082010a0282010100ed28349290c82f3dd487\
    1eff7b2ec12d057a9d2dc9ba566cd8ce23a0b5fc559ce4456738e2b69b57fd56\
    f84d0f6a5ca91f22d36a3a64864c0c3c50f0d96af2a18ecd5a7c1f934c2f3638\
    5264d867982f70487004cd5105d16cd47a7ec61c204a37d947c5d997ebf8e1ef\
    f6581823b15d753123991b308669ec5633214e7d75b35fbbdb937c6782f6e406\
    aed8edca9b5a028297891acad926fecb3adaa806daaf0bf886bb16c667762269\
    c9ecf3f6edd3398d151cbbe8f1b50ba6b4f4365451ad21fbc4804ff2bc406d61\
    db7041239b7bf53c4bfc5724302c2b392530e9b56c57c4d6072528fa2b3f95ed\
    90d6144869d5c5e9f48f74da2b1babed1d9d2bb2ef130203010001a353305130\
    1d0603551d0e04160414e5c676464f2bbed52b1298910619a21cde4f372a301f\
    0603551d23041830168014e5c676464f2bbed52b1298910619a21cde4f372a30\
    0f0603551d130101ff040530030101ff300d06092a864886f70d01010b050003\
    82010100773ea57116db9ed8a192ce9c79faa1f6628b1d948f8d98aebb1a14fe\
    c50c931d89afbf74fd8f7890461231d1c29dfae7b4abfe71e7414a6b09191f69\
    608d940b9735fb3064152349f793ef0acc89a30bdf41383762cba983f0d4248a\
    67867cb7fce688a0a34454a2653648eeedd9b20b03bc73cd19df061cf3e045e1\
    26c3eb25aa529c872134bfa1c4057f3fd4177983ea2a7608d8ea413846d3c9f0\
    c0bb2f304246bbaaeb99c77fb761a711d630dea9dd37b8619a3030b47cdcc948\
    15f4baa7bf471fe4c5371ebe77e7e99d161eb5bf3a16802622899c8a3c07f45c\
    e1f9bded56c3e3b14e9201be3d585573af6a3441c0dbe94378e6fd9a984cbc3d\
    f865f8f1318201613082015d02010130383020311e301c06035504030c155265\
    46696e6549442054657374204453432052534102141abbaecfaf492906d7fc06\
    9b27857f73ee210b4b300b0609608648016503040201300d06092a864886f70d\
    010101050004820100c50f17039d657b9db4409440fb31dd8a533536d531f24a\
    1a178ba3aa68f6b9d244ab90334b17ed5d6f9fbd1447457767aff5df575f7078\
    5b7da4e074b894d38bd031fdb832f3f5b849e56b422f761e5e7d90a09de3c355\
    c07401c30f3b93b847331c58fce3a7fa7d528047c26cd501703890fbf1749366\
    44f0a629bc8f92c5b27387a0c471a143a699b44f26d52599ccdcbc98138021a9\
    f9da851b537d6a3742a9aea9f8c21e2f0f25fce140d06e5cc292e9ba44411877\
    51b757982fb02400debe82f44284afe38acbfa82a73a2a01bf55d6183dc379ab\
    30f8d4431d11aad7c4e093745b3637c5750e23abb9e74b702168c132a927be11\
    822c4f64257fc36736";

// ECDSA P-256/SHA-256 CMS SignedData, signedAttrs present (960 bytes).
const EC_CMS_HEX: &str = "\
    308203bc06092a864886f70d010702a08203ad308203a9020103310d300b0609\
    60864801650304020130700606678108010101a06604643062020100300d0609\
    6086480165030402010500304e3025020101042040d486fedd456ab92c4d02b2\
    704362570c096df55f421fee53945e70c6831bfd3025020102042072fc7341e3\
    f5f8935e96be104329ea083e88d8f009bcb46a340be9968902c008a082019730\
    82019330820139a003020102021471a3c90d57ff365af954e6298b760e8b68a5\
    36c9300a06082a8648ce3d040302301f311d301b06035504030c14526546696e\
    654944205465737420445343204543301e170d3236303632383135323834385a\
    170d3336303632353135323834385a301f311d301b06035504030c1452654669\
    6e6549442054657374204453432045433059301306072a8648ce3d020106082a\
    8648ce3d03010703420004c82edd70fc6c5829254ff642c69c483feca07c0f57\
    d5b5cd4bad59712052f4d553093ef81441b72a492198db93b5d58883510913a7\
    fd0753e78ba5a9c42f9e2fa3533051301d0603551d0e04160414e7c57be92206\
    76dada052580999f3f92c82de40a301f0603551d23041830168014e7c57be922\
    0676dada052580999f3f92c82de40a300f0603551d130101ff040530030101ff\
    300a06082a8648ce3d0403020348003045022100dd757be3366a3347f052e80d\
    b4f4214967d9ec1cf17b2999345e2654da98c48302206ff6106e4bb18565c328\
    d450380776cecb39ad07cc3a1de9065b9807d042374031820186308201820201\
    013037301f311d301b06035504030c14526546696e6549442054657374204453\
    43204543021471a3c90d57ff365af954e6298b760e8b68a536c9300b06096086\
    48016503040201a081e1301506092a864886f70d010903310806066781080101\
    01301c06092a864886f70d010905310f170d3236303632383135323834385a30\
    2f06092a864886f70d01090431220420b4f0af7f043f5d2153918add8d1aeee3\
    214894d7d086ddec9332a3a6524989d2307906092a864886f70d01090f316c30\
    6a300b060960864801650304012a300b0609608648016503040116300b060960\
    8648016503040102300a06082a864886f70d0307300e06082a864886f70d0302\
    02020080300d06082a864886f70d0302020140300706052b0e030207300d0608\
    2a864886f70d0302020128300a06082a8648ce3d040302044730450221009ca7\
    26305b257a65ed479616b39b82d90d80e29ede124348caa561157599805c0220\
    20f1188ac93ef8dcfb94db3fb4e5288d57db45f5ad6cdf857003d68a7b5f903c";

// SubjectPublicKeyInfo of the EC P-256 signer that signed EC_CMS_HEX (91 bytes).
const EC_SPKI_HEX: &str = "\
    3059301306072a8648ce3d020106082a8648ce3d03010703420004c82edd70fc\
    6c5829254ff642c69c483feca07c0f57d5b5cd4bad59712052f4d553093ef814\
    41b72a492198db93b5d58883510913a7fd0753e78ba5a9c42f9e2f";

// A different RSA-2048 SPKI -- proves RSA signature rejection (294 bytes).
const WRONG_RSA_SPKI_HEX: &str = "\
    30820122300d06092a864886f70d01010105000382010f003082010a02820101\
    00abe40664ffc72005ead92adb2cb06e5d5361c97dca0e3cb286de58c3e3af3f\
    401e918d6f55fb529924c1099938a037a0561dc1280ee7f2b25d998441d9dd30\
    cbbd635ebf7232a32cb827d5c9d3f232f3c0deba3249dcbbb0084ddd002a7516\
    7202f6a2f482e63bb335214510bb42b2243303c99ce9b671ec99cf829d1c3f93\
    b063825dc0de0c11cc0da4150509239017019f7880da2b4579b3b0a03a26ea2d\
    1db411a0628aa76e11bb19cdc1a80fb240f7eab5e35bf4bbb78a49da8622f4f5\
    73c371e8e244548ead4eac1ad79a72f43e2fef3d69e4c7742e5e8c084536bdc8\
    639b0b22c847f8294212d1ab4583cdf55e84abbcb9a68ab87353ee6413412ade\
    0d0203010001";

// A different EC P-256 SPKI -- proves ECDSA signature rejection (91 bytes).
const WRONG_EC_SPKI_HEX: &str = "\
    3059301306072a8648ce3d020106082a8648ce3d030107034200042d1a8cbccb\
    a942554de9f257947076b516026918bc8402f49399a1eee633d2410aeee5d913\
    a24df630c8c709e50355160ba0997e872cc2106b1dba79a002ba7a";

// Decode a (possibly whitespace-wrapped) hex fixture.
fn unhex(hex_fixture: &str) -> Vec<u8> {
    let cleaned: String = hex_fixture
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    hex::decode(cleaned).expect("fixture hex decodes")
}

/// The typed key of a fixture SPKI.
fn typed_spki(der: &[u8]) -> SpkiDer<'_> {
    SpkiDer::try_from(der).expect("fixture SPKI parses")
}

/// Minimal structurally valid signerInfo, for parser cardinality
/// and attribute-invariant tests that do not exercise crypto.
fn minimal_signer_info() -> Vec<u8> {
    // sid: empty issuer Name SEQUENCE plus serial INTEGER 1 (any
    // nonempty INTEGER body satisfies the parser).
    let mut sid = tlv(tag_byte::<Sequence>(), b"");
    sid.extend_from_slice(&tlv(tag_byte::<Integer>(), &[1_u8]));
    let mut body = tlv(tag_byte::<Integer>(), &SIGNER_INFO_VERSION_V1);
    body.extend_from_slice(&tlv(tag_byte::<Sequence>(), &sid));
    body.extend_from_slice(&tlv(
        tag_byte::<Sequence>(),
        &tlv(tag_byte::<BerOid>(), known::SHA256.as_bytes()),
    ));
    body.extend_from_slice(&tlv(
        tag_byte::<Sequence>(),
        &tlv(tag_byte::<BerOid>(), known::SHA256_WITH_RSA.as_bytes()),
    ));
    body.extend_from_slice(&tlv(tag_byte::<OctetString>(), b"signature"));
    tlv(tag_byte::<Sequence>(), &body)
}

/// Minimal bare `SignedData` carrying `signer_count` identical
/// `SignerInfo` values.
fn minimal_signed_data(signer_count: usize) -> Vec<u8> {
    let mut encap = tlv(tag_byte::<BerOid>(), known::DATA.as_bytes());
    encap.extend_from_slice(&tlv(
        tag_byte::<Asn1ContentExplicit0>(),
        &tlv(tag_byte::<OctetString>(), b"content"),
    ));
    let mut body = tlv(tag_byte::<Integer>(), &SIGNED_DATA_VERSION_V1);
    body.extend_from_slice(&tlv(
        tag_byte::<Set>(),
        &tlv(
            tag_byte::<Sequence>(),
            &tlv(tag_byte::<BerOid>(), known::SHA256.as_bytes()),
        ),
    ));
    body.extend_from_slice(&tlv(tag_byte::<Sequence>(), &encap));
    let mut signers = Vec::new();
    for _ in 0..signer_count {
        signers.extend_from_slice(&minimal_signer_info());
    }
    body.extend_from_slice(&tlv(tag_byte::<Set>(), &signers));
    tlv(tag_byte::<Sequence>(), &body)
}

/// Encode one CMS Attribute with one already-encoded value.
fn attribute(oid: Oid<'_>, value: &[u8]) -> Vec<u8> {
    let mut body = tlv(tag_byte::<BerOid>(), oid.as_bytes());
    body.extend_from_slice(&tlv(tag_byte::<Set>(), value));
    tlv(tag_byte::<Sequence>(), &body)
}

/// `ContentInfo` fixture bytes.
#[derive(Clone, Copy)]
struct ContentInfoFixture<'a> {
    /// `ContentInfo` DER bytes.
    der: &'a [u8],
}

// Extract the inner SignedData SEQUENCE TLV from a ContentInfo-
// wrapped CMS (so the bare-SEQUENCE wrapper path can be exercised).
fn inner_signed_data_seq(content_info: ContentInfoFixture<'_>) -> Vec<u8> {
    let ci = BerTlv::<Sequence>::parse(content_info.der).expect("ContentInfo SEQUENCE");
    let mut it = BerTlvIter::new(ci.value());
    let _oid = it
        .next()
        .expect("contentType present")
        .expect("contentType TLV");
    let explicit = it
        .next()
        .expect("[0] EXPLICIT present")
        .expect("[0] EXPLICIT TLV");
    explicit.value().to_vec()
}

// ----- Fixtures signed by the test kit -----

/// Content every kit-signed fixture carries.
const KIT_CONTENT: &[u8] = b"document under signature";

/// Content other than [`KIT_CONTENT`].
const OTHER_CONTENT: &[u8] = b"another document";

/// Serial of the kit signer certificate.
const KIT_SERIAL: u8 = 7;

/// First validity day of the kit signer certificate.
const KIT_NOT_BEFORE_DAY: u8 = 1;

/// Last validity day of the kit signer certificate.
const KIT_NOT_AFTER_DAY: u8 = 30;

/// Width of an all-ones P-256 scalar, at or above the curve order.
const P256_SCALAR_LEN: usize = 32;

/// Every bit of a scalar octet set.
const ALL_BITS: u8 = 0xFF;

/// A one-octet INTEGER body with the sign bit set: negative.
const NEGATIVE_INTEGER_BODY: [u8; 1] = [0x80];

/// A two-octet INTEGER body whose leading zero octet is redundant.
const PADDED_INTEGER_BODY: &[u8] = &[0, 1];

/// A key on `curve` and a self-issued certificate for it.
fn kit_signer(curve: TestCurve) -> (TestKey, Vec<u8>) {
    let key = TestKey::derive(curve, b"cms signer");
    let certificate = testkit::certificate(
        &CertificateSpec {
            serial: KIT_SERIAL,
            subject: "CMS Test Signer",
            issuer: "CMS Test Signer",
            not_before: testkit::day(KIT_NOT_BEFORE_DAY),
            not_after: testkit::day(KIT_NOT_AFTER_DAY),
            extensions: Vec::new(),
        },
        &key,
        &key,
    );
    (key, certificate)
}

/// The SPKI of `certificate`.
fn certificate_spki(certificate: &[u8]) -> SpkiDer<'_> {
    Certificate::from_der(certificate)
        .expect("kit certificate parses")
        .spki
}

/// An `AlgorithmIdentifier` for `oid` with `parameters` appended.
fn algorithm(oid: Oid<'_>, parameters: &[u8]) -> Vec<u8> {
    let mut body = tlv(testkit::OBJECT_IDENTIFIER, oid.as_bytes());
    body.extend_from_slice(parameters);
    tlv(testkit::SEQUENCE, &body)
}

/// DER NULL.
fn null() -> Vec<u8> {
    tlv(testkit::NULL, b"")
}

/// An `Ecdsa-Sig-Value` of the given `INTEGER` bodies.
fn ecdsa_value(integers: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for integer in integers {
        body.extend_from_slice(&tlv(testkit::INTEGER, integer));
    }
    tlv(testkit::SEQUENCE, &body)
}

/// A 20-octet salt, the SHA-1 length, ASCII.
// codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test RSA-PSS salt fixture.
const KIT_SHORT_PSS_SALT: &[u8] = b"a twenty-octet salt.";

/// The RSA-PSS salt of the kit signatures, ASCII.
// codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test RSA-PSS salt fixture.
const KIT_PSS_SALT: &[u8; testkit::PSS_SALT_LEN] = b"synthetic RSA-PSS salt, 32 bytes";

/// A serial whose top bit is set, which DER encodes behind a sign
/// octet.
const HIGH_SERIAL: u8 = u8::MAX;
