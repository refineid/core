// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_rapp::{
    X25519_KEY_SIZE,
    noise::{
        CipherKey, KK_HANDSHAKE_MESSAGE_SIZE, NoiseSymmetricState, ProtocolName, X25519PrivateKey,
    },
};

use super::{
    INITIATOR_EPHEMERAL_FILL, INITIATOR_STATIC_FILL, RESPONDER_EPHEMERAL_FILL,
    RESPONDER_STATIC_FILL, session_prologue_ble,
};

const SNOW_SCRATCH_BUFFER_SIZE: usize = 128;
const SNOW_XX_STATIC_FILL: u8 = 7;
const SNOW_XX_PSK_FILL: u8 = 9;
const NOISE_XX_PSK3_INDEX: u8 = 3;
const NOISE_TAG_SIZE: usize = 16;
const CIPHER_KEY_SIZE: usize = 32;
const CHACHA20_NONCE_SIZE: usize = 12;
const NOISE_NONCE_PREFIX_LEN: usize = 4;

#[test]
fn test_snow_supports_xxpsk3_sha512() {
    let params: Result<snow::params::NoiseParams, _> =
        "Noise_XXpsk3_25519_ChaChaPoly_SHA512".parse();
    assert!(params.is_ok(), "NoiseParams should parse SHA512");
    let builder = refineid_rapp::snow_builder_for_testing(params.expect("valid params"));
    let static_key = [SNOW_XX_STATIC_FILL; X25519_KEY_SIZE];
    let hs = builder
        .local_private_key(&static_key)
        .expect("local key")
        .psk(NOISE_XX_PSK3_INDEX, &[SNOW_XX_PSK_FILL; CIPHER_KEY_SIZE])
        .expect("psk")
        .build_initiator();
    assert!(
        hs.is_ok(),
        "Snow should build Noise_XXpsk3_25519_ChaChaPoly_SHA512: {:?}",
        hs.err()
    );
}

#[test]
fn test_snow_supports_kk_sha512() {
    let params: Result<snow::params::NoiseParams, _> = "Noise_KK_25519_ChaChaPoly_SHA512".parse();
    assert!(params.is_ok(), "NoiseParams should parse KK SHA512");
    let init_builder = refineid_rapp::snow_builder_for_testing(
        params
            .as_ref()
            .expect("NoiseParams should parse KK SHA512")
            .clone(),
    );
    let resp_builder = refineid_rapp::snow_builder_for_testing(
        params
            .as_ref()
            .expect("NoiseParams should parse KK SHA512")
            .clone(),
    );

    let init_keypair = init_builder.generate_keypair().expect("init keypair");
    let resp_keypair = resp_builder.generate_keypair().expect("resp keypair");

    let mut init = init_builder
        .local_private_key(&init_keypair.private)
        .expect("init local priv")
        .remote_public_key(&resp_keypair.public)
        .expect("init remote pub")
        .build_initiator()
        .expect("build init");

    let mut resp = resp_builder
        .local_private_key(&resp_keypair.private)
        .expect("resp local priv")
        .remote_public_key(&init_keypair.public)
        .expect("resp remote pub")
        .build_responder()
        .expect("build resp");

    let mut msg1 = vec![0u8; SNOW_SCRATCH_BUFFER_SIZE];
    let len1 = init.write_message(&[], &mut msg1).expect("init write msg1");
    assert_eq!(len1, KK_HANDSHAKE_MESSAGE_SIZE);

    let mut payload1 = vec![0u8; SNOW_SCRATCH_BUFFER_SIZE];
    let len_p1 = resp
        .read_message(&msg1[..len1], &mut payload1)
        .expect("resp read msg1");
    assert_eq!(len_p1, 0);

    let mut msg2 = vec![0u8; SNOW_SCRATCH_BUFFER_SIZE];
    let len2 = resp.write_message(&[], &mut msg2).expect("resp write msg2");
    assert_eq!(len2, KK_HANDSHAKE_MESSAGE_SIZE);

    let mut payload2 = vec![0u8; SNOW_SCRATCH_BUFFER_SIZE];
    let len_p2 = init
        .read_message(&msg2[..len2], &mut payload2)
        .expect("init read msg2");
    assert_eq!(len_p2, 0);

    assert!(init.is_handshake_finished());
    assert!(resp.is_handshake_finished());

    let mut init_transport = init.into_transport_mode().expect("init transport");
    let mut resp_transport = resp.into_transport_mode().expect("resp transport");

    let mut buf = vec![0u8; SNOW_SCRATCH_BUFFER_SIZE];
    let len = init_transport
        .write_message(b"hello", &mut buf)
        .expect("write transport");
    let mut out = vec![0u8; SNOW_SCRATCH_BUFFER_SIZE];
    let plen = resp_transport
        .read_message(&buf[..len], &mut out)
        .expect("read transport");
    assert_eq!(&out[..plen], b"hello");
}

#[test]
fn test_generate_standard_noise_kk_vector() {
    // Test fixed keys:
    let init_s_priv = X25519PrivateKey::from_bytes([INITIATOR_STATIC_FILL; X25519_KEY_SIZE]);
    let init_s_pub = init_s_priv.public_key();

    let resp_s_priv = X25519PrivateKey::from_bytes([RESPONDER_STATIC_FILL; X25519_KEY_SIZE]);
    let resp_s_pub = resp_s_priv.public_key();

    let init_e_priv = X25519PrivateKey::from_bytes([INITIATOR_EPHEMERAL_FILL; X25519_KEY_SIZE]);
    let init_e_pub = init_e_priv.public_key();

    let resp_e_priv = X25519PrivateKey::from_bytes([RESPONDER_EPHEMERAL_FILL; X25519_KEY_SIZE]);
    let resp_e_pub = resp_e_priv.public_key();

    let prologue = session_prologue_ble();

    // 1. Initialize symmetric state
    let protocol_name = ProtocolName::new("Noise_KK_25519_ChaChaPoly_SHA512");
    let mut init_state = NoiseSymmetricState::new(protocol_name);
    let mut resp_state = NoiseSymmetricState::new(protocol_name);

    assert_eq!(init_state.handshake_hash(), resp_state.handshake_hash());

    // Mix prologue
    init_state.mix_hash(&prologue);
    resp_state.mix_hash(&prologue);

    // Pre-message static keys
    // -> s
    init_state.mix_public_key(&init_s_pub);
    resp_state.mix_public_key(&init_s_pub);
    // <- s
    init_state.mix_public_key(&resp_s_pub);
    resp_state.mix_public_key(&resp_s_pub);

    assert_eq!(init_state.handshake_hash(), resp_state.handshake_hash());

    // Message 1: -> e, es, ss
    // e:
    init_state.mix_public_key(&init_e_pub);
    // es: DH(init_e_priv, resp_s_pub)
    let es_dh = init_e_priv.diffie_hellman(&resp_s_pub).expect("es dh");
    init_state.mix_key(&es_dh);
    // ss: DH(init_s_priv, resp_s_pub)
    let ss_dh = init_s_priv.diffie_hellman(&resp_s_pub).expect("ss dh");
    init_state.mix_key(&ss_dh);
    // encrypt payload ("")
    let msg1_payload = init_state.encrypt_and_hash(&[]).expect("msg1 encrypt");
    assert_eq!(msg1_payload.len(), NOISE_TAG_SIZE);
    let mut msg1_wire = Vec::new();
    msg1_wire.extend_from_slice(init_e_pub.as_bytes());
    msg1_wire.extend_from_slice(&msg1_payload);
    assert_eq!(msg1_wire.len(), KK_HANDSHAKE_MESSAGE_SIZE);

    // Responder reads Message 1
    resp_state.mix_public_key(&init_e_pub);
    let resp_es_dh = resp_s_priv.diffie_hellman(&init_e_pub).expect("resp es dh");
    assert_eq!(es_dh, resp_es_dh);
    resp_state.mix_key(&resp_es_dh);
    let resp_ss_dh = resp_s_priv.diffie_hellman(&init_s_pub).expect("resp ss dh");
    assert_eq!(ss_dh, resp_ss_dh);
    resp_state.mix_key(&resp_ss_dh);
    let decrypted_p1 = resp_state
        .decrypt_and_hash(&msg1_payload)
        .expect("msg1 decrypt");
    assert!(decrypted_p1.is_empty());
    assert_eq!(init_state.handshake_hash(), resp_state.handshake_hash());

    // Message 2: <- e, ee, se
    // e:
    resp_state.mix_public_key(&resp_e_pub);
    // ee: DH(resp_e_priv, init_e_pub)
    let ee_dh = resp_e_priv.diffie_hellman(&init_e_pub).expect("ee dh");
    resp_state.mix_key(&ee_dh);
    // se: DH(resp_e_priv, init_s_pub)
    let se_dh = resp_e_priv.diffie_hellman(&init_s_pub).expect("se dh");
    resp_state.mix_key(&se_dh);
    // encrypt payload ("")
    let msg2_payload = resp_state.encrypt_and_hash(&[]).expect("msg2 encrypt");
    assert_eq!(msg2_payload.len(), NOISE_TAG_SIZE);
    let mut msg2_wire = Vec::new();
    msg2_wire.extend_from_slice(resp_e_pub.as_bytes());
    msg2_wire.extend_from_slice(&msg2_payload);
    assert_eq!(msg2_wire.len(), KK_HANDSHAKE_MESSAGE_SIZE);

    // Initiator reads Message 2
    init_state.mix_public_key(&resp_e_pub);
    let init_ee_dh = init_e_priv.diffie_hellman(&resp_e_pub).expect("init ee dh");
    assert_eq!(ee_dh, init_ee_dh);
    init_state.mix_key(&init_ee_dh);
    let init_se_dh = init_s_priv.diffie_hellman(&resp_e_pub).expect("init se dh");
    assert_eq!(se_dh, init_se_dh);
    init_state.mix_key(&init_se_dh);
    let decrypted_p2 = init_state
        .decrypt_and_hash(&msg2_payload)
        .expect("msg2 decrypt");
    assert!(decrypted_p2.is_empty());
    assert_eq!(init_state.handshake_hash(), resp_state.handshake_hash());

    // Split
    let (init_c1, init_c2) = init_state.split();
    let (resp_c1, resp_c2) = resp_state.split();
    assert_eq!(init_c1, resp_c1);
    assert_eq!(init_c2, resp_c2);

    let final_h = init_state.handshake_hash().to_bytes();
    let session_id = refineid_rapp::derive_session_id(&final_h);

    assert_eq!(
        hex::encode(msg1_wire),
        "7b0d47d93427f8311160781c7c733fd89f88970aef490d8aa0ee19a4cb8a1b14df94b1233e17f3c5672c310712bfab2f"
    );
    assert_eq!(
        hex::encode(msg2_wire),
        "ff2ee45601ec1b67310c7790404585ae697331eee1c1f8cf2419731c1fff3e6b1b589e2259efbe1e1a2b73a201b332fc"
    );
    assert_eq!(
        hex::encode(final_h),
        "63c75b0a9e2c85eeff82cc2ce87ab0cd0c9f38b4a17b8939daad28d33b8c3db4607b76f930b3c13da18dbd72dd6ed2b6ffc7fd400dcb37f096b8a001165d8ea8"
    );
    let expected_c1: [u8; CIPHER_KEY_SIZE] =
        hex::decode("271245e9b5ffc357a6d442e04a376531bd3a0f81d69d7b97eaa132cc81d209ab")
            .expect("valid c1 hex")
            .try_into()
            .expect("32-byte c1");
    let expected_c2: [u8; CIPHER_KEY_SIZE] =
        hex::decode("f3364ea960fcb3b95518b6029e2fbac8d1f259e630fa53beb63cf647e672ca40")
            .expect("valid c2 hex")
            .try_into()
            .expect("32-byte c2");
    assert_eq!(init_c1, CipherKey::from_bytes(expected_c1));
    assert_eq!(init_c2, CipherKey::from_bytes(expected_c2));
    assert_eq!(
        hex::encode(session_id.as_bytes()),
        "6c409ec46516280c062baede297595ce"
    );
}

#[test]
fn test_standard_noise_kk_vector_matches_snow_implementation() {
    use chacha20poly1305::{KeyInit, aead::AeadInOut};

    let p: snow::params::NoiseParams = "Noise_KK_25519_ChaChaPoly_SHA512"
        .parse()
        .expect("parse Noise_KK");

    let prologue = session_prologue_ble();

    let si = [INITIATOR_STATIC_FILL; X25519_KEY_SIZE];
    let sr = [RESPONDER_STATIC_FILL; X25519_KEY_SIZE];
    let ei = [INITIATOR_EPHEMERAL_FILL; X25519_KEY_SIZE];
    let er = [RESPONDER_EPHEMERAL_FILL; X25519_KEY_SIZE];
    let spi = hex::decode("7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13")
        .expect("decode spi");
    let spr = hex::decode("0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20")
        .expect("decode spr");

    let mut init = refineid_rapp::snow_builder_for_testing(p.clone())
        .local_private_key(&si)
        .expect("init priv")
        .remote_public_key(&spr)
        .expect("init pub")
        .fixed_ephemeral_key_for_testing_only(&ei)
        .prologue(&prologue)
        .expect("init prologue")
        .build_initiator()
        .expect("init build");

    let mut resp = refineid_rapp::snow_builder_for_testing(p)
        .local_private_key(&sr)
        .expect("resp priv")
        .remote_public_key(&spi)
        .expect("resp pub")
        .fixed_ephemeral_key_for_testing_only(&er)
        .prologue(&prologue)
        .expect("resp prologue")
        .build_responder()
        .expect("resp build");

    let mut buf = [0u8; SNOW_SCRATCH_BUFFER_SIZE];
    let mut payload = [0u8; SNOW_SCRATCH_BUFFER_SIZE];

    // Message 1
    let len1 = init
        .write_message(&[], &mut buf)
        .expect("snow init write msg1");
    assert_eq!(len1, KK_HANDSHAKE_MESSAGE_SIZE);
    assert_eq!(
        hex::encode(&buf[..len1]),
        "7b0d47d93427f8311160781c7c733fd89f88970aef490d8aa0ee19a4cb8a1b14df94b1233e17f3c5672c310712bfab2f"
    );
    let plen1 = resp
        .read_message(&buf[..len1], &mut payload)
        .expect("snow resp read msg1");
    assert_eq!(plen1, 0);

    // Message 2
    let len2 = resp
        .write_message(&[], &mut buf)
        .expect("snow resp write msg2");
    assert_eq!(len2, KK_HANDSHAKE_MESSAGE_SIZE);
    assert_eq!(
        hex::encode(&buf[..len2]),
        "ff2ee45601ec1b67310c7790404585ae697331eee1c1f8cf2419731c1fff3e6b1b589e2259efbe1e1a2b73a201b332fc"
    );
    let plen2 = init
        .read_message(&buf[..len2], &mut payload)
        .expect("snow init read msg2");
    assert_eq!(plen2, 0);

    // Handshake hash
    let snow_hash = init.get_handshake_hash();
    assert_eq!(
        hex::encode(snow_hash),
        "63c75b0a9e2c85eeff82cc2ce87ab0cd0c9f38b4a17b8939daad28d33b8c3db4607b76f930b3c13da18dbd72dd6ed2b6ffc7fd400dcb37f096b8a001165d8ea8"
    );
    assert_eq!(resp.get_handshake_hash(), snow_hash);

    // Transition snow initiator and responder to transport mode
    let mut snow_init_transport = init.into_transport_mode().expect("init transport");
    let mut transport_msg = [0u8; SNOW_SCRATCH_BUFFER_SIZE];
    let plaintext = b"RAPP-TEST";
    let tlen = snow_init_transport
        .write_message(plaintext, &mut transport_msg)
        .expect("snow transport write");
    assert_eq!(tlen, plaintext.len() + NOISE_TAG_SIZE);

    // Decrypt transport message with our derived c1
    let c1_bytes = hex::decode("271245e9b5ffc357a6d442e04a376531bd3a0f81d69d7b97eaa132cc81d209ab")
        .expect("decode c1");
    let cipher =
        chacha20poly1305::ChaCha20Poly1305::new_from_slice(&c1_bytes).expect("cipher from c1");
    let mut nonce_bytes = [0u8; CHACHA20_NONCE_SIZE];
    nonce_bytes[NOISE_NONCE_PREFIX_LEN..CHACHA20_NONCE_SIZE].copy_from_slice(&0_u64.to_le_bytes());
    let mut ciphertext = transport_msg[..tlen - NOISE_TAG_SIZE].to_vec();
    let tag = chacha20poly1305::Tag::try_from(&transport_msg[tlen - NOISE_TAG_SIZE..tlen])
        .expect("valid tag");
    cipher
        .decrypt_inout_detached(
            (&nonce_bytes).into(),
            &[],
            ciphertext.as_mut_slice().into(),
            &tag,
        )
        .expect("decrypt with derived c1");
    assert_eq!(&ciphertext, plaintext);
}
