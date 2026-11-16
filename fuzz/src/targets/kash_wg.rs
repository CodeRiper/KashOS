use kash_wg::{
    x25519_public, InitiatorHandshake, ResponderHandshake, Session, WgError, WG_TYPE1_LEN,
    WG_TYPE2_LEN,
};
use std::sync::OnceLock;

static BASE_INIT_HS: OnceLock<InitiatorHandshake> = OnceLock::new();

fn get_base_init_hs() -> &'static InitiatorHandshake {
    BASE_INIT_HS.get_or_init(|| {
        let init_priv = [0x11u8; 32];
        let init_eph = [0x22u8; 32];
        let resp_priv = [0x33u8; 32];
        let resp_pub = x25519_public(&resp_priv);
        let tai = [0x40, 0, 0, 0, 0x67, 0x89, 0xAB, 0xCD, 0, 0, 0, 1];
        let mut type1 = [0u8; WG_TYPE1_LEN];
        InitiatorHandshake::initiate(
            &init_priv,
            &init_eph,
            &resp_pub,
            0x0102_0304,
            &tai,
            &mut type1,
        )
        .expect("init ok")
    })
}

pub fn test_one_input(data: &[u8]) -> Result<(), ()> {
    if data.len() < 16 {
        return Err(());
    }

    let local_static_priv = [0x33u8; 32];
    let eph_priv = [0x77u8; 32];
    let psk = [0x33u8; 32];

    let mut any_valid = false;

    // Test 1: ResponderHandshake::accept on hostile Type 1 Initiation
    let mut out_type2 = [0u8; WG_TYPE2_LEN];
    match ResponderHandshake::accept(
        &local_static_priv,
        None,
        &eph_priv,
        &psk,
        1,
        data,
        &mut out_type2,
    ) {
        Ok((_session, _pub, _tai64n)) => {
            any_valid = true;
        }
        Err(e) => match e {
            WgError::BadLength
            | WgError::BadMessageType
            | WgError::BadMac
            | WgError::AuthFailed
            | WgError::WeakKey
            | WgError::IndexMismatch
            | WgError::ReplayRejected
            | WgError::PeerMismatch
            | WgError::BufferTooSmall => {}
        },
    }

    // Test 2: InitiatorHandshake::finish on hostile Type 2 Response using cached base handshake
    let init_hs = get_base_init_hs().clone();
    if init_hs.finish(&[0x11u8; 32], &psk, data).is_ok() {
        any_valid = true;
    }

    // Test 3: Session::decrypt_packet on hostile Type 4 Transport packet
    let mut resp_sess = Session::new_test_session(0x0102_0304, 0x0A0B_0C0D);
    let mut pt_buf = vec![0u8; data.len() + 32];
    if resp_sess.decrypt_packet(data, &mut pt_buf).is_ok() {
        any_valid = true;
    }

    if any_valid {
        Ok(())
    } else {
        Err(())
    }
}
