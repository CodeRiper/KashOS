use kash_app_abi::{
    decode_app_msg, decode_input_slot, encode_app_msg, validate_surface_header, AppMsg,
    AppPermTag,
};
use kash_kapp::{parse_manifest_json, verify_kapp_bundle, KAPP_ROOT_PUBKEY};

pub fn test_one_input(data: &[u8]) -> Result<(), ()> {
    let _ = decode_app_msg(data);
    let _ = validate_surface_header(data);
    let _ = decode_input_slot(data);
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = parse_manifest_json(s);
    }
    let _ = verify_kapp_bundle(data, &KAPP_ROOT_PUBKEY, false);
    let _ = verify_kapp_bundle(data, &KAPP_ROOT_PUBKEY, true);
    let mut enc = [0u8; 64];
    if let Ok(n) = encode_app_msg(
        &AppMsg::RequestPermission {
            perm: AppPermTag::NetHost,
            host: [0u8; 48],
            host_len: (data.first().copied().unwrap_or(0) % 48),
        },
        &mut enc,
    ) {
        let _ = decode_app_msg(&enc[..n]);
    }
    Ok(())
}
