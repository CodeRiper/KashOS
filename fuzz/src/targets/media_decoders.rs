use kash_app_abi::media::{decode_any, decode_bmp, decode_jpeg_baseline, decode_png};

pub fn test_one_input(data: &[u8]) -> Result<(), ()> {
    let _ = decode_any(data);
    let _ = decode_bmp(data);
    let _ = decode_png(data);
    let _ = decode_jpeg_baseline(data);
    Ok(())
}
