use kash_ui_core::media::{decode_image, DecodeOpts};
use kash_ui_core::web::html::{decode, decode_entities, parse};
use kash_ui_core::web::url::Url;

pub fn test_one_input(data: &[u8]) -> Result<(), ()> {
    if data.is_empty() {
        return Err(());
    }

    let mut any_valid = false;

    // Test 1: HTML entity and document parsing
    let base = Url {
        scheme: "https".into(),
        host: "kashos.org".into(),
        port: Some(443),
        path: "/test".into(),
        query: None,
        frag: None,
    };

    let decoded_text = decode(data, "utf-8");
    let entities_expanded = decode_entities(&decoded_text);
    let doc = parse(&entities_expanded, &base);

    if !doc.blocks.is_empty() || !doc.links.is_empty() || !doc.forms.is_empty() {
        any_valid = true;
    }

    // Test 2: Media decoding (PNG, JPEG, BMP, GIF)
    let opts = DecodeOpts::thumb();
    if let Ok(pic) = decode_image(data, &opts) {
        assert!(pic.w > 0 && pic.h > 0);
        any_valid = true;
    }

    if any_valid {
        Ok(())
    } else {
        Err(())
    }
}
