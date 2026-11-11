extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro_attribute]
pub fn protection_domain(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let s = item.to_string();
    let mut out = s;
    out.push_str("\n#[no_mangle]\npub extern \"C\" fn main() -> ! {\n    let mut handler = init();\n    ::sel4_microkit::run_loop(&mut handler);\n}\n\n#[no_mangle]\npub extern \"C\" fn _start() -> ! {\n    main();\n}\n");
    out.parse().expect("Failed to parse protection_domain expansion")
}
