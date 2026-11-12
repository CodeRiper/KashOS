fn main() {
    if let Ok(dir) = std::env::var("CARGO_MANIFEST_DIR") {
        if let Some(parent) = std::path::Path::new(&dir).parent() {
            let ld = parent.join("pd.ld");
            println!("cargo:rustc-link-arg=-T{}", ld.display());
            println!("cargo:rerun-if-changed={}", ld.display());
        }
    }
}
