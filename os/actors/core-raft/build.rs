fn main() {
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("wasm32") {
        // Keep Wasm shadow stack compact (64 KiB) inside `alakir-wasm-sys`'s 2 MiB StoreLimits.
        println!("cargo:rustc-link-arg=-zstack-size=65536");
    }
}
