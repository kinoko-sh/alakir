fn main() {
    // Keep Wasm linear-memory shadow stack small (16 KiB) so the actor fits comfortably
    // inside `alakir-wasm-sys`'s 256 KiB StoreLimits regardless of Cargo working directory.
    println!("cargo:rustc-link-arg=-zstack-size=16384");
}
