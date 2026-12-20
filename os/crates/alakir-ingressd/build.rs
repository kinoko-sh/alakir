fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
        println!("cargo:rustc-link-arg-bin=alakir-ingressd=-T{manifest_dir}/../alakir-init/linker.ld");
    }
    println!("cargo:rerun-if-changed=../alakir-init/linker.ld");
}
