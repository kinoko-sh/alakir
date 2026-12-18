use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    println!(
        "cargo:rustc-link-arg=-T{}/../alakir-init/linker.ld",
        manifest_dir.display()
    );
    println!("cargo:rerun-if-changed=../alakir-init/linker.ld");
    println!("cargo:rerun-if-env-changed=ALAKIR_PKI_DIR");
    let pki_dir = std::env::var("ALAKIR_PKI_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| manifest_dir.join("../../target/pki"));
    let deploy_pub = pki_dir.join("deploy.pub");
    assert!(
        deploy_pub.is_file(),
        "missing deploy.pub at {} (run gen-pki first)",
        deploy_pub.display()
    );
    println!("cargo:rerun-if-changed={}", deploy_pub.display());
    println!("cargo:rustc-env=ALAKIR_DEPLOY_PUB={}", deploy_pub.display());
}
