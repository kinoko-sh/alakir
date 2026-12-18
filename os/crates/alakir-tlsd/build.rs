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

    for (env_key, filename) in [
        ("ALAKIR_CA_DER", "ca.der"),
        ("ALAKIR_NODE1_DER", "node1.der"),
        ("ALAKIR_NODE1_KEY_DER", "node1.key.der"),
        ("ALAKIR_NODE2_DER", "node2.der"),
        ("ALAKIR_NODE2_KEY_DER", "node2.key.der"),
        ("ALAKIR_NODE3_DER", "node3.der"),
        ("ALAKIR_NODE3_KEY_DER", "node3.key.der"),
        ("ALAKIR_DEPLOY_PUB", "deploy.pub"),
    ] {
        let path = pki_dir.join(filename);
        assert!(
            path.is_file(),
            "missing PKI artifact {} (run gen-pki first)",
            path.display()
        );
        println!("cargo:rerun-if-changed={}", path.display());
        println!("cargo:rustc-env={env_key}={}", path.display());
    }
}
