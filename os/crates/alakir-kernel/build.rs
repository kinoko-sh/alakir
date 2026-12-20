use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let profile = std::env::var("PROFILE").unwrap();

    println!(
        "cargo:rustc-link-arg=-T{}/linker.ld",
        manifest_dir.display()
    );
    println!("cargo:rerun-if-changed=linker.ld");
    println!("cargo:rerun-if-changed=src/boot.S");
    println!("cargo:rerun-if-changed=src/vectors.S");

    let bins = [
        ("ALAKIR_INIT_ELF", "alakir-init"),
        ("ALAKIR_SUPERVISOR_ELF", "alakir-supervisor"),
        ("ALAKIR_BLKD_ELF", "alakir-blkd"),
        ("ALAKIR_CLIENT_ELF", "alakir-client"),
        ("ALAKIR_NETD_ELF", "alakir-netd"),
        ("ALAKIR_WASM_SYS_ELF", "alakir-wasm-sys"),
        ("ALAKIR_TLSD_ELF", "alakir-tlsd"),
        ("ALAKIR_WASM_WORKER_ELF", "alakir-wasm-worker"),
        ("ALAKIR_INGRESSD_ELF", "alakir-ingressd"),
    ];

    for (env_key, bin_name) in bins {
        println!("cargo:rerun-if-env-changed={env_key}");
        let path = std::env::var(env_key).map(PathBuf::from).unwrap_or_else(|_| {
            manifest_dir
                .join("../../target/aarch64-unknown-none")
                .join(&profile)
                .join(bin_name)
        });
        println!("cargo:rerun-if-changed={}", path.display());
        println!("cargo:rustc-env={env_key}={}", path.display());
    }
}
