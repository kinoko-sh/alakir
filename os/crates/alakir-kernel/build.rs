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
    println!("cargo:rerun-if-env-changed=ALAKIR_INIT_ELF");

    let init_elf = std::env::var("ALAKIR_INIT_ELF")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            manifest_dir
                .join("../../target/aarch64-unknown-none")
                .join(&profile)
                .join("alakir-init")
        });

    println!("cargo:rerun-if-changed={}", init_elf.display());
    println!("cargo:rustc-env=ALAKIR_INIT_ELF={}", init_elf.display());
}
