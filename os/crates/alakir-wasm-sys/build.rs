use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    println!(
        "cargo:rustc-link-arg=-T{}/../alakir-init/linker.ld",
        manifest_dir.display()
    );
    println!("cargo:rerun-if-changed=../alakir-init/linker.ld");
    println!("cargo:rerun-if-env-changed=ALAKIR_COUNTER_CWASM");

    let cwasm = std::env::var("ALAKIR_COUNTER_CWASM")
        .map(PathBuf::from)
        .unwrap_or_else(|_| manifest_dir.join("../../target/counter_actor.cwasm"));
    assert!(
        cwasm.is_file(),
        "missing precompiled pulley64 artifact at {} (run wasm-aot first or set ALAKIR_COUNTER_CWASM)",
        cwasm.display()
    );
    println!("cargo:rerun-if-changed={}", cwasm.display());
    println!("cargo:rustc-env=ALAKIR_COUNTER_CWASM={}", cwasm.display());
}
