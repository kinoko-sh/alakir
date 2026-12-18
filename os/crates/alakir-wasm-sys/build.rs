use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    println!(
        "cargo:rustc-link-arg=-T{}/../alakir-init/linker.ld",
        manifest_dir.display()
    );
    println!("cargo:rerun-if-changed=../alakir-init/linker.ld");

    let mut artifacts = vec![
        ("ALAKIR_COUNTER_CWASM", "../../target/counter_actor.cwasm"),
        (
            "ALAKIR_COUNTER_V2_CWASM",
            "../../target/counter_actor_v2.cwasm",
        ),
        ("ALAKIR_CORE_RAFT_CWASM", "../../target/core_raft.cwasm"),
        ("ALAKIR_MINI_NEON_CWASM", "../../target/mini_neon.cwasm"),
    ];
    if std::env::var_os("CARGO_FEATURE_TEST_HOOKS").is_some() {
        artifacts.push((
            "ALAKIR_COUNTER_V3_CWASM",
            "../../target/counter_actor_v3.cwasm",
        ));
    }

    for (env_key, default_rel) in artifacts {
        println!("cargo:rerun-if-env-changed={env_key}");
        let cwasm = std::env::var(env_key)
            .map(PathBuf::from)
            .unwrap_or_else(|_| manifest_dir.join(default_rel));
        assert!(
            cwasm.is_file(),
            "missing precompiled pulley64 artifact for {env_key} at {} (run wasm-aot first)",
            cwasm.display()
        );
        println!("cargo:rerun-if-changed={}", cwasm.display());
        println!("cargo:rustc-env={env_key}={}", cwasm.display());
    }
}
