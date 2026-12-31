use std::path::PathBuf;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(verus_keep_ghost)");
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

    let mut vals = [String::new(), String::new(), String::new()];
    for (idx, env_key) in ["ALAKIR_NODE_ID", "ALAKIR_CLUSTER_SIZE", "ALAKIR_CLUSTER_MACS"]
        .iter()
        .enumerate()
    {
        println!("cargo:rerun-if-env-changed={env_key}");
        let val = std::env::var(env_key).unwrap_or_default();
        assert!(
            !val.contains('\n') && !val.contains('\r'),
            "{env_key} must not contain newlines"
        );
        vals[idx] = val;
    }
    let static_cfg = alakir_os_abi::parse_static_node_cfg(&vals[0], &vals[1])
        .unwrap_or_else(|e| panic!("invalid ALAKIR_NODE_ID/ALAKIR_CLUSTER_SIZE: {e:?}"));
    let mac_map = alakir_os_abi::parse_cluster_macs(&vals[2])
        .unwrap_or_else(|e| panic!("invalid ALAKIR_CLUSTER_MACS: {e:?}"));
    assert!(
        !(static_cfg.is_some() && mac_map.is_some()),
        "ALAKIR_NODE_ID/ALAKIR_CLUSTER_SIZE and ALAKIR_CLUSTER_MACS are mutually exclusive"
    );
    println!("cargo:rustc-env=ALAKIR_NODE_ID={}", vals[0]);
    println!("cargo:rustc-env=ALAKIR_CLUSTER_SIZE={}", vals[1]);
    println!("cargo:rustc-env=ALAKIR_CLUSTER_MACS={}", vals[2]);
}
