fn main() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:rustc-link-arg=-T{manifest_dir}/../alakir-init/linker.ld");
    println!("cargo:rerun-if-changed=../alakir-init/linker.ld");
    println!("cargo:rerun-if-env-changed=ALAKIR_PEER_ADDRS");
    let peer_addrs = std::env::var("ALAKIR_PEER_ADDRS").unwrap_or_default();
    assert!(
        !peer_addrs.contains('\n') && !peer_addrs.contains('\r'),
        "ALAKIR_PEER_ADDRS must not contain newlines"
    );
    alakir_os_abi::parse_cluster_peer_addrs(&peer_addrs)
        .unwrap_or_else(|e| panic!("invalid compile-time ALAKIR_PEER_ADDRS: {e:?}"));
    println!("cargo:rustc-env=ALAKIR_PEER_ADDRS={peer_addrs}");
}
