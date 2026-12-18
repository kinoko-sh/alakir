//! Precompiles a `wasm32-unknown-unknown` `.wasm` module into a `pulley64` `.cwasm` artifact
//! for AlakirOS's `no_std` EL0 runtimes (zero JIT, zero RWX pages in the OS).
//!
//! Modes:
//!   wasm-aot <input.wasm> <output.cwasm>
//!   wasm-aot --sign <deploy.key> <app_name> <version> <input.wasm> <output.bundle>

use std::env;
use std::fs;
use std::process;

use alakir_os_abi::{DEPLOY_BUNDLE_MAGIC, is_valid_app_name, parse_deploy_bundle};
use alakir_tls_crypto::{sign_deploy_payload, verify_deploy_signature};
use wasmtime::{Config, Engine};

fn precompile(wasm_bytes: &[u8]) -> Vec<u8> {
    let mut cfg = Config::new();
    cfg.target("pulley64").expect("pulley64 target");
    cfg.consume_fuel(true);
    cfg.signals_based_traps(false);
    cfg.memory_reservation(0);
    cfg.memory_reservation_for_growth(0);
    cfg.memory_guard_size(0);
    cfg.memory_init_cow(false);
    cfg.memory_may_move(true);
    cfg.wasm_multi_memory(false);
    cfg.max_wasm_stack(64 * 1024);
    cfg.macos_use_mach_ports(false);

    let engine = Engine::new(&cfg).expect("create pulley64 engine");
    engine
        .precompile_module(wasm_bytes)
        .expect("precompile wasm module to pulley64")
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() == 3 {
        let wasm_bytes = fs::read(&args[1]).unwrap_or_else(|e| {
            eprintln!("failed to read {}: {e}", args[1]);
            process::exit(1);
        });
        let cwasm = precompile(&wasm_bytes);
        fs::write(&args[2], &cwasm).unwrap_or_else(|e| {
            eprintln!("failed to write {}: {e}", args[2]);
            process::exit(1);
        });
        println!(
            "wasm-aot: {} ({} bytes) -> {} ({} bytes, pulley64)",
            args[1],
            wasm_bytes.len(),
            args[2],
            cwasm.len()
        );
        return;
    }

    if args.len() == 7 && args[1] == "--sign" {
        let key_path = &args[2];
        let app_name = &args[3];
        let version: u32 = args[4].parse().unwrap_or_else(|_| {
            eprintln!("invalid version: {}", args[4]);
            process::exit(2);
        });
        let in_wasm = &args[5];
        let out_bundle = &args[6];

        if !is_valid_app_name(app_name.as_bytes()) || version == 0 {
            eprintln!("invalid app name or version: {app_name} v{version}");
            process::exit(2);
        }
        let seed_vec = fs::read(key_path).unwrap_or_else(|e| {
            eprintln!("failed to read deploy key {key_path}: {e}");
            process::exit(1);
        });
        let seed: [u8; 32] = seed_vec.try_into().unwrap_or_else(|_| {
            eprintln!("deploy key must be exactly 32 raw Ed25519 seed bytes");
            process::exit(1);
        });
        let wasm_bytes = fs::read(in_wasm).unwrap_or_else(|e| {
            eprintln!("failed to read {in_wasm}: {e}");
            process::exit(1);
        });
        let cwasm = precompile(&wasm_bytes);
        let cwasm_len = u32::try_from(cwasm.len()).expect("cwasm len u32");
        let sig = sign_deploy_payload(&seed, app_name.as_bytes(), version, &cwasm);

        let mut bundle = Vec::with_capacity(80 + cwasm.len());
        bundle.extend_from_slice(DEPLOY_BUNDLE_MAGIC);
        bundle.extend_from_slice(&version.to_le_bytes());
        bundle.extend_from_slice(&cwasm_len.to_le_bytes());
        bundle.extend_from_slice(&sig);
        bundle.extend_from_slice(&cwasm);

        // Self-check parse & signature against sibling `deploy.pub` if present.
        let parsed = parse_deploy_bundle(&bundle).expect("bundle self-check");
        if let Some(parent) = std::path::Path::new(key_path).parent()
            && let Ok(pub_vec) = fs::read(parent.join("deploy.pub"))
            && let Ok(pubkey) = <[u8; 32]>::try_from(pub_vec)
        {
            assert!(
                verify_deploy_signature(&pubkey, app_name.as_bytes(), parsed.version, parsed.sig, parsed.cwasm),
                "deploy signature self-check failed against deploy.pub"
            );
        }

        fs::write(out_bundle, &bundle).unwrap_or_else(|e| {
            eprintln!("failed to write {out_bundle}: {e}");
            process::exit(1);
        });
        println!(
            "wasm-aot: signed {app_name} v{version} ({} bytes -> {} bytes ALKRWM01 bundle)",
            wasm_bytes.len(),
            bundle.len()
        );
        return;
    }

    eprintln!("usage: wasm-aot <input.wasm> <output.cwasm>");
    eprintln!("       wasm-aot --sign <deploy.key> <app_name> <version> <input.wasm> <output.bundle>");
    process::exit(2);
}
