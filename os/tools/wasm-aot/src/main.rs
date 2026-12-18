//! Precompiles a `wasm32-unknown-unknown` `.wasm` module into a `pulley64` `.cwasm` artifact
//! for AlakirOS's `no_std` EL0 `alakir-wasm-sys` runtime (zero JIT, zero RWX pages in the OS).

use std::env;
use std::fs;
use std::process;

use wasmtime::{Config, Engine};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: wasm-aot <input.wasm> <output.cwasm>");
        process::exit(2);
    }

    let wasm_bytes = fs::read(&args[1]).unwrap_or_else(|e| {
        eprintln!("failed to read {}: {e}", args[1]);
        process::exit(1);
    });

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
    let cwasm = engine
        .precompile_module(&wasm_bytes)
        .expect("precompile wasm module to pulley64");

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
}
