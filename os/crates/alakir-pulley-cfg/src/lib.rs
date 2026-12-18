#![no_std]

//! Single-source Wasmtime Pulley64 `Config` shared by AOT compilers (`wasm-aot`, `alakir-deploy`)
//! and Ring-3 EL0 runtimes (`alakir-wasm-sys`, `alakir-wasm-worker`).
//!
//! Any change here MUST update `alakir_os_abi::PULLEY_ABI_SPEC` and `PULLEY_ABI_HASH` in lockstep.

use wasmtime::{Config, Error};

/// Build the canonical Pulley64 `wasmtime::Config` matching `alakir_os_abi::PULLEY_ABI_SPEC`.
pub fn build_pulley_config() -> Result<Config, Error> {
    let mut cfg = Config::new();
    cfg.target("pulley64")?;
    cfg.consume_fuel(true);
    cfg.signals_based_traps(false);
    cfg.memory_reservation(0);
    cfg.memory_reservation_for_growth(0);
    cfg.memory_guard_size(0);
    cfg.memory_init_cow(false);
    cfg.memory_may_move(true);
    cfg.wasm_multi_memory(false);
    cfg.max_wasm_stack(64 * 1024);
    #[cfg(target_os = "macos")]
    cfg.macos_use_mach_ports(false);
    Ok(cfg)
}
