/// Maximum grantable `Endpoint` badge value (`0..=(1 << 62) - 1`).
/// Bit 62 is reserved for `NOTIFY_BADGE` (unforgeable by `ipc_call`), bit 63 for `SysError`.
pub const MAX_GRANT_BADGE: u64 = 0x3fff_ffff_ffff_ffff;
pub const NOTIFY_BADGE: Badge = Badge(1u64 << 62);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Badge(pub u64);

/// Well-known IPC badges stamped by `supervisor` via `SYS_GRANT`.
/// Bitmask-disjoint for processes woken by multiple async peers via `SYS_NOTIFY`.
pub const CLIENT_BLK_BADGE: Badge = Badge(1);
pub const WASM_BLK_BADGE: Badge = Badge(2);
pub const NETD_WASM_BADGE: Badge = Badge(1 << 0);
pub const BLKD_WASM_BADGE: Badge = Badge(1 << 1);
pub const TLSD_WASM_BADGE: Badge = Badge(1 << 2);
pub const WORKER0_WASM_BADGE: Badge = Badge(1 << 3);
pub const WORKER1_WASM_BADGE: Badge = Badge(1 << 4);
pub const NETD_TLSD_BADGE: Badge = Badge(1 << 0);
pub const WASM_TLSD_BADGE: Badge = Badge(1 << 1);
pub const WORKER_TLSD_BADGE: Badge = Badge(1 << 2);
pub const INGRESS_TLSD_BADGE: Badge = Badge(1 << 3);
pub const NETD_WORKER_BADGE: Badge = Badge(1 << 0);
pub const TLSD_WORKER_BADGE: Badge = Badge(1 << 1);
pub const WASM_WORKER_BADGE: Badge = Badge(1 << 2);
pub const INGRESS_WORKER_BADGE: Badge = Badge(1 << 3);
pub const NETD_INGRESS_BADGE: Badge = Badge(1 << 0);
pub const TLSD_INGRESS_BADGE: Badge = Badge(1 << 1);
pub const WORKER0_INGRESS_BADGE: Badge = Badge(1 << 2);
pub const WORKER1_INGRESS_BADGE: Badge = Badge(1 << 3);
pub const WASM_NETD_BADGE: Badge = Badge(1 << 0);
pub const TLSD_NETD_BADGE: Badge = Badge(1 << 1);
pub const INGRESS_NETD_BADGE: Badge = Badge(1 << 2);
pub const WORKER0_NETD_BADGE: Badge = Badge(1 << 3);
pub const WORKER1_NETD_BADGE: Badge = Badge(1 << 4);
