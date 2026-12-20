//! Re-export host-tested capability policy, zeroized secrets store, SSRF-filtered egress host
//! table, and zero-reallocation HTTP/1.1 egress head builder from `alakir_app_manifest::tls_caps`.

pub(crate) use alakir_app_manifest::tls_caps::{
    AppCapPolicy, AppPolicySlot, EgressHostTable, SecretStore, build_user_egress_http_head,
    is_allowed_egress_ipv4,
};

/// Whether QEMU SLIRP host gateway (`10.0.2.2`) is permitted for mock HTTPS/S3 test servers.
/// Production builds strictly block all RFC 1918 `10.0.0.0/8` addresses!
pub(crate) const ALLOW_QEMU_SLIRP_GATEWAY: bool = cfg!(feature = "test-hooks");
