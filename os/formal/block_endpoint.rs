//! Run from the repository root with Verus (see docs/os/30-verification.md).
use vstd::prelude::*;

include!("../crates/alakir-syscall/src/badges.rs");
#[path = "../crates/alakir-kernel/src/proc/ipc/endpoint.rs"]
mod endpoint;

use endpoint::grant_badge;

verus! {

// The supervisor grants both senders from the original receive-capable
// endpoint. The original badge is deliberately arbitrary.
fn block_endpoint(original: u64) {
    let client = grant_badge(original, true, CLIENT_BLK_BADGE.0, MAX_GRANT_BADGE);
    let system = grant_badge(original, true, WASM_BLK_BADGE.0, MAX_GRANT_BADGE);
    assert(client == Some(CLIENT_BLK_BADGE.0));
    assert(system == Some(WASM_BLK_BADGE.0));
    assert(system != client);
    assert(CLIENT_BLK_BADGE.0 != 0);
    assert(WASM_BLK_BADGE.0 != 0);
    assert(WASM_BLK_BADGE.0 & CLIENT_BLK_BADGE.0 == 0) by (compute);
    assert(MAX_GRANT_BADGE < NOTIFY_BADGE.0) by (compute);
}

}
