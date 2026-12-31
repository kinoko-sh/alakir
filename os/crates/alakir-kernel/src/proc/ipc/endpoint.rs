//! Verify separately with `verus --crate-type lib path/to/endpoint.rs`.
//! The kernel supplies the inclusive badge limit and checks grant authority.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Only a source with receive rights permits choosing a new badge.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        !can_recv ==> result == Some(current),
        can_recv && requested <= max ==> result == Some(requested),
        can_recv && requested > max ==> result == None,
))]
pub fn grant_badge(current: u64, can_recv: bool, requested: u64, max: u64) -> Option<u64> {
    if can_recv {
        if requested > max {
            return None;
        }
        Some(requested)
    } else {
        Some(current)
    }
}
