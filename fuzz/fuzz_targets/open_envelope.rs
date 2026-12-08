#![no_main]
use libfuzzer_sys::fuzz_target;
use p2p_core::{open, Identity};
use std::sync::OnceLock;

static BOB: OnceLock<Identity> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let bob = BOB.get_or_init(Identity::generate);
    let _ = open(bob, data);
});
