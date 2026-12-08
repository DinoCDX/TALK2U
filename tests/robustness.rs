//! Property tests for the untrusted-input path. `open()` must never panic
//! and must reject anything it did not produce.

use p2p_core::{open, seal, Identity, SendMeta, VERSION};
use proptest::prelude::*;

const T0: u64 = 1_800_000_000;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn open_never_panics_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let bob = Identity::generate();
        let _ = open(&bob, &bytes);
    }

    #[test]
    fn open_rejects_random_bytes_with_valid_version(
        tail in proptest::collection::vec(any::<u8>(), 0..1024)
    ) {
        let bob = Identity::generate();
        let mut wire = vec![VERSION];
        wire.extend_from_slice(&tail);
        prop_assert!(open(&bob, &wire).is_err());
    }

    #[test]
    fn random_mutations_of_valid_envelope_are_rejected(
        msg in proptest::collection::vec(any::<u8>(), 0..512),
        idx in any::<prop::sample::Index>(),
        flip in 1u8..=255,
    ) {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let wire = seal(&alice, &bob.public(), &msg, SendMeta::at(T0)).unwrap();
        let mut bad = wire.clone();
        let i = idx.index(bad.len());
        bad[i] ^= flip;
        prop_assert!(open(&bob, &bad).is_err());
    }

    #[test]
    fn roundtrip_any_message(msg in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let wire = seal(&alice, &bob.public(), &msg, SendMeta::at(T0)).unwrap();
        let opened = open(&bob, &wire).unwrap();
        prop_assert_eq!(opened.message, msg);
        prop_assert_eq!(opened.sender, alice.public().signing);
    }
}
