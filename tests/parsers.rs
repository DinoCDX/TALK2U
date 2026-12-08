//! Robustness: every parser that takes network or user input must reject junk without panicking.

use p2p_core::invite::{qr_svg, Hello, Invite};
use p2p_core::messenger::now_secs;
use p2p_core::{Body, Identity, IngestOutcome, Messenger, SignedRoster, Vault};
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn body_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..8192)) {
        let _ = Body::decode(&bytes);
    }

    #[test]
    fn hello_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..8192)) {
        let _ = Hello::decode(&bytes);
    }

    #[test]
    fn roster_parse_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = SignedRoster::from_bytes(&bytes);
    }

    #[test]
    fn invite_decode_never_panics(text in "[A-Za-z0-9 ]{0,400}") {
        let _ = Invite::decode(&format!("P2P1{text}"));
        let _ = Invite::decode(&text);
    }

    #[test]
    fn qr_renders_any_text(text in "[ -~]{0,600}") {
        let _ = qr_svg(&text);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn ingest_rejects_arbitrary_wire_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let mut m = Messenger::new(Identity::generate(), Vault::open_in_memory([1; 32]).unwrap(), vec![]).unwrap();
        let outcome = m.ingest_wire(&bytes, None, now_secs()).unwrap();
        prop_assert_eq!(outcome, IngestOutcome::Rejected);
    }
}
